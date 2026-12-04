package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	releaseCacheTTL         = 90 * time.Second
	releaseRefreshMinGap    = 15 * time.Second
	releaseFetchTimeout     = 12 * time.Second
	maxReleaseManifestBytes = 512 * 1024

	defaultReleaseDownloadBaseURL = "https://github.com/FrierenXd/crossdesk/releases/download"
	defaultPublicBaseURL          = "https://uu.chengyifei.top"
)

type ReleaseDownloadItem struct {
	URL         string `json:"url"`
	DirectURL   string `json:"direct_url,omitempty"`
	Filename    string `json:"filename"`
	Version     string `json:"version"`
	ReleaseDate string `json:"release_date"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
}

type ReleaseSummary struct {
	LatestVersion string                         `json:"latest_version"`
	Version       string                         `json:"version"`
	ReleaseDate   string                         `json:"release_date"`
	ReleaseName   string                         `json:"release_name"`
	ReleaseNotes  string                         `json:"release_notes"`
	TagName       string                         `json:"tag_name"`
	ReleaseURL    string                         `json:"release_url"`
	WebClientURL  string                         `json:"web_client_url"`
	CachedAt      int64                          `json:"cached_at"`
	Stale         bool                           `json:"stale"`
	Downloads     map[string]ReleaseDownloadItem `json:"downloads"`
}

type rawVersionManifest struct {
	LatestVersion string `json:"latest_version"`
	Version       string `json:"version"`
	ReleaseDate   string `json:"releaseDate"`
	ReleaseName   string `json:"releaseName"`
	ReleaseNotes  string `json:"releaseNotes"`
	TagName       string `json:"tagName"`
	Downloads     map[string]struct {
		URL         string `json:"url"`
		Filename    string `json:"filename"`
		Version     string `json:"version"`
		ReleaseDate string `json:"releaseDate"`
		Size        int64  `json:"size"`
		SHA256      string `json:"sha256"`
	} `json:"downloads"`
}

type releaseCache struct {
	mu          sync.Mutex
	cached      *ReleaseSummary
	rawManifest []byte
	fetchedAt   time.Time
	lastAttempt time.Time
	client      *http.Client
	proxyClient *http.Client
}

func newReleaseCache() *releaseCache {
	proxyTransport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DisableCompression:    true,
	}
	return &releaseCache{
		client: &http.Client{Timeout: releaseFetchTimeout},
		proxyClient: &http.Client{
			Transport: proxyTransport,
		},
	}
}

func (s *Server) releaseDownloadBaseURL() string {
	base := strings.TrimSpace(s.cfg.ReleaseDownloadBaseURL)
	if base == "" {
		return defaultReleaseDownloadBaseURL
	}
	return strings.TrimRight(base, "/")
}

func (s *Server) publicBaseURL() string {
	base := strings.TrimSpace(s.cfg.PublicBaseURL)
	if base == "" {
		return defaultPublicBaseURL
	}
	return strings.TrimRight(base, "/")
}

func (s *Server) accelerateDownloadURL(rawURL string) (accelerated string, direct string) {
	direct = strings.TrimSpace(rawURL)
	if direct == "" {
		return "", ""
	}
	prefixes := []string{
		s.releaseDownloadBaseURL() + "/",
		defaultReleaseDownloadBaseURL + "/",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(direct, prefix) {
			rest := strings.TrimPrefix(direct, prefix)
			parts := strings.Split(rest, "/")
			if len(parts) == 2 && isSafeReleaseSegment(parts[0], 64) && isAllowedReleaseFilename(parts[1]) {
				return s.publicBaseURL() + "/downloads/" + parts[0] + "/" + parts[1], direct
			}
		}
	}
	return direct, direct
}

func isSafeReleaseSegment(seg string, maxLen int) bool {
	if len(seg) == 0 || len(seg) > maxLen || seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isAllowedReleaseFilename(name string) bool {
	if !isSafeReleaseSegment(name, 128) {
		return false
	}
	if name == "version.json" {
		return true
	}
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, "crossdesk") {
		return false
	}
	allowedSuffixes := []string{
		".exe", ".pkg", ".deb", ".rpm", ".zip", ".dmg", ".appimage", ".tar.gz",
	}
	for _, suffix := range allowedSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func isTrustedReleaseProxyHost(host string, configuredBaseHost string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	if configuredBaseHost != "" && strings.EqualFold(h, configuredBaseHost) {
		return true
	}
	if h == "github.com" {
		return true
	}
	return strings.HasSuffix(h, ".github.com") || strings.HasSuffix(h, ".githubusercontent.com")
}

func (s *Server) handleLatestRelease(w http.ResponseWriter, r *http.Request) {
	forceRefresh := r.URL.Query().Get("refresh") == "1"
	summary, err := s.getLatestRelease(r.Context(), forceRefresh)
	if err != nil {
		writeError(w, http.StatusBadGateway, "release_fetch_failed", "unable to load latest release metadata")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=30")
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleDownloadManifest(w http.ResponseWriter, r *http.Request) {
	forceRefresh := r.URL.Query().Get("refresh") == "1"
	raw, err := s.getLatestReleaseRaw(r.Context(), forceRefresh)
	if err != nil {
		writeError(w, http.StatusBadGateway, "manifest_fetch_failed", "unable to load version.json")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=30")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.Header().Set("X-Accelerated-By", "crossdesk-portal")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func (s *Server) buildUpstreamDownloadURL(tag, filename string) string {
	base := s.releaseDownloadBaseURL()
	if tag == "latest" {
		if strings.HasSuffix(base, "/releases/download") {
			return strings.TrimSuffix(base, "/releases/download") + "/releases/latest/download/" + filename
		}
		return base + "/latest/" + filename
	}
	return base + "/" + tag + "/" + filename
}

func (s *Server) handleDownloadProxy(w http.ResponseWriter, r *http.Request) {
	tag := strings.TrimSpace(r.PathValue("tag"))
	filename := strings.TrimSpace(r.PathValue("filename"))
	if !isSafeReleaseSegment(tag, 64) || !isAllowedReleaseFilename(filename) {
		writeError(w, http.StatusNotFound, "not_found", "release asset not found")
		return
	}
	if tag == "latest" && filename == "version.json" {
		s.handleDownloadManifest(w, r)
		return
	}

	upstreamURL := s.buildUpstreamDownloadURL(tag, filename)
	parsedBase, err := url.Parse(s.releaseDownloadBaseURL())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "proxy_config_error", "invalid download upstream config")
		return
	}
	baseHost := parsedBase.Hostname()

	client := *s.releases.proxyClient
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 6 {
			return errors.New("too many redirects")
		}
		if !isTrustedReleaseProxyHost(req.URL.Hostname(), baseHost) {
			return fmt.Errorf("untrusted redirect host: %s", req.URL.Hostname())
		}
		if len(via) > 0 {
			for _, hdr := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
				if v := via[0].Header.Get(hdr); v != "" {
					req.Header.Set(hdr, v)
				}
			}
		}
		return nil
	}

	method := http.MethodGet
	if r.Method == http.MethodHead {
		method = http.MethodHead
	}
	upReq, err := http.NewRequestWithContext(r.Context(), method, upstreamURL, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "proxy_request_error", "failed to build upstream request")
		return
	}
	upReq.Header.Set("User-Agent", "CrossDesk-Download-Proxy/"+ServerVersion)
	for _, hdr := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			upReq.Header.Set(hdr, v)
		}
	}

	resp, err := client.Do(upReq)
	if err != nil {
		log.Printf("download-proxy upstream error tag=%s file=%s err=%v", tag, filename, err)
		writeError(w, http.StatusBadGateway, "upstream_download_failed", "unable to reach GitHub release upstream")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		writeError(w, http.StatusNotFound, "not_found", "release asset not found")
		return
	}
	if resp.StatusCode >= 500 {
		writeError(w, http.StatusBadGateway, "upstream_download_failed", "GitHub release upstream error")
		return
	}

	// Clear http.Server WriteTimeout so large binary downloads can stream smoothly.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	for _, hdr := range []string{
		"Content-Type",
		"Content-Length",
		"Content-Range",
		"Accept-Ranges",
		"ETag",
		"Last-Modified",
	} {
		if v := resp.Header.Get(hdr); v != "" {
			w.Header().Set(hdr, v)
		}
	}
	if w.Header().Get("Content-Type") == "" {
		if filename == "version.json" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
	}
	if filename != "version.json" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}
	if tag == "latest" {
		w.Header().Set("Cache-Control", "public, max-age=30")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Accelerated-By", "crossdesk-portal")

	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) getLatestReleasePair(ctx context.Context, forceRefresh bool) (*ReleaseSummary, []byte, error) {
	now := time.Now()
	s.releases.mu.Lock()
	if s.releases.cached != nil && len(s.releases.rawManifest) > 0 {
		age := now.Sub(s.releases.fetchedAt)
		canUseCache := age < releaseCacheTTL && (!forceRefresh || now.Sub(s.releases.lastAttempt) < releaseRefreshMinGap)
		if canUseCache {
			copySummary := *s.releases.cached
			rawCopy := append([]byte(nil), s.releases.rawManifest...)
			s.releases.mu.Unlock()
			return &copySummary, rawCopy, nil
		}
	}
	s.releases.lastAttempt = now
	s.releases.mu.Unlock()

	fresh, raw, err := s.fetchReleaseManifest(ctx)
	if err != nil {
		s.releases.mu.Lock()
		defer s.releases.mu.Unlock()
		if s.releases.cached != nil && len(s.releases.rawManifest) > 0 {
			staleCopy := *s.releases.cached
			staleCopy.Stale = true
			rawCopy := append([]byte(nil), s.releases.rawManifest...)
			return &staleCopy, rawCopy, nil
		}
		return nil, nil, err
	}

	s.releases.mu.Lock()
	s.releases.cached = fresh
	s.releases.rawManifest = append([]byte(nil), raw...)
	s.releases.fetchedAt = time.Now()
	copySummary := *fresh
	rawCopy := append([]byte(nil), raw...)
	s.releases.mu.Unlock()
	return &copySummary, rawCopy, nil
}

func (s *Server) getLatestRelease(ctx context.Context, forceRefresh bool) (*ReleaseSummary, error) {
	summary, _, err := s.getLatestReleasePair(ctx, forceRefresh)
	return summary, err
}

func (s *Server) getLatestReleaseRaw(ctx context.Context, forceRefresh bool) ([]byte, error) {
	_, raw, err := s.getLatestReleasePair(ctx, forceRefresh)
	return raw, err
}

func (s *Server) fetchReleaseManifest(ctx context.Context) (*ReleaseSummary, []byte, error) {
	manifestURL := strings.TrimSpace(s.cfg.ReleaseManifestURL)
	if manifestURL == "" {
		manifestURL = "https://github.com/FrierenXd/crossdesk/releases/latest/download/version.json"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "CrossDesk-Portal/"+ServerVersion)
	req.Header.Set("Accept", "application/json")

	resp, err := s.releases.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("manifest status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseManifestBytes))
	if err != nil {
		return nil, nil, err
	}

	var raw rawVersionManifest
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, nil, err
	}

	downloads := make(map[string]ReleaseDownloadItem, len(raw.Downloads))
	for key, item := range raw.Downloads {
		accelURL, directURL := s.accelerateDownloadURL(item.URL)
		downloads[key] = ReleaseDownloadItem{
			URL:         accelURL,
			DirectURL:   directURL,
			Filename:    item.Filename,
			Version:     item.Version,
			ReleaseDate: item.ReleaseDate,
			Size:        item.Size,
			SHA256:      item.SHA256,
		}
	}

	ver := raw.LatestVersion
	if ver == "" {
		ver = raw.Version
	}
	releaseURL := strings.TrimSpace(s.cfg.ReleasePageURL)
	if releaseURL == "" {
		releaseURL = "https://github.com/FrierenXd/crossdesk/releases/latest"
	}
	webClientURL := strings.TrimSpace(s.cfg.WebClientURL)
	if webClientURL == "" {
		webClientURL = "https://uu.chengyifei.top:8443"
	}

	return &ReleaseSummary{
		LatestVersion: ver,
		Version:       raw.Version,
		ReleaseDate:   raw.ReleaseDate,
		ReleaseName:   raw.ReleaseName,
		ReleaseNotes:  raw.ReleaseNotes,
		TagName:       raw.TagName,
		ReleaseURL:    releaseURL,
		WebClientURL:  webClientURL,
		CachedAt:      time.Now().Unix(),
		Stale:         false,
		Downloads:     downloads,
	}, body, nil
}
