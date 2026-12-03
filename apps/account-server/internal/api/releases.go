package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	releaseCacheTTL         = 90 * time.Second
	releaseRefreshMinGap    = 15 * time.Second
	releaseFetchTimeout     = 12 * time.Second
	maxReleaseManifestBytes = 512 * 1024
)

type ReleaseDownloadItem struct {
	URL         string `json:"url"`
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
	fetchedAt   time.Time
	lastAttempt time.Time
	client      *http.Client
}

func newReleaseCache() *releaseCache {
	return &releaseCache{
		client: &http.Client{Timeout: releaseFetchTimeout},
	}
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

func (s *Server) getLatestRelease(ctx context.Context, forceRefresh bool) (*ReleaseSummary, error) {
	now := time.Now()
	s.releases.mu.Lock()
	if s.releases.cached != nil {
		age := now.Sub(s.releases.fetchedAt)
		canUseCache := age < releaseCacheTTL && (!forceRefresh || now.Sub(s.releases.lastAttempt) < releaseRefreshMinGap)
		if canUseCache {
			copySummary := *s.releases.cached
			s.releases.mu.Unlock()
			return &copySummary, nil
		}
	}
	s.releases.lastAttempt = now
	s.releases.mu.Unlock()

	fresh, err := s.fetchReleaseManifest(ctx)
	if err != nil {
		s.releases.mu.Lock()
		defer s.releases.mu.Unlock()
		if s.releases.cached != nil {
			staleCopy := *s.releases.cached
			staleCopy.Stale = true
			return &staleCopy, nil
		}
		return nil, err
	}

	s.releases.mu.Lock()
	s.releases.cached = fresh
	s.releases.fetchedAt = time.Now()
	copySummary := *fresh
	s.releases.mu.Unlock()
	return &copySummary, nil
}

func (s *Server) fetchReleaseManifest(ctx context.Context) (*ReleaseSummary, error) {
	manifestURL := strings.TrimSpace(s.cfg.ReleaseManifestURL)
	if manifestURL == "" {
		manifestURL = "https://github.com/FrierenXd/crossdesk/releases/latest/download/version.json"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CrossDesk-Portal/"+ServerVersion)
	req.Header.Set("Accept", "application/json")

	resp, err := s.releases.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("manifest status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseManifestBytes))
	if err != nil {
		return nil, err
	}

	var raw rawVersionManifest
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}

	downloads := make(map[string]ReleaseDownloadItem, len(raw.Downloads))
	for key, item := range raw.Downloads {
		downloads[key] = ReleaseDownloadItem{
			URL:         item.URL,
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
	}, nil
}
