package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/api"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/config"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

func newTestEnv(t *testing.T) (*api.Server, *store.Store) {
	t.Helper()
	cfg := &config.Config{
		ListenAddr:      ":0",
		DBPath:          ":memory:",
		AppSecretKey:    "unit-test-master-secret-key-0123456789",
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
	}
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, err := crypto.HashPassword("admin123456")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := st.CreateUser(context.Background(), "admin", "Admin", hash, "admin"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	cm := crypto.NewManager(cfg.AppSecretKey)
	return api.NewServer(cfg, st, cm), st
}

func doJSON(t *testing.T, handler http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAuthInviteAndDeviceWorkflow(t *testing.T) {
	srv, _ := newTestEnv(t)
	h := srv.Handler()

	// 1. Health check
	rec := doJSON(t, h, "GET", "/api/v1/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}

	// 2. Public registration without invite must be rejected
	rec = doJSON(t, h, "POST", "/api/v1/auth/register", "", map[string]any{
		"username": "alice",
		"password": "password123",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing invite, got %d", rec.Code)
	}

	// 3. Admin login
	rec = doJSON(t, h, "POST", "/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "admin123456",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rec.Code, rec.Body.String())
	}
	var adminLogin struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &adminLogin)
	if adminLogin.AccessToken == "" || adminLogin.RefreshToken == "" {
		t.Fatalf("empty tokens")
	}

	// 4. Admin creates a 1-use invite code
	rec = doJSON(t, h, "POST", "/api/v1/admin/invites", adminLogin.AccessToken, map[string]any{
		"note":     "for alice",
		"max_uses": 1,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create invite failed: %d %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		Invite struct {
			Code string `json:"code"`
		} `json:"invite"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &invResp)

	// 5. Alice registers with invite code
	rec = doJSON(t, h, "POST", "/api/v1/auth/register", "", map[string]any{
		"username":     "alice",
		"display_name": "Alice",
		"password":     "alice123456",
		"invite_code":  invResp.Invite.Code,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("alice register failed: %d %s", rec.Code, rec.Body.String())
	}
	var aliceLogin struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &aliceLogin)

	// 6. Reusing exhausted invite must fail
	rec = doJSON(t, h, "POST", "/api/v1/auth/register", "", map[string]any{
		"username":    "bob",
		"password":    "bob123456",
		"invite_code": invResp.Invite.Code,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for exhausted invite, got %d", rec.Code)
	}

	// 7. Alice binds her office PC (with spaces in ID, normalized by server)
	rec = doJSON(t, h, "POST", "/api/v1/devices/bind", aliceLogin.AccessToken, map[string]any{
		"device_id":       "123 456 789",
		"alias":           "Office PC",
		"hostname":        "DESKTOP-ALICE",
		"os":              "windows",
		"group_name":      "Work",
		"access_password": "secret-host-password",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bind failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Admin trying to bind same owned host without force gets 409
	rec = doJSON(t, h, "POST", "/api/v1/devices/bind", adminLogin.AccessToken, map[string]any{
		"device_id": "123456789",
		"alias":     "Hijack Attempt",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict for owned host, got %d", rec.Code)
	}

	// 9. Alice manually adds another host (saved)
	rec = doJSON(t, h, "POST", "/api/v1/devices", aliceLogin.AccessToken, map[string]any{
		"device_id":       "987654321",
		"alias":           "Home NAS",
		"group_name":      "Home",
		"access_password": "nas-password",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add device failed: %d %s", rec.Code, rec.Body.String())
	}

	// 10. List devices must NOT leak plaintext passwords
	rec = doJSON(t, h, "GET", "/api/v1/devices", aliceLogin.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list devices failed: %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("secret-host-password")) {
		t.Fatalf("list devices leaked plaintext password")
	}

	// 11. Fetch connect-credential returns decrypted password
	rec = doJSON(t, h, "POST", "/api/v1/devices/123456789/connect-credential", aliceLogin.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("connect-credential failed: %d %s", rec.Code, rec.Body.String())
	}
	var cred struct {
		DeviceID       string `json:"device_id"`
		HasPassword    bool   `json:"has_password"`
		AccessPassword string `json:"access_password"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cred)
	if !cred.HasPassword || cred.AccessPassword != "secret-host-password" {
		t.Fatalf("unexpected connect credential: %+v", cred)
	}

	// 12. Heartbeat updates password when local host rotates password
	rec = doJSON(t, h, "POST", "/api/v1/devices/123456789/heartbeat", aliceLogin.AccessToken, map[string]any{
		"hostname":        "DESKTOP-ALICE",
		"os":              "windows",
		"access_password": "rotated-password",
		"in_control":      true,
		"controlled_by":   "MacBook-Pro",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d %s", rec.Code, rec.Body.String())
	}
	var hbResp struct {
		Device struct {
			InControl    bool   `json:"in_control"`
			ControlledBy string `json:"controlled_by"`
		} `json:"device"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &hbResp)
	if !hbResp.Device.InControl || hbResp.Device.ControlledBy != "MacBook-Pro" {
		t.Fatalf("expected in_control=true controlled_by=MacBook-Pro, got %+v", hbResp.Device)
	}
	rec = doJSON(t, h, "POST", "/api/v1/devices/123456789/heartbeat", aliceLogin.AccessToken, map[string]any{
		"hostname":   "DESKTOP-ALICE",
		"os":         "windows",
		"in_control": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear in_control heartbeat failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &hbResp)
	if hbResp.Device.InControl || hbResp.Device.ControlledBy != "" {
		t.Fatalf("expected in_control cleared, got %+v", hbResp.Device)
	}
	rec = doJSON(t, h, "POST", "/api/v1/devices/123456789/connect-credential", aliceLogin.AccessToken, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &cred)
	if cred.AccessPassword != "rotated-password" {
		t.Fatalf("expected rotated password, got %q", cred.AccessPassword)
	}

	// 13. Non-admin cannot access admin endpoints
	rec = doJSON(t, h, "GET", "/api/v1/admin/users", aliceLogin.AccessToken, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", rec.Code)
	}

	// 14. Refresh token rotation works and invalidates old refresh token
	rec = doJSON(t, h, "POST", "/api/v1/auth/refresh", "", map[string]any{
		"refresh_token": aliceLogin.RefreshToken,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, "POST", "/api/v1/auth/refresh", "", map[string]any{
		"refresh_token": aliceLogin.RefreshToken,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 reusing rotated refresh token, got %d", rec.Code)
	}

	// 15. Delete device
	rec = doJSON(t, h, "DELETE", "/api/v1/devices/987654321", aliceLogin.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete device failed: %d", rec.Code)
	}
}

func TestPortalAndLatestRelease(t *testing.T) {
	manifestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"latest_version": "1.7.8-99-20261203",
			"version": "1.7.8-99-20261203",
			"releaseDate": "2026-12-03",
			"releaseNotes": "Test release notes",
			"downloads": {
				"windows-x64": {
					"url": "https://example.com/crossdesk.exe",
					"filename": "crossdesk-win-x64.exe",
					"version": "1.7.8-99-20261203",
					"releaseDate": "2026-12-03",
					"size": 20363085,
					"sha256": "abcdef123456"
				}
			}
		}`))
	}))
	defer manifestSrv.Close()

	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cm := crypto.NewManager("test-secret-key-at-least-32-chars-long")
	cfg := &config.Config{
		AccessTokenTTL:     time.Hour,
		RefreshTokenTTL:    24 * time.Hour,
		TrustProxy:         true,
		ReleaseManifestURL: manifestSrv.URL,
		ReleasePageURL:     "https://github.com/FrierenXd/crossdesk/releases/latest",
	}
	srv := api.NewServer(cfg, st, cm)
	h := srv.Handler()

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ufreedesk") || !strings.Contains(rec.Body.String(), "全平台下载") {
		t.Fatalf("expected portal HTML on /, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), ":8443") || strings.Contains(rec.Body.String(), "网页版") {
		t.Fatalf("expected portal HTML to not contain web-client links")
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-Prefix", "/account")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin" {
		t.Fatalf("expected redirect to admin for /account prefix, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	rec = doJSON(t, h, "GET", "/api/v1/releases/latest", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("releases/latest failed: %d %s", rec.Code, rec.Body.String())
	}
	var rel api.ReleaseSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &rel); err != nil {
		t.Fatalf("decode release summary: %v", err)
	}
	if rel.LatestVersion != "1.7.8-99-20261203" {
		t.Fatalf("unexpected latest_version: %q", rel.LatestVersion)
	}
	if rel.Downloads["windows-x64"].Filename != "crossdesk-win-x64.exe" {
		t.Fatalf("unexpected windows download: %+v", rel.Downloads["windows-x64"])
	}
}

func TestRealtimeSSEPushOnHeartbeatAndOffline(t *testing.T) {
	srv, _ := newTestEnv(t)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, token string, body any) *http.Response {
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, ts.URL+path, r)
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("do req: %v", err)
		}
		return resp
	}

	resp := doReq("POST", "/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "admin123456",
	})
	var login struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&login)
	resp.Body.Close()
	if login.AccessToken == "" {
		t.Fatalf("expected admin login token")
	}

	resp = doReq("POST", "/api/v1/devices/bind", login.AccessToken, map[string]any{
		"device_id": "555666777",
		"hostname":  "Office-PC",
		"os":        "windows",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bind failed: %d", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+login.AccessToken)
	sseResp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("connect sse: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 SSE, got %d", sseResp.StatusCode)
	}

	reader := bufio.NewReader(sseResp.Body)
	readEvent := func() struct {
		Reason  string `json:"reason"`
		Devices []struct {
			DeviceID     string `json:"device_id"`
			OnlineRecent bool   `json:"online_recent"`
			InControl    bool   `json:"in_control"`
			ControlledBy string `json:"controlled_by"`
		} `json:"devices"`
	} {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read sse line: %v", err)
			}
			if strings.HasPrefix(line, "data: ") {
				var evt struct {
					Reason  string `json:"reason"`
					Devices []struct {
						DeviceID     string `json:"device_id"`
						OnlineRecent bool   `json:"online_recent"`
						InControl    bool   `json:"in_control"`
						ControlledBy string `json:"controlled_by"`
					} `json:"devices"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &evt); err != nil {
					t.Fatalf("unmarshal sse: %v", err)
				}
				return evt
			}
		}
	}

	initial := readEvent()
	if initial.Reason != "initial" || len(initial.Devices) != 1 || !initial.Devices[0].OnlineRecent {
		t.Fatalf("unexpected initial SSE event: %+v", initial)
	}

	// Heartbeat flips in_control=true -> immediate SSE push
	resp = doReq("POST", "/api/v1/devices/555666777/heartbeat", login.AccessToken, map[string]any{
		"in_control":    true,
		"controlled_by": "Laptop-Mac",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat failed: %d", resp.StatusCode)
	}
	hbEvt := readEvent()
	if hbEvt.Reason != "heartbeat" || !hbEvt.Devices[0].InControl || hbEvt.Devices[0].ControlledBy != "Laptop-Mac" {
		t.Fatalf("expected immediate heartbeat SSE push, got %+v", hbEvt)
	}

	// Graceful offline -> immediate SSE push clearing online_recent & in_control
	resp = doReq("POST", "/api/v1/devices/555666777/offline", login.AccessToken, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("offline failed: %d", resp.StatusCode)
	}
	offEvt := readEvent()
	if offEvt.Reason != "offline" || offEvt.Devices[0].OnlineRecent || offEvt.Devices[0].InControl {
		t.Fatalf("expected immediate offline SSE push, got %+v", offEvt)
	}
}

func TestReleaseDownloadAccelerationProxy(t *testing.T) {
	const binaryPayload = "CROSSDESK-FAKE-INSTALLER-PAYLOAD-0123456789"
	var rawManifest string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest/download/version.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(rawManifest))
		case "/releases/download/v1.7.8-32/crossdesk-win-x64-v1.7.8-32.exe":
			http.Redirect(w, r, "/cdn/crossdesk-win-x64-v1.7.8-32.exe", http.StatusFound)
		case "/cdn/crossdesk-win-x64-v1.7.8-32.exe":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Accept-Ranges", "bytes")
			if r.Header.Get("Range") == "bytes=0-8" {
				w.Header().Set("Content-Range", "bytes 0-8/43")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write([]byte(binaryPayload[:9]))
				return
			}
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(binaryPayload))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	rawManifest = `{
		"latest_version": "1.7.8-32",
		"version": "1.7.8-32",
		"releaseDate": "2026-12-04",
		"releaseNotes": "Proxy test",
		"downloads": {
			"windows-x64": {
				"url": "https://github.com/FrierenXd/crossdesk/releases/download/v1.7.8-32/crossdesk-win-x64-v1.7.8-32.exe",
				"filename": "crossdesk-win-x64-v1.7.8-32.exe",
				"version": "1.7.8-32",
				"releaseDate": "2026-12-04",
				"size": 43,
				"sha256": "deadbeef",
				"update": {
					"payload": "{\"signed\":true}",
					"signature": "abcd"
				}
			}
		}
	}`

	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cm := crypto.NewManager("test-secret-key-at-least-32-chars-long")
	cfg := &config.Config{
		AccessTokenTTL:         time.Hour,
		RefreshTokenTTL:        24 * time.Hour,
		TrustProxy:             true,
		ReleaseManifestURL:     upstream.URL + "/releases/latest/download/version.json",
		ReleaseDownloadBaseURL: upstream.URL + "/releases/download",
		PublicBaseURL:          "https://uu.chengyifei.top",
	}
	srv := api.NewServer(cfg, st, cm)
	h := srv.Handler()

	// 1. /api/v1/releases/latest returns accelerated url + direct_url fallback
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/releases/latest", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for latest release, got %d: %s", rec.Code, rec.Body.String())
	}
	var summary api.ReleaseSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	win := summary.Downloads["windows-x64"]
	wantAccel := "https://uu.chengyifei.top/downloads/v1.7.8-32/crossdesk-win-x64-v1.7.8-32.exe"
	wantDirect := "https://github.com/FrierenXd/crossdesk/releases/download/v1.7.8-32/crossdesk-win-x64-v1.7.8-32.exe"
	if win.URL != wantAccel || win.DirectURL != wantDirect {
		t.Fatalf("unexpected download urls: url=%q direct=%q", win.URL, win.DirectURL)
	}

	// 2. /downloads/latest/version.json returns exact raw bytes (preserving Ed25519 signed payload)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/downloads/latest/version.json", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != rawManifest {
		t.Fatalf("expected raw version.json bytes, got code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. /downloads/{tag}/{filename} follows redirect & streams full payload
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/downloads/v1.7.8-32/crossdesk-win-x64-v1.7.8-32.exe", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != binaryPayload {
		t.Fatalf("expected proxied binary payload, got code=%d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "crossdesk-win-x64-v1.7.8-32.exe") {
		t.Fatalf("missing Content-Disposition header: %q", rec.Header().Get("Content-Disposition"))
	}

	// 4. Range requests are forwarded across redirects
	rangeReq := httptest.NewRequest("GET", "/downloads/v1.7.8-32/crossdesk-win-x64-v1.7.8-32.exe", nil)
	rangeReq.Header.Set("Range", "bytes=0-8")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rangeReq)
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "CROSSDESK" {
		t.Fatalf("expected 206 partial content, got code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 5. Reject non-crossdesk / disallowed files to prevent open-proxy abuse
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/downloads/v1.7.8-32/evil.sh", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for disallowed filename, got %d", rec.Code)
	}
}

func TestUserMaxBitrateAdminAndSSE(t *testing.T) {
	srv, _ := newTestEnv(t)
	t.Cleanup(srv.Close)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	h := srv.Handler()

	// 1. Admin login returns default 20 Mbps max_bitrate_bps.
	rec := doJSON(t, h, "POST", "/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "admin123456",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rec.Code, rec.Body.String())
	}
	var adminAuth struct {
		AccessToken string     `json:"access_token"`
		User        store.User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &adminAuth); err != nil {
		t.Fatalf("decode admin login: %v", err)
	}
	if adminAuth.User.MaxBitrateBps != store.DefaultUserMaxBitrateBps {
		t.Fatalf("expected default max_bitrate_bps=%d, got %d", store.DefaultUserMaxBitrateBps, adminAuth.User.MaxBitrateBps)
	}

	// 2. Reject invalid max_bitrate_bps on create.
	rec = doJSON(t, h, "POST", "/api/v1/admin/users", adminAuth.AccessToken, map[string]any{
		"username":        "badcap",
		"password":        "password123",
		"max_bitrate_bps": 100000,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for too-low max_bitrate_bps, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, "POST", "/api/v1/admin/users", adminAuth.AccessToken, map[string]any{
		"username":        "badcap2",
		"password":        "password123",
		"max_bitrate_bps": 200000000,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for too-high max_bitrate_bps, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Create member with custom 12 Mbps max bitrate.
	rec = doJSON(t, h, "POST", "/api/v1/admin/users", adminAuth.AccessToken, map[string]any{
		"username":        "bob",
		"display_name":    "Bob",
		"password":        "password123",
		"role":            "user",
		"max_bitrate_bps": 12000000,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bob failed: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		User store.User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created user: %v", err)
	}
	if created.User.MaxBitrateBps != 12000000 {
		t.Fatalf("expected created max_bitrate_bps=12000000, got %d", created.User.MaxBitrateBps)
	}

	// 4. Bob logs in and opens SSE /api/v1/events stream.
	rec = doJSON(t, h, "POST", "/api/v1/auth/login", "", map[string]any{
		"username": "bob",
		"password": "password123",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bob login failed: %d %s", rec.Code, rec.Body.String())
	}
	var bobAuth struct {
		AccessToken string     `json:"access_token"`
		User        store.User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bobAuth); err != nil {
		t.Fatalf("decode bob login: %v", err)
	}
	if bobAuth.User.MaxBitrateBps != 12000000 {
		t.Fatalf("expected bob login max_bitrate_bps=12000000, got %d", bobAuth.User.MaxBitrateBps)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatalf("new sse request: %v", err)
	}
	sseReq.Header.Set("Authorization", "Bearer "+bobAuth.AccessToken)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("open sse: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for sse, got %d", sseResp.StatusCode)
	}

	reader := bufio.NewReader(sseResp.Body)
	readEvent := func() (string, string) {
		var ev, data string
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read sse line: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if ev != "" || data != "" {
					return ev, data
				}
				continue
			}
			if strings.HasPrefix(line, "event:") {
				ev = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
	}

	// Consume initial devices snapshot.
	if ev, _ := readEvent(); ev != "devices" {
		t.Fatalf("expected initial devices event, got %q", ev)
	}

	// 5. Admin updates Bob's max bitrate to 50 Mbps -> SSE pushes profile event immediately.
	rec = doJSON(t, h, "PATCH", "/api/v1/admin/users/"+strconv.FormatInt(created.User.ID, 10), adminAuth.AccessToken, map[string]any{
		"max_bitrate_bps": 50000000,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update bob bitrate failed: %d %s", rec.Code, rec.Body.String())
	}

	ev, data := readEvent()
	if ev != "profile" {
		t.Fatalf("expected profile SSE event, got %q (%s)", ev, data)
	}
	var profileEvent struct {
		Reason string     `json:"reason"`
		User   store.User `json:"user"`
	}
	if err := json.Unmarshal([]byte(data), &profileEvent); err != nil {
		t.Fatalf("decode profile sse event: %v", err)
	}
	if profileEvent.User.MaxBitrateBps != 50000000 {
		t.Fatalf("expected SSE user max_bitrate_bps=50000000, got %d", profileEvent.User.MaxBitrateBps)
	}

	// 6. /auth/me reflects updated 50 Mbps.
	rec = doJSON(t, h, "GET", "/api/v1/auth/me", bobAuth.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob /me failed: %d %s", rec.Code, rec.Body.String())
	}
	var meResp struct {
		User store.User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode /me: %v", err)
	}
	if meResp.User.MaxBitrateBps != 50000000 {
		t.Fatalf("expected /me max_bitrate_bps=50000000, got %d", meResp.User.MaxBitrateBps)
	}

	// 7. Admin user list includes max_bitrate_bps.
	rec = doJSON(t, h, "GET", "/api/v1/admin/users", adminAuth.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin list users failed: %d %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Users []store.User `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list users: %v", err)
	}
	foundBob := false
	for _, u := range listResp.Users {
		if u.Username == "bob" {
			foundBob = true
			if u.MaxBitrateBps != 50000000 {
				t.Fatalf("expected listed bob max_bitrate_bps=50000000, got %d", u.MaxBitrateBps)
			}
		}
	}
	if !foundBob {
		t.Fatalf("bob missing from admin user list")
	}
}
