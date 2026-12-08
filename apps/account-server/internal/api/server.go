package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/config"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

const ServerVersion = "1.0.0"

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)

type contextKey string

const userContextKey contextKey = "auth_user"

type Server struct {
	cfg      *config.Config
	store    *store.Store
	crypto   *crypto.Manager
	mux      *http.ServeMux
	limiter  *rateLimiter
	releases *releaseCache
	hub      *eventHub
	gateway  *signalGateway
	relays   *relayManager
	deploys  *relayDeployManager
}

func NewServer(cfg *config.Config, st *store.Store, cm *crypto.Manager) *Server {
	s := &Server{
		cfg:      cfg,
		store:    st,
		crypto:   cm,
		mux:      http.NewServeMux(),
		limiter:  newRateLimiter(30, time.Minute),
		releases: newReleaseCache(),
		hub:      newEventHub(),
		gateway:  newSignalGateway(),
		relays:   newRelayManager(st, cm, cfg.RelayCredentialTTL, cfg.RelayProbeInterval, cfg.RelayMaxICENodes),
		deploys:  newRelayDeployManager(),
	}
	if cfg.MasterRelayHost != "" && cfg.MasterRelaySecret != "" {
		if err := s.relays.EnsureMasterRelayNode(
			context.Background(),
			cfg.MasterRelayHost,
			cfg.MasterRelayPort,
			cfg.MasterRelaySecret,
			cfg.MasterRelayName,
			cfg.MasterRelayRegion,
			cfg.MasterRelayPriority,
		); err != nil {
			log.Printf("relay-manager auto-register master node failed: %v", err)
		}
	}
	s.registerRoutes()
	s.startExpiryWatcher()
	return s
}

func (s *Server) Close() {
	if s.relays != nil {
		s.relays.Close()
	}
	if s.gateway != nil {
		s.gateway.CloseAll()
	}
	if s.hub != nil {
		s.hub.Close()
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /", s.handleRootRedirect)
	s.mux.HandleFunc("GET /portal", s.handlePortalUI)
	s.mux.HandleFunc("GET /portal/", s.handlePortalUI)
	s.mux.HandleFunc("GET /admin", s.handleAdminUI)
	s.mux.HandleFunc("GET /admin/", s.handleAdminUI)

	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/releases/latest", s.handleLatestRelease)
	s.mux.HandleFunc("GET /downloads/latest/version.json", s.handleDownloadManifest)
	s.mux.HandleFunc("GET /downloads/{tag}/{filename}", s.handleDownloadProxy)
	s.mux.HandleFunc("GET /relay-node/install.sh", s.handleRelayInstallScript)
	s.mux.HandleFunc("GET /api/v1/events", s.handleEvents)
	s.mux.HandleFunc("GET /signal", s.handleSignalGateway)
	s.mux.HandleFunc("GET /api/v1/relay-nodes", s.handleClientListRelayNodes)
	s.mux.HandleFunc("POST /api/v1/relay-probes", s.handleClientReportRelayProbes)

	// Auth endpoints (public registration is closed; register requires invite_code)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.rateLimit(s.handleLogin))
	s.mux.HandleFunc("POST /api/v1/auth/register", s.rateLimit(s.handleRegister))
	s.mux.HandleFunc("POST /api/v1/auth/refresh", s.rateLimit(s.handleRefresh))
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	s.mux.HandleFunc("POST /api/v1/auth/change-password", s.requireAuth(s.handleChangePassword))

	// Device endpoints
	s.mux.HandleFunc("GET /api/v1/devices", s.requireAuth(s.handleListDevices))
	s.mux.HandleFunc("POST /api/v1/devices", s.requireAuth(s.handleAddDevice))
	s.mux.HandleFunc("POST /api/v1/devices/bind", s.requireAuth(s.handleBindDevice))
	s.mux.HandleFunc("PATCH /api/v1/devices/{device_id}", s.requireAuth(s.handleUpdateDevice))
	s.mux.HandleFunc("DELETE /api/v1/devices/{device_id}", s.requireAuth(s.handleDeleteDevice))
	s.mux.HandleFunc("POST /api/v1/devices/{device_id}/connect-credential", s.requireAuth(s.handleConnectCredential))
	s.mux.HandleFunc("POST /api/v1/devices/{device_id}/heartbeat", s.requireAuth(s.handleHeartbeat))
	s.mux.HandleFunc("POST /api/v1/devices/{device_id}/offline", s.requireAuth(s.handleDeviceOffline))

	// Admin endpoints
	s.mux.HandleFunc("GET /api/v1/admin/users", s.requireAdmin(s.handleAdminListUsers))
	s.mux.HandleFunc("POST /api/v1/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	s.mux.HandleFunc("PATCH /api/v1/admin/users/{id}", s.requireAdmin(s.handleAdminUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/admin/users/{id}", s.requireAdmin(s.handleAdminDeleteUser))
	s.mux.HandleFunc("POST /api/v1/admin/users/{id}/reset-relay-token", s.requireAdmin(s.handleAdminResetUserRelayToken))
	s.mux.HandleFunc("GET /api/v1/admin/invites", s.requireAdmin(s.handleAdminListInvites))
	s.mux.HandleFunc("POST /api/v1/admin/invites", s.requireAdmin(s.handleAdminCreateInvite))
	s.mux.HandleFunc("DELETE /api/v1/admin/invites/{code}", s.requireAdmin(s.handleAdminRevokeInvite))
	s.mux.HandleFunc("GET /api/v1/admin/devices", s.requireAdmin(s.handleAdminListDevices))
	s.mux.HandleFunc("GET /api/v1/admin/signal-gateway", s.requireAdmin(s.handleAdminGetSignalGateway))
	s.mux.HandleFunc("PATCH /api/v1/admin/signal-gateway", s.requireAdmin(s.handleAdminUpdateSignalGateway))
	s.mux.HandleFunc("GET /api/v1/admin/relay-nodes", s.requireAdmin(s.handleAdminListRelayNodes))
	s.mux.HandleFunc("POST /api/v1/admin/relay-nodes", s.requireAdmin(s.handleAdminCreateRelayNode))
	s.mux.HandleFunc("POST /api/v1/admin/relay-nodes/generate-secret", s.requireAdmin(s.handleAdminGenerateRelaySecret))
	s.mux.HandleFunc("POST /api/v1/admin/relay-nodes/ssh-deploy", s.requireAdmin(s.handleAdminSSHDeployRelayNode))
	s.mux.HandleFunc("GET /api/v1/admin/relay-deploy-jobs", s.requireAdmin(s.handleAdminListDeployJobs))
	s.mux.HandleFunc("GET /api/v1/admin/relay-deploy-jobs/{id}", s.requireAdmin(s.handleAdminGetDeployJob))
	s.mux.HandleFunc("PATCH /api/v1/admin/relay-nodes/{id}", s.requireAdmin(s.handleAdminUpdateRelayNode))
	s.mux.HandleFunc("DELETE /api/v1/admin/relay-nodes/{id}", s.requireAdmin(s.handleAdminDeleteRelayNode))
	s.mux.HandleFunc("POST /api/v1/admin/relay-nodes/{id}/probe", s.requireAdmin(s.handleAdminProbeRelayNode))
	s.mux.HandleFunc("GET /api/v1/admin/relay-nodes/{id}/install-command", s.requireAdmin(s.handleAdminRelayNodeInstallCommand))
}

func (s *Server) handleRootRedirect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	if strings.TrimSpace(r.Header.Get("X-Forwarded-Prefix")) == "/account" {
		http.Redirect(w, r, "admin", http.StatusFound)
		return
	}
	s.handlePortalUI(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "ok",
		"version":             ServerVersion,
		"public_registration": false,
	})
}

// --- Auth handlers ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DeviceLabel string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "username and password are required")
		return
	}

	user, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil || !crypto.VerifyPassword(user.PasswordHash, req.Password) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if user.Disabled {
		writeError(w, http.StatusForbidden, "account_disabled", "account is disabled")
		return
	}

	_ = s.store.TouchUserLogin(r.Context(), user.ID)
	resp, err := s.issueTokenPair(r.Context(), user, req.DeviceLabel)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", "failed to issue token")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		InviteCode  string `json:"invite_code"`
		DeviceLabel string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.InviteCode = strings.TrimSpace(req.InviteCode)

	if req.InviteCode == "" {
		writeError(w, http.StatusForbidden, "invite_required", "public registration is disabled; an invite code is required")
		return
	}
	if !usernamePattern.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "invalid_username", "username must be 3-32 chars [a-z0-9_.-]")
		return
	}
	if len(req.Password) < 6 || len(req.Password) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_password", "password must be 6-128 characters")
		return
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hash_error", "failed to hash password")
		return
	}

	user, err := s.store.RegisterWithInvite(r.Context(), req.Username, req.DisplayName, hash, req.InviteCode)
	if errors.Is(err, store.ErrInvalidInvite) {
		writeError(w, http.StatusForbidden, "invalid_invite", "invite code is invalid, expired, revoked, or exhausted")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "username_exists", "username already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "register_failed", "failed to register account")
		return
	}

	_ = s.store.TouchUserLogin(r.Context(), user.ID)
	resp, err := s.issueTokenPair(r.Context(), user, req.DeviceLabel)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", "failed to issue token")
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
		DeviceLabel  string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "refresh_token is required")
		return
	}
	hash := crypto.SHA256Hex(req.RefreshToken)
	rt, err := s.store.GetRefreshTokenByHash(r.Context(), hash)
	if err != nil || rt.Revoked || time.Now().Unix() > rt.ExpiresAt {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "refresh token is invalid or expired")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), rt.UserID)
	if err != nil || user.Disabled {
		writeError(w, http.StatusForbidden, "account_disabled", "account is disabled or removed")
		return
	}

	_ = s.store.RevokeRefreshTokenByHash(r.Context(), hash)
	label := req.DeviceLabel
	if label == "" {
		label = rt.DeviceLabel
	}
	resp, err := s.issueTokenPair(r.Context(), user, label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", "failed to refresh token")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = decodeJSON(r, &req)
	if strings.TrimSpace(req.RefreshToken) != "" {
		_ = s.store.RevokeRefreshTokenByHash(r.Context(), crypto.SHA256Hex(req.RefreshToken))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":        user,
		"relay_token": user.RelayToken,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !crypto.VerifyPassword(user.PasswordHash, req.OldPassword) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "old password is incorrect")
		return
	}
	if len(req.NewPassword) < 6 || len(req.NewPassword) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_password", "new password must be 6-128 characters")
		return
	}
	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hash_error", "failed to hash password")
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), user.ID, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed", "failed to update password")
		return
	}
	_ = s.store.RevokeAllUserTokens(r.Context(), user.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Device handlers ---

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	devices, err := s.store.ListUserDevices(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list devices")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleBindDevice(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		DeviceID       string `json:"device_id"`
		Alias          string `json:"alias"`
		Hostname       string `json:"hostname"`
		OS             string `json:"os"`
		GroupName      string `json:"group_name"`
		AccessPassword string `json:"access_password"`
		Force          bool   `json:"force"`
		InControl      bool   `json:"in_control"`
		ControlledBy   string `json:"controlled_by"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	deviceID := crypto.NormalizeDeviceID(req.DeviceID)
	if len(deviceID) < 6 || len(deviceID) > 32 {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "invalid device_id")
		return
	}
	var encPwd string
	hasPwd := false
	if req.AccessPassword != "" {
		var err error
		encPwd, err = s.crypto.EncryptSecret(req.AccessPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt_error", "failed to encrypt credential")
			return
		}
		hasPwd = true
	}
	dev, err := s.store.BindOwnedDevice(
		r.Context(),
		user.ID,
		deviceID,
		strings.TrimSpace(req.Alias),
		strings.TrimSpace(req.Hostname),
		strings.TrimSpace(req.OS),
		strings.TrimSpace(req.GroupName),
		encPwd,
		hasPwd,
		req.Force,
		req.InControl,
		strings.TrimSpace(req.ControlledBy),
	)
	if errors.Is(err, store.ErrDeviceOwnedOther) {
		writeError(w, http.StatusConflict, "device_owned_by_other", "device is already bound to another user")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "bind_failed", "failed to bind device")
		return
	}
	s.notifyDeviceOwners(r.Context(), deviceID, user.ID, "bind")
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleAddDevice(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		DeviceID       string `json:"device_id"`
		Alias          string `json:"alias"`
		GroupName      string `json:"group_name"`
		OS             string `json:"os"`
		AccessPassword string `json:"access_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	deviceID := crypto.NormalizeDeviceID(req.DeviceID)
	if len(deviceID) < 6 || len(deviceID) > 32 {
		writeError(w, http.StatusBadRequest, "invalid_device_id", "invalid device_id")
		return
	}
	var encPwd string
	hasPwd := false
	if req.AccessPassword != "" {
		var err error
		encPwd, err = s.crypto.EncryptSecret(req.AccessPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt_error", "failed to encrypt credential")
			return
		}
		hasPwd = true
	}
	dev, err := s.store.UpsertSavedDevice(
		r.Context(),
		user.ID,
		deviceID,
		strings.TrimSpace(req.Alias),
		strings.TrimSpace(req.GroupName),
		strings.TrimSpace(req.OS),
		encPwd,
		hasPwd,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "failed to save device")
		return
	}
	s.notifyUserDevices(r.Context(), user.ID, "add")
	writeJSON(w, http.StatusCreated, map[string]any{"device": dev})
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	deviceID := crypto.NormalizeDeviceID(r.PathValue("device_id"))
	var req struct {
		Alias          *string `json:"alias"`
		GroupName      *string `json:"group_name"`
		OS             *string `json:"os"`
		AccessPassword *string `json:"access_password"`
		ClearPassword  bool    `json:"clear_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var encPtr *string
	if req.AccessPassword != nil && *req.AccessPassword != "" {
		enc, err := s.crypto.EncryptSecret(*req.AccessPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt_error", "failed to encrypt credential")
			return
		}
		encPtr = &enc
	}
	dev, err := s.store.UpdateUserDevice(r.Context(), user.ID, deviceID, req.Alias, req.GroupName, req.OS, encPtr, req.ClearPassword)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed", "failed to update device")
		return
	}
	s.notifyUserDevices(r.Context(), user.ID, "update")
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	deviceID := crypto.NormalizeDeviceID(r.PathValue("device_id"))
	if err := s.store.DeleteUserDevice(r.Context(), user.ID, deviceID); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "device not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", "failed to delete device")
		return
	}
	s.notifyUserDevices(r.Context(), user.ID, "delete")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleConnectCredential(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	deviceID := crypto.NormalizeDeviceID(r.PathValue("device_id"))
	dev, err := s.store.GetUserDevice(r.Context(), user.ID, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load_failed", "failed to load device")
		return
	}
	password := ""
	if dev.HasPassword && dev.EncryptedPassword != "" {
		password, err = s.crypto.DecryptSecret(dev.EncryptedPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "decrypt_error", "failed to decrypt credential")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":       dev.DeviceID,
		"alias":           dev.Alias,
		"relation":        dev.Relation,
		"has_password":    password != "",
		"access_password": password,
	})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	deviceID := crypto.NormalizeDeviceID(r.PathValue("device_id"))
	var req struct {
		Hostname       string                  `json:"hostname"`
		OS             string                  `json:"os"`
		AccessPassword string                  `json:"access_password"`
		InControl      *bool                   `json:"in_control"`
		ControlledBy   *string                 `json:"controlled_by"`
		RelayProbes    []ClientRelayProbeInput `json:"relay_probes"`
	}
	_ = decodeJSON(r, &req)
	if len(req.RelayProbes) > 0 && s.relays != nil {
		if len(req.RelayProbes) > 64 {
			req.RelayProbes = req.RelayProbes[:64]
		}
		s.relays.RecordClientProbes(deviceID, s.clientIP(r), req.RelayProbes)
	}
	var encPtr *string
	if req.AccessPassword != "" {
		enc, err := s.crypto.EncryptSecret(req.AccessPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt_error", "failed to encrypt credential")
			return
		}
		encPtr = &enc
	}
	prev, _ := s.store.GetUserDevice(r.Context(), user.ID, deviceID)
	dev, err := s.store.HeartbeatDevice(r.Context(), user.ID, deviceID, strings.TrimSpace(req.Hostname), strings.TrimSpace(req.OS), encPtr, req.InControl, req.ControlledBy)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "device not bound")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "heartbeat_failed", "failed to update heartbeat")
		return
	}
	changed := prev == nil ||
		!prev.OnlineRecent ||
		prev.InControl != dev.InControl ||
		prev.ControlledBy != dev.ControlledBy ||
		prev.Hostname != dev.Hostname ||
		prev.OS != dev.OS
	if changed {
		s.notifyDeviceOwners(r.Context(), deviceID, user.ID, "heartbeat")
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleDeviceOffline(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	deviceID := crypto.NormalizeDeviceID(r.PathValue("device_id"))
	if err := s.store.MarkDeviceOffline(r.Context(), user.ID, deviceID); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "device not bound")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "offline_failed", "failed to mark device offline")
		return
	}
	s.notifyDeviceOwners(r.Context(), deviceID, user.ID, "offline")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Admin handlers ---

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username      string `json:"username"`
		DisplayName   string `json:"display_name"`
		Password      string `json:"password"`
		Role          string `json:"role"`
		MaxBitrateBps *int   `json:"max_bitrate_bps"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernamePattern.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "invalid_username", "username must be 3-32 chars [a-z0-9_.-]")
		return
	}
	if len(req.Password) < 6 || len(req.Password) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_password", "password must be 6-128 characters")
		return
	}
	maxBitrateBps := store.DefaultUserMaxBitrateBps
	if req.MaxBitrateBps != nil {
		if !store.ValidUserMaxBitrateBps(*req.MaxBitrateBps) {
			writeError(w, http.StatusBadRequest, "invalid_max_bitrate", "max_bitrate_bps must be between 300000 and 100000000")
			return
		}
		maxBitrateBps = *req.MaxBitrateBps
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hash_error", "failed to hash password")
		return
	}
	user, err := s.store.CreateUserWithMaxBitrate(r.Context(), req.Username, strings.TrimSpace(req.DisplayName), hash, req.Role, maxBitrateBps)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "username_exists", "username already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create_failed", "failed to create user")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": user})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	targetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || targetID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	var req struct {
		DisplayName   *string `json:"display_name"`
		Role          *string `json:"role"`
		Disabled      *bool   `json:"disabled"`
		Password      *string `json:"password"`
		MaxBitrateBps *int    `json:"max_bitrate_bps"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if targetID == actor.ID && req.Disabled != nil && *req.Disabled {
		writeError(w, http.StatusBadRequest, "cannot_disable_self", "cannot disable your own admin account")
		return
	}
	if req.MaxBitrateBps != nil && !store.ValidUserMaxBitrateBps(*req.MaxBitrateBps) {
		writeError(w, http.StatusBadRequest, "invalid_max_bitrate", "max_bitrate_bps must be between 300000 and 100000000")
		return
	}
	var hashPtr *string
	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < 6 || len(*req.Password) > 128 {
			writeError(w, http.StatusBadRequest, "invalid_password", "password must be 6-128 characters")
			return
		}
		hash, err := crypto.HashPassword(*req.Password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "hash_error", "failed to hash password")
			return
		}
		hashPtr = &hash
	}
	user, err := s.store.UpdateUserAdmin(r.Context(), targetID, req.DisplayName, req.Role, req.Disabled, hashPtr, req.MaxBitrateBps)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed", "failed to update user")
		return
	}
	if user.Disabled && s.gateway != nil {
		s.gateway.DisconnectUser(user.ID)
	}
	if !user.Disabled {
		s.notifyUserProfile(user, "admin_update")
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	targetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || targetID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if targetID == actor.ID {
		writeError(w, http.StatusBadRequest, "cannot_delete_self", "cannot delete your own admin account")
		return
	}
	if err := s.store.DeleteUser(r.Context(), targetID); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", "failed to delete user")
		return
	}
	if s.gateway != nil {
		s.gateway.DisconnectUser(targetID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminListInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := s.store.ListInvites(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list invites")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": invites})
}

func (s *Server) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	var req struct {
		Note         string `json:"note"`
		Role         string `json:"role"`
		MaxUses      int    `json:"max_uses"`
		ExpiresHours int    `json:"expires_hours"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	code, err := crypto.GenerateInviteCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "code_gen_error", "failed to generate invite code")
		return
	}
	var expiresAt int64
	if req.ExpiresHours > 0 {
		expiresAt = time.Now().Add(time.Duration(req.ExpiresHours) * time.Hour).Unix()
	}
	inv, err := s.store.CreateInvite(r.Context(), store.InviteCode{
		Code:      code,
		Note:      strings.TrimSpace(req.Note),
		Role:      req.Role,
		MaxUses:   req.MaxUses,
		ExpiresAt: expiresAt,
		CreatedBy: actor.ID,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create_failed", "failed to create invite code")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"invite": inv})
}

func (s *Server) handleAdminRevokeInvite(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	if err := s.store.RevokeInvite(r.Context(), code); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "invite code not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "revoke_failed", "failed to revoke invite")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.store.ListAllDevicesAdmin(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_failed", "failed to list devices")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

// --- Middleware & helpers ---

func (s *Server) issueTokenPair(ctx context.Context, user *store.User, deviceLabel string) (map[string]any, error) {
	accessToken, err := s.crypto.SignAccessToken(user.ID, user.Username, user.Role, s.cfg.AccessTokenTTL)
	if err != nil {
		return nil, err
	}
	refreshToken, err := crypto.RandomHex(32)
	if err != nil {
		return nil, err
	}
	tokenID, err := crypto.RandomHex(16)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	err = s.store.SaveRefreshToken(ctx, store.RefreshToken{
		ID:          tokenID,
		UserID:      user.ID,
		TokenHash:   crypto.SHA256Hex(refreshToken),
		DeviceLabel: strings.TrimSpace(deviceLabel),
		ExpiresAt:   now.Add(s.cfg.RefreshTokenTTL).Unix(),
		CreatedAt:   now.Unix(),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"relay_token":   user.RelayToken,
		"expires_in":    int(s.cfg.AccessTokenTTL.Seconds()),
		"user":          user,
	}, nil
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		token := strings.TrimSpace(authHeader[7:])
		claims, err := s.crypto.ParseAccessToken(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_token", "access token is invalid or expired")
			return
		}
		user, err := s.store.GetUserByID(r.Context(), claims.UserID)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "user_not_found", "user no longer exists")
			return
		}
		if user.Disabled {
			writeError(w, http.StatusForbidden, "account_disabled", "account is disabled")
			return
		}
		ctx := context.WithValue(r.Context(), userContextKey, user)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		user := currentUser(r)
		if user.Role != "admin" {
			writeError(w, http.StatusForbidden, "admin_required", "administrator permission required")
			return
		}
		next(w, r)
	})
}

func currentUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(userContextKey).(*store.User)
	return u
}

func (s *Server) rateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if !s.limiter.allow(ip) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests, please retry later")
			return
		}
		next(w, r)
	}
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
				return strings.TrimSpace(parts[0])
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": message,
	})
}

type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string][]time.Time
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string][]time.Time),
	}
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rl.window)
	entries := rl.buckets[key]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rl.limit {
		rl.buckets[key] = kept
		return false
	}
	rl.buckets[key] = append(kept, now)
	return true
}
