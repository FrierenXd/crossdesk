package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

var relayHostPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,240}$`)

func isValidRelayHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" || strings.ContainsAny(h, " /?@#\\") {
		return false
	}
	return relayHostPattern.MatchString(h)
}

// authorizeRelayClient allows either a logged-in Bearer user OR a valid SignalClientKey (?k= / X-CrossDesk-Client-Key).
func (s *Server) authorizeRelayClient(r *http.Request) (*store.User, bool) {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if claims, err := s.crypto.ParseAccessToken(token); err == nil {
			if u, err := s.store.GetUserByID(r.Context(), claims.UserID); err == nil && !u.Disabled {
				return u, true
			}
		}
	}
	clientKey := strings.TrimSpace(r.URL.Query().Get("k"))
	if clientKey == "" {
		clientKey = strings.TrimSpace(r.Header.Get("X-CrossDesk-Client-Key"))
	}
	if s.matchSignalClientKey(clientKey) {
		return nil, true
	}
	return nil, false
}

func (s *Server) handleClientListRelayNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeRelayClient(r); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	nodes := s.relays.ListPublicNodes()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":              nodes,
		"probe_interval_sec": 180,
	})
}

func (s *Server) handleClientReportRelayProbes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeRelayClient(r); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	var req struct {
		DeviceID string                  `json:"device_id"`
		Probes   []ClientRelayProbeInput `json:"probes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if len(req.Probes) > 64 {
		req.Probes = req.Probes[:64]
	}
	recorded := s.relays.RecordClientProbes(req.DeviceID, s.clientIP(r), req.Probes)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"recorded": recorded,
	})
}

func (s *Server) handleAdminListRelayNodes(w http.ResponseWriter, _ *http.Request) {
	nodes, recent := s.relays.ListAdminViews()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":          nodes,
		"recent_routes":  recent,
		"max_ice_nodes":  s.relays.maxICENodes,
		"cred_ttl_sec":   int(s.relays.credTTL.Seconds()),
		"active_enabled": s.relays.HasActiveNodes(),
	})
}

func (s *Server) handleAdminGenerateRelaySecret(w http.ResponseWriter, _ *http.Request) {
	secret, err := crypto.RandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "secret_failed", "failed to generate secret")
		return
	}
	nonceSecret, err := crypto.RandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "secret_failed", "failed to generate nonce secret")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_secret":  secret,
		"nonce_secret": nonceSecret,
	})
}

func (s *Server) handleAdminCreateRelayNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Region      string `json:"region"`
		Host        string `json:"host"`
		Port        int    `json:"port"`
		AuthSecret  string `json:"auth_secret"`
		SupportsUDP *bool  `json:"supports_udp"`
		SupportsTCP *bool  `json:"supports_tcp"`
		Enabled     *bool  `json:"enabled"`
		Priority    int    `json:"priority"`
		MaxSessions int    `json:"max_sessions"`
		Note        string `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Host = strings.TrimSpace(req.Host)
	req.AuthSecret = strings.TrimSpace(req.AuthSecret)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_name", "node name is required")
		return
	}
	if !isValidRelayHost(req.Host) {
		writeError(w, http.StatusBadRequest, "invalid_host", "host must be a valid IP or domain")
		return
	}
	if req.Port == 0 {
		req.Port = 3478
	}
	if req.Port < 1 || req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "invalid_port", "port must be 1..65535")
		return
	}
	if len(req.AuthSecret) < 8 {
		writeError(w, http.StatusBadRequest, "invalid_secret", "auth_secret must be at least 8 characters")
		return
	}
	udp := true
	if req.SupportsUDP != nil {
		udp = *req.SupportsUDP
	}
	tcp := true
	if req.SupportsTCP != nil {
		tcp = *req.SupportsTCP
	}
	if !udp && !tcp {
		writeError(w, http.StatusBadRequest, "invalid_transport", "at least one of UDP or TCP must be enabled")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	encSecret, err := s.crypto.EncryptSecret(req.AuthSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt_failed", "failed to encrypt auth secret")
		return
	}
	created, err := s.store.CreateRelayNode(r.Context(), store.RelayNode{
		Name:                req.Name,
		Region:              req.Region,
		Host:                req.Host,
		Port:                req.Port,
		EncryptedAuthSecret: encSecret,
		SupportsUDP:         udp,
		SupportsTCP:         tcp,
		Enabled:             enabled,
		Priority:            req.Priority,
		MaxSessions:         req.MaxSessions,
		Note:                req.Note,
	})
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "duplicate_node", fmt.Sprintf("relay node %s:%d already exists", req.Host, req.Port))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create_failed", "failed to create relay node")
		return
	}
	_ = s.relays.Reload(context.Background())
	if created.Enabled && s.relays.probeEvery > 0 {
		go s.relays.ProbeNode(created.ID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"node": created})
}

func (s *Server) handleAdminUpdateRelayNode(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid relay node id")
		return
	}
	var req struct {
		Name        *string `json:"name"`
		Region      *string `json:"region"`
		Host        *string `json:"host"`
		Port        *int    `json:"port"`
		AuthSecret  *string `json:"auth_secret"`
		SupportsUDP *bool   `json:"supports_udp"`
		SupportsTCP *bool   `json:"supports_tcp"`
		Enabled     *bool   `json:"enabled"`
		Priority    *int    `json:"priority"`
		MaxSessions *int    `json:"max_sessions"`
		Note        *string `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var encSecret string
	updateSecret := false
	if req.AuthSecret != nil && strings.TrimSpace(*req.AuthSecret) != "" {
		sVal := strings.TrimSpace(*req.AuthSecret)
		if len(sVal) < 8 {
			writeError(w, http.StatusBadRequest, "invalid_secret", "auth_secret must be at least 8 characters")
			return
		}
		enc, err := s.crypto.EncryptSecret(sVal)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt_failed", "failed to encrypt auth secret")
			return
		}
		encSecret = enc
		updateSecret = true
	}
	if req.Host != nil && !isValidRelayHost(*req.Host) {
		writeError(w, http.StatusBadRequest, "invalid_host", "host must be a valid IP or domain")
		return
	}
	if req.Port != nil && (*req.Port < 1 || *req.Port > 65535) {
		writeError(w, http.StatusBadRequest, "invalid_port", "port must be 1..65535")
		return
	}

	updated, err := s.store.UpdateRelayNode(r.Context(), id, func(n *store.RelayNode) {
		if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
			n.Name = strings.TrimSpace(*req.Name)
		}
		if req.Region != nil {
			n.Region = *req.Region
		}
		if req.Host != nil {
			n.Host = *req.Host
		}
		if req.Port != nil {
			n.Port = *req.Port
		}
		if updateSecret {
			n.EncryptedAuthSecret = encSecret
		}
		if req.SupportsUDP != nil {
			n.SupportsUDP = *req.SupportsUDP
		}
		if req.SupportsTCP != nil {
			n.SupportsTCP = *req.SupportsTCP
		}
		if req.Enabled != nil {
			n.Enabled = *req.Enabled
		}
		if req.Priority != nil {
			n.Priority = *req.Priority
		}
		if req.MaxSessions != nil {
			n.MaxSessions = *req.MaxSessions
		}
		if req.Note != nil {
			n.Note = *req.Note
		}
	})
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "relay node not found")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "duplicate_node", "relay node with this host and port already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed", "failed to update relay node")
		return
	}
	_ = s.relays.Reload(context.Background())
	if updated.Enabled && s.relays.probeEvery > 0 {
		go s.relays.ProbeNode(updated.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": updated})
}

func (s *Server) handleAdminDeleteRelayNode(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid relay node id")
		return
	}
	if err := s.store.DeleteRelayNode(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "relay node not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", "failed to delete relay node")
		return
	}
	_ = s.relays.Reload(context.Background())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminProbeRelayNode(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid relay node id")
		return
	}
	health, ok := s.relays.ProbeNode(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "relay node not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"health": health,
	})
}
