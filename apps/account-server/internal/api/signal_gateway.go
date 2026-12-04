package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

const (
	SignalAuthModeClientKey       = "client_key"
	SignalAuthModeAccountRequired = "account_required"

	settingKeySignalAuthMode = "signal_auth_mode"
)

type SignalConnectionView struct {
	ID          uint64 `json:"id"`
	UserID      int64  `json:"user_id,omitempty"`
	Username    string `json:"username,omitempty"`
	AuthMethod  string `json:"auth_method"`
	RemoteIP    string `json:"remote_ip"`
	ConnectedAt int64  `json:"connected_at"`
}

type activeSignalConn struct {
	view    SignalConnectionView
	closeFn func()
}

type signalGateway struct {
	mu                 sync.RWMutex
	nextID             uint64
	conns              map[uint64]*activeSignalConn
	acceptedTotal      uint64
	rejectedTotal      uint64
	lastRejectedAt     int64
	lastRejectedReason string
	lastRejectedIP     string
}

func newSignalGateway() *signalGateway {
	return &signalGateway{
		conns: make(map[uint64]*activeSignalConn),
	}
}

func (g *signalGateway) recordRejected(reason, ip string) {
	g.mu.Lock()
	g.rejectedTotal++
	g.lastRejectedAt = time.Now().Unix()
	g.lastRejectedReason = reason
	g.lastRejectedIP = ip
	g.mu.Unlock()
}

func (g *signalGateway) register(userID int64, username, authMethod, remoteIP string, closeFn func()) uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nextID++
	id := g.nextID
	g.acceptedTotal++
	g.conns[id] = &activeSignalConn{
		view: SignalConnectionView{
			ID:          id,
			UserID:      userID,
			Username:    username,
			AuthMethod:  authMethod,
			RemoteIP:    remoteIP,
			ConnectedAt: time.Now().Unix(),
		},
		closeFn: closeFn,
	}
	return id
}

func (g *signalGateway) unregister(id uint64) {
	g.mu.Lock()
	delete(g.conns, id)
	g.mu.Unlock()
}

func (g *signalGateway) DisconnectUser(userID int64) int {
	if userID <= 0 {
		return 0
	}
	var toClose []func()
	g.mu.RLock()
	for _, c := range g.conns {
		if c.view.UserID == userID {
			toClose = append(toClose, c.closeFn)
		}
	}
	g.mu.RUnlock()
	for _, fn := range toClose {
		fn()
	}
	return len(toClose)
}

func (g *signalGateway) DisconnectAnonymous() int {
	var toClose []func()
	g.mu.RLock()
	for _, c := range g.conns {
		if c.view.UserID == 0 {
			toClose = append(toClose, c.closeFn)
		}
	}
	g.mu.RUnlock()
	for _, fn := range toClose {
		fn()
	}
	return len(toClose)
}

func (g *signalGateway) CloseAll() {
	var toClose []func()
	g.mu.RLock()
	for _, c := range g.conns {
		toClose = append(toClose, c.closeFn)
	}
	g.mu.RUnlock()
	for _, fn := range toClose {
		fn()
	}
}

func (s *Server) currentSignalAuthMode(ctx context.Context) string {
	if val, ok, err := s.store.GetSetting(ctx, settingKeySignalAuthMode); err == nil && ok {
		if val == SignalAuthModeAccountRequired {
			return SignalAuthModeAccountRequired
		}
		if val == SignalAuthModeClientKey {
			return SignalAuthModeClientKey
		}
	}
	if s.cfg.SignalAuthMode == SignalAuthModeAccountRequired {
		return SignalAuthModeAccountRequired
	}
	return SignalAuthModeClientKey
}

func (s *Server) matchSignalClientKey(candidate string) bool {
	if candidate == "" || len(s.cfg.SignalClientKeys) == 0 {
		return false
	}
	candBytes := []byte(candidate)
	for _, key := range s.cfg.SignalClientKeys {
		if len(key) == 0 {
			continue
		}
		if subtle.ConstantTimeCompare(candBytes, []byte(key)) == 1 {
			return true
		}
	}
	return false
}

func isWebSocketUpgradeRequest(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, part := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			return true
		}
	}
	return false
}

func sanitizeHeaderValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(v))
}

func (s *Server) buildUpstreamUpgradeRequest(r *http.Request, remoteIP string) []byte {
	var buf bytes.Buffer
	buf.WriteString("GET / HTTP/1.1\r\n")
	host := sanitizeHeaderValue(s.cfg.SignalUpstreamHost)
	if host == "" {
		host = sanitizeHeaderValue(s.cfg.SignalUpstreamAddr)
	}
	fmt.Fprintf(&buf, "Host: %s\r\n", host)
	buf.WriteString("Upgrade: websocket\r\n")
	buf.WriteString("Connection: Upgrade\r\n")

	forwardHeaders := []string{
		"Sec-WebSocket-Key",
		"Sec-WebSocket-Version",
		"Sec-WebSocket-Protocol",
		"Sec-WebSocket-Extensions",
		"Origin",
		"User-Agent",
	}
	for _, name := range forwardHeaders {
		for _, v := range r.Header.Values(name) {
			cleaned := sanitizeHeaderValue(v)
			if cleaned != "" {
				fmt.Fprintf(&buf, "%s: %s\r\n", name, cleaned)
			}
		}
	}
	if remoteIP != "" {
		cleanedIP := sanitizeHeaderValue(remoteIP)
		fmt.Fprintf(&buf, "X-Real-IP: %s\r\n", cleanedIP)
		fmt.Fprintf(&buf, "X-Forwarded-For: %s\r\n", cleanedIP)
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func (s *Server) dialSignalUpstream() (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !s.cfg.SignalUpstreamTLS {
		return dialer.Dial("tcp", s.cfg.SignalUpstreamAddr)
	}
	serverName := ""
	if host, _, err := net.SplitHostPort(s.cfg.SignalUpstreamHost); err == nil {
		serverName = host
	} else {
		serverName = strings.TrimSpace(s.cfg.SignalUpstreamHost)
	}
	return tls.DialWithDialer(dialer, "tcp", s.cfg.SignalUpstreamAddr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
	})
}

func (s *Server) handleSignalGateway(w http.ResponseWriter, r *http.Request) {
	remoteIP := s.clientIP(r)
	if !isWebSocketUpgradeRequest(r) {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	clientKey := strings.TrimSpace(r.URL.Query().Get("k"))
	if clientKey == "" {
		clientKey = strings.TrimSpace(r.Header.Get("X-CrossDesk-Client-Key"))
	}
	relayToken := strings.TrimSpace(r.URL.Query().Get("rt"))
	if relayToken == "" {
		relayToken = strings.TrimSpace(r.Header.Get("X-CrossDesk-Relay-Token"))
	}

	mode := s.currentSignalAuthMode(r.Context())

	if !s.matchSignalClientKey(clientKey) {
		s.gateway.recordRejected("invalid_client_key", remoteIP)
		log.Printf("signal-gateway rejected ip=%s mode=%s reason=invalid_client_key", remoteIP, mode)
		writeError(w, http.StatusForbidden, "forbidden", "client authentication failed")
		return
	}

	var authedUser *store.User
	if relayToken != "" {
		u, err := s.store.GetUserByRelayToken(r.Context(), relayToken)
		if err == nil {
			if u.Disabled {
				s.gateway.recordRejected("account_disabled", remoteIP)
				log.Printf("signal-gateway rejected ip=%s mode=%s user=%s reason=account_disabled", remoteIP, mode, u.Username)
				writeError(w, http.StatusForbidden, "account_disabled", "account is disabled")
				return
			}
			authedUser = u
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "auth_error", "authentication lookup failed")
			return
		} else if mode == SignalAuthModeAccountRequired {
			s.gateway.recordRejected("invalid_relay_token", remoteIP)
			log.Printf("signal-gateway rejected ip=%s mode=%s reason=invalid_relay_token", remoteIP, mode)
			writeError(w, http.StatusForbidden, "invalid_relay_token", "valid account login is required")
			return
		}
	}

	if mode == SignalAuthModeAccountRequired && authedUser == nil {
		s.gateway.recordRejected("account_required", remoteIP)
		log.Printf("signal-gateway rejected ip=%s mode=%s reason=account_required", remoteIP, mode)
		writeError(w, http.StatusForbidden, "account_required", "account login is required to use relay")
		return
	}

	upstreamConn, err := s.dialSignalUpstream()
	if err != nil {
		log.Printf("signal-gateway upstream dial failed addr=%s err=%v", s.cfg.SignalUpstreamAddr, err)
		writeError(w, http.StatusBadGateway, "upstream_unavailable", "signaling upstream unavailable")
		return
	}

	upgradeReq := s.buildUpstreamUpgradeRequest(r, remoteIP)
	if _, err := upstreamConn.Write(upgradeReq); err != nil {
		_ = upstreamConn.Close()
		log.Printf("signal-gateway upstream handshake write failed err=%v", err)
		writeError(w, http.StatusBadGateway, "upstream_handshake_failed", "signaling handshake failed")
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		writeError(w, http.StatusInternalServerError, "hijack_unsupported", "websocket proxy unsupported")
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	_ = clientConn.SetDeadline(time.Time{})
	_ = upstreamConn.SetDeadline(time.Time{})

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = clientConn.Close()
			_ = upstreamConn.Close()
		})
	}

	var userID int64
	username := ""
	authMethod := "client_key"
	if authedUser != nil {
		userID = authedUser.ID
		username = authedUser.Username
		authMethod = "account_token"
	}
	connID := s.gateway.register(userID, username, authMethod, remoteIP, closeBoth)
	defer func() {
		closeBoth()
		s.gateway.unregister(connID)
	}()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstreamConn, clientRW.Reader)
		closeBoth()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstreamConn)
		closeBoth()
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (s *Server) handleAdminGetSignalGateway(w http.ResponseWriter, r *http.Request) {
	mode := s.currentSignalAuthMode(r.Context())
	s.gateway.mu.RLock()
	conns := make([]SignalConnectionView, 0, len(s.gateway.conns))
	accountCount := 0
	clientKeyOnlyCount := 0
	for _, c := range s.gateway.conns {
		conns = append(conns, c.view)
		if c.view.UserID > 0 {
			accountCount++
		} else {
			clientKeyOnlyCount++
		}
	}
	accepted := s.gateway.acceptedTotal
	rejected := s.gateway.rejectedTotal
	lastRejAt := s.gateway.lastRejectedAt
	lastRejReason := s.gateway.lastRejectedReason
	lastRejIP := s.gateway.lastRejectedIP
	s.gateway.mu.RUnlock()

	sort.Slice(conns, func(i, j int) bool {
		return conns[i].ConnectedAt > conns[j].ConnectedAt
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"auth_mode":              mode,
		"client_keys_configured": len(s.cfg.SignalClientKeys),
		"upstream_addr":          s.cfg.SignalUpstreamAddr,
		"active_total":           len(conns),
		"active_account_authed":  accountCount,
		"active_client_key_only": clientKeyOnlyCount,
		"accepted_total":         accepted,
		"rejected_total":         rejected,
		"last_rejected_at":       lastRejAt,
		"last_rejected_reason":   lastRejReason,
		"last_rejected_ip":       lastRejIP,
		"connections":            conns,
	})
}

func (s *Server) handleAdminUpdateSignalGateway(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AuthMode            string `json:"auth_mode"`
		DisconnectAnonymous bool   `json:"disconnect_anonymous"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	mode := strings.TrimSpace(req.AuthMode)
	if mode != SignalAuthModeClientKey && mode != SignalAuthModeAccountRequired {
		writeError(w, http.StatusBadRequest, "invalid_mode", "auth_mode must be client_key or account_required")
		return
	}
	if err := s.store.SetSetting(r.Context(), settingKeySignalAuthMode, mode); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "failed to save auth mode")
		return
	}
	disconnected := 0
	if mode == SignalAuthModeAccountRequired && req.DisconnectAnonymous {
		disconnected = s.gateway.DisconnectAnonymous()
	}
	log.Printf("signal-gateway auth_mode updated to %s (disconnected_anonymous=%d)", mode, disconnected)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"auth_mode":              mode,
		"disconnected_anonymous": disconnected,
	})
}

func (s *Server) handleAdminResetUserRelayToken(w http.ResponseWriter, r *http.Request) {
	targetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || targetID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if _, err := s.store.ResetUserRelayToken(r.Context(), targetID); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "reset_failed", "failed to reset relay token")
		return
	}
	disconnected := s.gateway.DisconnectUser(targetID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"disconnected": disconnected,
	})
}
