package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

const (
	ssePingInterval    = 15 * time.Second
	sseExpiryCheckTick = 10 * time.Second
)

type eventHub struct {
	mu     sync.RWMutex
	closed bool
	subs   map[int64]map[chan []byte]struct{}
	sigs   map[int64]string
	done   chan struct{}
}

func newEventHub() *eventHub {
	return &eventHub{
		subs: make(map[int64]map[chan []byte]struct{}),
		sigs: make(map[int64]string),
		done: make(chan struct{}),
	}
}

func (h *eventHub) Subscribe(userID int64) (chan []byte, func()) {
	ch := make(chan []byte, 16)
	h.mu.Lock()
	if h.closed {
		close(ch)
		h.mu.Unlock()
		return ch, func() {}
	}
	if h.subs[userID] == nil {
		h.subs[userID] = make(map[chan []byte]struct{})
	}
	h.subs[userID][ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if set, ok := h.subs[userID]; ok {
				delete(set, ch)
				if len(set) == 0 {
					delete(h.subs, userID)
					delete(h.sigs, userID)
				}
			}
		})
	}
	return ch, unsub
}

func (h *eventHub) SubscribedUserIDs() []int64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]int64, 0, len(h.subs))
	for uid, set := range h.subs {
		if len(set) > 0 {
			out = append(out, uid)
		}
	}
	return out
}

func (h *eventHub) HasSubscribers(userID int64) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs[userID]) > 0
}

func (h *eventHub) Broadcast(userID int64, sig string, frame []byte, onlyIfChanged bool) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	if onlyIfChanged && h.sigs[userID] == sig {
		h.mu.Unlock()
		return
	}
	h.sigs[userID] = sig
	targets := h.snapshotTargetsLocked(userID)
	h.mu.Unlock()
	h.deliver(targets, frame)
}

func (h *eventHub) BroadcastRaw(userID int64, frame []byte) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	targets := h.snapshotTargetsLocked(userID)
	h.mu.Unlock()
	h.deliver(targets, frame)
}

func (h *eventHub) snapshotTargetsLocked(userID int64) []chan []byte {
	set := h.subs[userID]
	if len(set) == 0 {
		return nil
	}
	targets := make([]chan []byte, 0, len(set))
	for ch := range set {
		targets = append(targets, ch)
	}
	return targets
}

func (h *eventHub) deliver(targets []chan []byte, frame []byte) {
	for _, ch := range targets {
		select {
		case ch <- frame:
		default:
			// Drop oldest queued snapshot so slow subscribers always receive latest state.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- frame:
			default:
			}
		}
	}
}

func (h *eventHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	close(h.done)
	for uid, set := range h.subs {
		for ch := range set {
			close(ch)
		}
		delete(h.subs, uid)
	}
	h.sigs = make(map[int64]string)
	h.mu.Unlock()
}

func devicesTelemetrySignature(devices []store.Device) string {
	var b strings.Builder
	for _, d := range devices {
		fmt.Fprintf(&b, "%d:%s:%s:%s:%s:%s:%t:%t:%t:%s;",
			d.ID, d.DeviceID, d.Relation, d.Alias, d.Hostname, d.OS,
			d.HasPassword, d.OnlineRecent, d.InControl, d.ControlledBy)
	}
	return b.String()
}

func buildDevicesSSEFrame(reason string, devices []store.Device) ([]byte, error) {
	if devices == nil {
		devices = []store.Device{}
	}
	payload, err := json.Marshal(map[string]any{
		"reason":  reason,
		"devices": devices,
		"ts":      time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}
	return []byte("event: devices\ndata: " + string(payload) + "\n\n"), nil
}

func buildProfileSSEFrame(reason string, user *store.User) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{
		"reason": reason,
		"user":   user,
		"ts":     time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}
	return []byte("event: profile\ndata: " + string(payload) + "\n\n"), nil
}

func (s *Server) startExpiryWatcher() {
	go func() {
		ticker := time.NewTicker(sseExpiryCheckTick)
		defer ticker.Stop()
		for {
			select {
			case <-s.hub.done:
				return
			case <-ticker.C:
				for _, uid := range s.hub.SubscribedUserIDs() {
					s.pushUserDevices(context.Background(), uid, "telemetry_expire", true)
				}
			}
		}
	}()
}

func (s *Server) pushUserDevices(ctx context.Context, userID int64, reason string, onlyIfChanged bool) {
	if !s.hub.HasSubscribers(userID) {
		return
	}
	devices, err := s.store.ListUserDevices(ctx, userID)
	if err != nil {
		return
	}
	frame, err := buildDevicesSSEFrame(reason, devices)
	if err != nil {
		return
	}
	sig := devicesTelemetrySignature(devices)
	s.hub.Broadcast(userID, sig, frame, onlyIfChanged)
}

func (s *Server) notifyUserDevices(ctx context.Context, userID int64, reason string) {
	s.pushUserDevices(ctx, userID, reason, false)
}

func (s *Server) notifyUserProfile(user *store.User, reason string) {
	if user == nil || !s.hub.HasSubscribers(user.ID) {
		return
	}
	frame, err := buildProfileSSEFrame(reason, user)
	if err != nil {
		return
	}
	s.hub.BroadcastRaw(user.ID, frame)
}

func (s *Server) notifyDeviceOwners(ctx context.Context, deviceID string, fallbackUserID int64, reason string) {
	uids, err := s.store.ListOwnerUserIDsByDevice(ctx, deviceID)
	if err != nil || len(uids) == 0 {
		if fallbackUserID > 0 {
			s.pushUserDevices(ctx, fallbackUserID, reason, false)
		}
		return
	}
	seen := make(map[int64]struct{}, len(uids)+1)
	for _, uid := range uids {
		seen[uid] = struct{}{}
		s.pushUserDevices(ctx, uid, reason, false)
	}
	if fallbackUserID > 0 {
		if _, ok := seen[fallbackUserID]; !ok {
			s.pushUserDevices(ctx, fallbackUserID, reason, false)
		}
	}
}

func (s *Server) authenticateRequestToken(r *http.Request, allowQueryToken bool) (*store.User, int, string, string) {
	token := ""
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		token = strings.TrimSpace(authHeader[7:])
	} else if allowQueryToken {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		return nil, http.StatusUnauthorized, "unauthorized", "missing bearer token"
	}
	claims, err := s.crypto.ParseAccessToken(token)
	if err != nil {
		return nil, http.StatusUnauthorized, "invalid_token", "access token is invalid or expired"
	}
	user, err := s.store.GetUserByID(r.Context(), claims.UserID)
	if err != nil {
		return nil, http.StatusUnauthorized, "user_not_found", "user no longer exists"
	}
	if user.Disabled {
		return nil, http.StatusForbidden, "account_disabled", "account is disabled"
	}
	return user, http.StatusOK, "", ""
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	user, status, code, msg := s.authenticateRequestToken(r, true)
	if user == nil {
		writeError(w, status, code, msg)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming unsupported")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.hub.Subscribe(user.ID)
	defer unsub()

	if devices, err := s.store.ListUserDevices(r.Context(), user.ID); err == nil {
		if frame, err := buildDevicesSSEFrame("initial", devices); err == nil {
			_, _ = w.Write(frame)
			flusher.Flush()
		}
	}

	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.hub.done:
			return
		case frame, open := <-ch:
			if !open {
				return
			}
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		case <-ping.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
