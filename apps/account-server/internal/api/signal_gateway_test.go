package api_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/api"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/config"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

func writeTestWSFrame(w io.Writer, opcode byte, masked bool, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := uint64(len(payload))
	hdrLen := 2
	var b1 byte
	if masked {
		b1 |= 0x80
	}
	switch {
	case n <= 125:
		b1 |= byte(n)
		hdr[1] = b1
	case n <= 65535:
		b1 |= 126
		hdr[1] = b1
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		b1 |= 127
		hdr[1] = b1
		binary.BigEndian.PutUint64(hdr[2:10], n)
		hdrLen = 10
	}
	var out []byte
	if masked {
		maskKey := [4]byte{0x12, 0x34, 0x56, 0x78}
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
		out = make([]byte, len(payload))
		for i, b := range payload {
			out[i] = b ^ maskKey[i&3]
		}
	} else {
		out = payload
	}
	if _, err := w.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if len(out) > 0 {
		_, err := w.Write(out)
		return err
	}
	return nil
}

func readTestWSFrame(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	n := uint64(hdr[1] & 0x7F)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return opcode, payload, nil
}

func startMockSignalUpstream(t *testing.T) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	reqLines := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				reqLines <- strings.TrimSpace(line)
				for {
					hdr, err := r.ReadString('\n')
					if err != nil || hdr == "\r\n" || hdr == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
				for {
					op, payload, err := readTestWSFrame(r)
					if err != nil {
						return
					}
					if err := writeTestWSFrame(c, op, false, payload); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), reqLines
}

func dialGatewayUpgrade(t *testing.T, addr, pathAndQuery string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway: %v", err)
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", pathAndQuery, addr)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade: %v", err)
	}
	r := bufio.NewReader(conn)
	statusLine, err := r.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read status: %v", err)
	}
	for {
		h, err := r.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	var code int
	_, _ = fmt.Sscanf(statusLine, "HTTP/1.1 %d", &code)
	return conn, r, code
}

func TestSignalGatewaySchemeAAndSchemeB(t *testing.T) {
	upstreamAddr, reqLines := startMockSignalUpstream(t)

	cfg := &config.Config{
		ListenAddr:         ":0",
		DBPath:             ":memory:",
		AppSecretKey:       "unit-test-master-secret-key-0123456789",
		AccessTokenTTL:     time.Hour,
		RefreshTokenTTL:    24 * time.Hour,
		SignalClientKeys:   []string{"test-client-key-123456"},
		SignalUpstreamAddr: upstreamAddr,
		SignalUpstreamHost: "uu.chengyifei.top:9099",
		SignalUpstreamTLS:  false,
		SignalAuthMode:     api.SignalAuthModeClientKey,
	}
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	adminHash, _ := crypto.HashPassword("admin123456")
	if _, err := st.CreateUser(context.Background(), "admin", "Admin", adminHash, "admin"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	userHash, _ := crypto.HashPassword("member123456")
	member, err := st.CreateUser(context.Background(), "alice", "Alice", userHash, "user")
	if err != nil {
		t.Fatalf("create member: %v", err)
	}
	if member.RelayToken == "" {
		t.Fatalf("expected non-empty relay token for created user")
	}

	cm := crypto.NewManager(cfg.AppSecretKey)
	srv := api.NewServer(cfg, st, cm)
	t.Cleanup(func() { srv.Close() })

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	gwAddr := ts.Listener.Addr().String()

	// Login as admin & alice to get tokens.
	adminLogin := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "admin123456",
	})
	var adminAuth struct {
		AccessToken string `json:"access_token"`
		RelayToken  string `json:"relay_token"`
	}
	_ = json.Unmarshal(adminLogin.Body.Bytes(), &adminAuth)
	if adminAuth.RelayToken == "" {
		t.Fatalf("expected relay_token in login response")
	}

	aliceLogin := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "alice", "password": "member123456",
	})
	var aliceAuth struct {
		AccessToken string `json:"access_token"`
		RelayToken  string `json:"relay_token"`
	}
	_ = json.Unmarshal(aliceLogin.Body.Bytes(), &aliceAuth)

	// 1. Plain HTTP GET /signal without upgrade returns 404.
	plainRes := doJSON(t, srv.Handler(), http.MethodGet, "/signal?k=test-client-key-123456", "", nil)
	if plainRes.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-ws request, got %d", plainRes.Code)
	}

	// 2. Missing or wrong client key returns 403.
	cBad, _, code := dialGatewayUpgrade(t, gwAddr, "/signal")
	_ = cBad.Close()
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 without client key, got %d", code)
	}
	cWrong, _, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=wrong-key")
	_ = cWrong.Close()
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong client key, got %d", code)
	}

	// 3. Scheme A: valid client key alone succeeds and strips secrets from upstream request line.
	cA, rA, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-123456")
	if code != http.StatusSwitchingProtocols {
		_ = cA.Close()
		t.Fatalf("expected 101 in scheme A, got %d", code)
	}
	upstreamLine := <-reqLines
	if upstreamLine != "GET / HTTP/1.1" {
		_ = cA.Close()
		t.Fatalf("expected stripped upstream request line 'GET / HTTP/1.1', got %q", upstreamLine)
	}
	if err := writeTestWSFrame(cA, 0x1, true, []byte("ping-scheme-a")); err != nil {
		_ = cA.Close()
		t.Fatalf("write ws frame: %v", err)
	}
	_, echoedBytes, err := readTestWSFrame(rA)
	if err != nil || string(echoedBytes) != "ping-scheme-a" {
		_ = cA.Close()
		t.Fatalf("expected echoed payload, got %q err=%v", string(echoedBytes), err)
	}

	// 4. Switch to Scheme B and kick anonymous connection.
	sw := doJSON(t, srv.Handler(), http.MethodPatch, "/api/v1/admin/signal-gateway", adminAuth.AccessToken, map[string]any{
		"auth_mode":            api.SignalAuthModeAccountRequired,
		"disconnect_anonymous": true,
	})
	if sw.Code != http.StatusOK {
		t.Fatalf("switch to scheme B failed: %d %s", sw.Code, sw.Body.String())
	}
	_ = cA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := rA.ReadByte(); err == nil {
		t.Fatalf("expected anonymous connection to be closed on mode B switch")
	}
	_ = cA.Close()

	// 5. In Scheme B, client key alone is rejected with 403.
	cAnonB, _, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-123456")
	_ = cAnonB.Close()
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for anonymous in scheme B, got %d", code)
	}

	// 6. In Scheme B, client key + active user relay_token succeeds.
	cB, rB, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-123456&rt="+aliceAuth.RelayToken)
	if code != http.StatusSwitchingProtocols {
		_ = cB.Close()
		t.Fatalf("expected 101 in scheme B with relay_token, got %d", code)
	}
	<-reqLines
	if err := writeTestWSFrame(cB, 0x1, true, []byte("ping-scheme-b")); err != nil {
		_ = cB.Close()
		t.Fatalf("write ws frame in scheme B: %v", err)
	}
	_, echoedBytes, err = readTestWSFrame(rB)
	if err != nil || string(echoedBytes) != "ping-scheme-b" {
		_ = cB.Close()
		t.Fatalf("expected echoed payload in scheme B, got %q err=%v", string(echoedBytes), err)
	}

	// 7. Resetting Alice's relay_token disconnects active session and invalidates old token.
	resetRes := doJSON(t, srv.Handler(), http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/reset-relay-token", member.ID), adminAuth.AccessToken, nil)
	if resetRes.Code != http.StatusOK {
		t.Fatalf("reset relay token failed: %d %s", resetRes.Code, resetRes.Body.String())
	}
	_ = cB.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := rB.ReadByte(); err == nil {
		t.Fatalf("expected active connection to be closed on relay token reset")
	}
	_ = cB.Close()

	cOldTok, _, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-123456&rt="+aliceAuth.RelayToken)
	_ = cOldTok.Close()
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked relay token, got %d", code)
	}

	// 8. Fetching /auth/me returns the new relay_token which works.
	meRes := doJSON(t, srv.Handler(), http.MethodGet, "/api/v1/auth/me", aliceAuth.AccessToken, nil)
	var mePayload struct {
		RelayToken string `json:"relay_token"`
	}
	_ = json.Unmarshal(meRes.Body.Bytes(), &mePayload)
	if mePayload.RelayToken == "" || mePayload.RelayToken == aliceAuth.RelayToken {
		t.Fatalf("expected rotated relay_token from /auth/me")
	}
	cNewTok, _, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-123456&rt="+mePayload.RelayToken)
	_ = cNewTok.Close()
	if code != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 with rotated relay token, got %d", code)
	}
}
