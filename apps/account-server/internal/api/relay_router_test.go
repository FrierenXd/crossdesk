package api_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/api"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/config"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

func startMockSTUNUDPServer(t *testing.T) (string, int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock stun udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		var buf [512]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			// Echo RFC 5389 Binding Success Response with same magic cookie + txID.
			resp := make([]byte, 20)
			binary.BigEndian.PutUint16(resp[0:2], 0x0101)
			binary.BigEndian.PutUint16(resp[2:4], 0)
			copy(resp[4:20], buf[4:20])
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	return udpAddr.IP.String(), udpAddr.Port
}

func startMockCrossDeskSignalServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock signal server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	peers := make(map[string]net.Conn)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n")

				var myID string
				defer func() {
					if myID != "" {
						mu.Lock()
						delete(peers, myID)
						mu.Unlock()
					}
				}()

				for {
					op, payload, err := readTestWSFrame(r)
					if err != nil {
						return
					}
					if op != 0x1 {
						continue
					}
					var req map[string]any
					if err := json.Unmarshal(payload, &req); err != nil {
						continue
					}
					msgType, _ := req["type"].(string)
					switch msgType {
					case "login":
						uid, _ := req["user_id"].(string)
						myID = uid
						mu.Lock()
						peers[uid] = c
						mu.Unlock()
						resp, _ := json.Marshal(map[string]any{
							"type":               "login",
							"user_id":            uid,
							"status":             "success",
							"ice_config_version": 1,
						})
						_ = writeTestWSFrame(c, 0x1, false, resp)

					case "join_transmission":
						txRaw, _ := req["transmission_id"].(string)
						txID := strings.SplitN(txRaw, "@", 2)[0]
						ctrlID, _ := req["user_id"].(string)
						mu.Lock()
						hostConn := peers[txID]
						mu.Unlock()
						if hostConn != nil {
							msg, _ := json.Marshal(map[string]any{
								"type":            "user_join_transmission",
								"transmission_id": txID,
								"user_id":         ctrlID,
								"status":          "success",
								"ice": map[string]any{
									"version":    1,
									"id":         "00000000000000000000000000000001",
									"expires_at": time.Now().Unix() + 3600,
									"servers": []map[string]any{
										{"urls": []string{"stun:default-local.invalid:3478"}},
										{"urls": []string{"turn:default-local.invalid:3478?transport=udp"}, "username": "u", "credential": "p", "expires_at": time.Now().Unix() + 3600},
									},
								},
								"turn": map[string]any{
									"host":       "default-local.invalid",
									"port":       3478,
									"username":   "u",
									"password":   "p",
									"expires_at": time.Now().Unix() + 3600,
								},
							})
							_ = writeTestWSFrame(hostConn, 0x1, false, msg)
						}

					case "offer":
						txID, _ := req["transmission_id"].(string)
						remoteID, _ := req["remote_user_id"].(string)
						sdp, _ := req["sdp"].(string)
						mu.Lock()
						dst := peers[remoteID]
						mu.Unlock()
						if dst != nil {
							msg, _ := json.Marshal(map[string]any{
								"type":            "offer",
								"transmission_id": txID,
								"remote_user_id":  myID,
								"sdp":             sdp,
								"ice": map[string]any{
									"version":    1,
									"id":         "00000000000000000000000000000002",
									"expires_at": time.Now().Unix() + 3600,
									"servers": []map[string]any{
										{"urls": []string{"stun:default-local.invalid:3478"}},
										{"urls": []string{"turn:default-local.invalid:3478?transport=udp"}, "username": "u", "credential": "p", "expires_at": time.Now().Unix() + 3600},
									},
								},
								"turn": map[string]any{
									"host":       "default-local.invalid",
									"port":       3478,
									"username":   "u",
									"password":   "p",
									"expires_at": time.Now().Unix() + 3600,
								},
							})
							_ = writeTestWSFrame(dst, 0x1, false, msg)
						}
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func verifyCoturnHMAC(t *testing.T, secret, username, password string) {
	t.Helper()
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if password != expected {
		t.Fatalf("HMAC mismatch for user %q: got %q want %q", username, password, expected)
	}
}

func TestDistributedRelayRoutingAndSignalInterception(t *testing.T) {
	upstreamAddr := startMockCrossDeskSignalServer(t)
	stunHost, stunPort := startMockSTUNUDPServer(t)

	cfg := &config.Config{
		ListenAddr:         ":0",
		DBPath:             ":memory:",
		AppSecretKey:       "unit-test-master-secret-key-0123456789",
		AccessTokenTTL:     time.Hour,
		RefreshTokenTTL:    24 * time.Hour,
		SignalClientKeys:   []string{"test-client-key-relay"},
		SignalUpstreamAddr: upstreamAddr,
		SignalUpstreamHost: "uu.chengyifei.top:9099",
		SignalUpstreamTLS:  false,
		SignalAuthMode:     api.SignalAuthModeClientKey,
		RelayCredentialTTL: 3600 * time.Second,
		RelayProbeInterval: 0, // disable background ticker in test
		RelayMaxICENodes:   3,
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
	cm := crypto.NewManager(cfg.AppSecretKey)
	srv := api.NewServer(cfg, st, cm)
	t.Cleanup(func() { srv.Close() })

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	gwAddr := ts.Listener.Addr().String()

	adminLogin := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "admin123456",
	})
	var adminAuth struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(adminLogin.Body.Bytes(), &adminAuth)

	// 1. Add 3 distributed nodes: CN, HK (cross-border), US.
	cnSecret := "cn-super-secret-key-012345"
	hkSecret := "hk-super-secret-key-678901"
	usSecret := "us-super-secret-key-abcdef"

	createNode := func(body map[string]any) int64 {
		res := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/admin/relay-nodes", adminAuth.AccessToken, body)
		if res.Code != http.StatusCreated {
			t.Fatalf("create relay node failed: %d %s", res.Code, res.Body.String())
		}
		var out struct {
			Node struct {
				ID int64 `json:"id"`
			} `json:"node"`
		}
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		return out.Node.ID
	}

	// CN node points to real mock STUN UDP responder so we also test STUN probing!
	cnID := createNode(map[string]any{
		"name": "广州 CN", "region": "cn", "host": stunHost, "port": stunPort,
		"auth_secret": cnSecret, "supports_udp": true, "supports_tcp": false, "priority": 100,
	})
	hkID := createNode(map[string]any{
		"name": "香港 CN2", "region": "hk", "host": "hk-relay.example.com", "port": 3478,
		"auth_secret": hkSecret, "supports_udp": true, "supports_tcp": true, "priority": 100,
	})
	usID := createNode(map[string]any{
		"name": "美西 US", "region": "us", "host": "us-relay.example.com", "port": 3478,
		"auth_secret": usSecret, "supports_udp": true, "supports_tcp": true, "priority": 100,
	})

	// 2. Verify secret is NEVER returned in admin or client APIs.
	adminListRes := doJSON(t, srv.Handler(), http.MethodGet, "/api/v1/admin/relay-nodes", adminAuth.AccessToken, nil)
	if strings.Contains(adminListRes.Body.String(), cnSecret) || strings.Contains(adminListRes.Body.String(), hkSecret) {
		t.Fatalf("relay auth_secret leaked in admin list response!")
	}
	clientListRes := doJSON(t, srv.Handler(), http.MethodGet, "/api/v1/relay-nodes?k=test-client-key-relay", "", nil)
	if clientListRes.Code != http.StatusOK {
		t.Fatalf("client list relay nodes failed: %d %s", clientListRes.Code, clientListRes.Body.String())
	}
	if strings.Contains(clientListRes.Body.String(), cnSecret) {
		t.Fatalf("relay auth_secret leaked in client list response!")
	}

	// 3. Test real RFC 5389 STUN UDP probe against CN mock STUN server.
	probeRes := doJSON(t, srv.Handler(), http.MethodPost, fmt.Sprintf("/api/v1/admin/relay-nodes/%d/probe", cnID), adminAuth.AccessToken, nil)
	if probeRes.Code != http.StatusOK {
		t.Fatalf("probe node failed: %d %s", probeRes.Code, probeRes.Body.String())
	}
	var probeOut struct {
		Health api.RelayNodeHealth `json:"health"`
	}
	_ = json.Unmarshal(probeRes.Body.Bytes(), &probeOut)
	if !probeOut.Health.Healthy || !probeOut.Health.UDPOK || probeOut.Health.MasterRTTMs < 1 {
		t.Fatalf("expected healthy UDP STUN probe, got %+v", probeOut.Health)
	}

	// 4. Simulate CN host (100000001) and US controller (C-200000002) reporting latency probes:
	//    CN Host -> CN: 20ms, HK: 35ms, US: 220ms
	//    US Ctrl -> CN: 250ms, HK: 120ms, US: 18ms
	//    Sum: HK = 155ms (BEST!), US = 238ms, CN = 270ms.
	pHost := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/relay-probes?k=test-client-key-relay", "", map[string]any{
		"device_id": "100000001",
		"probes": []map[string]any{
			{"node_id": cnID, "rtt_ms": 20, "loss_pct": 0, "ok": true},
			{"node_id": hkID, "rtt_ms": 35, "loss_pct": 0, "ok": true},
			{"node_id": usID, "rtt_ms": 220, "loss_pct": 0, "ok": true},
		},
	})
	if pHost.Code != http.StatusOK {
		t.Fatalf("host probe report failed: %d %s", pHost.Code, pHost.Body.String())
	}
	pCtrl := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/relay-probes?k=test-client-key-relay", "", map[string]any{
		"device_id": "200000002",
		"probes": []map[string]any{
			{"node_id": cnID, "rtt_ms": 250, "loss_pct": 0, "ok": true},
			{"node_id": hkID, "rtt_ms": 120, "loss_pct": 0, "ok": true},
			{"node_id": usID, "rtt_ms": 18, "loss_pct": 0, "ok": true},
		},
	})
	if pCtrl.Code != http.StatusOK {
		t.Fatalf("controller probe report failed: %d %s", pCtrl.Code, pCtrl.Body.String())
	}

	// 5. Connect Host & Controller over WSS /signal and run login -> join_transmission -> offer.
	hostConn, hostReader, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-relay")
	if code != http.StatusSwitchingProtocols {
		t.Fatalf("host ws upgrade failed: %d", code)
	}
	defer func() { _ = hostConn.Close() }()

	ctrlConn, ctrlReader, code := dialGatewayUpgrade(t, gwAddr, "/signal?k=test-client-key-relay")
	if code != http.StatusSwitchingProtocols {
		t.Fatalf("ctrl ws upgrade failed: %d", code)
	}
	defer func() { _ = ctrlConn.Close() }()

	sendJSON := func(c net.Conn, m map[string]any) {
		b, _ := json.Marshal(m)
		if err := writeTestWSFrame(c, 0x1, true, b); err != nil {
			t.Fatalf("write ws json: %v", err)
		}
	}
	recvJSON := func(r io.Reader) map[string]any {
		_, b, err := readTestWSFrame(r)
		if err != nil {
			t.Fatalf("read ws json: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("unmarshal ws json: %v (%s)", err, string(b))
		}
		return out
	}

	sendJSON(hostConn, map[string]any{"type": "login", "user_id": "100000001", "ice_config_version": 1})
	_ = recvJSON(hostReader)

	sendJSON(ctrlConn, map[string]any{"type": "login", "user_id": "C-200000002", "ice_config_version": 1})
	_ = recvJSON(ctrlReader)

	// Controller joins Host.
	sendJSON(ctrlConn, map[string]any{
		"type":            "join_transmission",
		"transmission_id": "100000001@secret",
		"user_id":         "C-200000002",
	})

	// Host receives user_join_transmission with HK selected as primary!
	hostJoin := recvJSON(hostReader)
	hostTurn := hostJoin["turn"].(map[string]any)
	if hostTurn["host"] != "hk-relay.example.com" {
		t.Fatalf("expected HK primary relay for CN<->US, got %+v", hostTurn)
	}
	verifyCoturnHMAC(t, hkSecret, hostTurn["username"].(string), hostTurn["password"].(string))

	hostICE := hostJoin["ice"].(map[string]any)
	hostServers := hostICE["servers"].([]any)
	if len(hostServers) < 4 {
		t.Fatalf("expected multi-node ICE servers (STUN+TURN for top 3), got %d", len(hostServers))
	}

	// Host sends offer -> Controller receives offer with the EXACT SAME primary relay (HK) + controller HMAC!
	sendJSON(hostConn, map[string]any{
		"type":            "offer",
		"transmission_id": "100000001",
		"remote_user_id":  "C-200000002",
		"sdp":             "v=0\r\n",
	})
	ctrlOffer := recvJSON(ctrlReader)
	ctrlTurn := ctrlOffer["turn"].(map[string]any)
	if ctrlTurn["host"] != "hk-relay.example.com" {
		t.Fatalf("expected controller to receive identical primary relay HK, got %+v", ctrlTurn)
	}
	if !strings.Contains(ctrlTurn["username"].(string), ":C-200000002:") {
		t.Fatalf("expected controller-scoped TURN username, got %q", ctrlTurn["username"])
	}
	verifyCoturnHMAC(t, hkSecret, ctrlTurn["username"].(string), ctrlTurn["password"].(string))

	// 6. Verify admin recent_routes recorded the both_probed decision with ~155ms estimated RTT.
	adminAfter := doJSON(t, srv.Handler(), http.MethodGet, "/api/v1/admin/relay-nodes", adminAuth.AccessToken, nil)
	var adminData struct {
		RecentRoutes []api.RouteDecisionRecord `json:"recent_routes"`
	}
	_ = json.Unmarshal(adminAfter.Body.Bytes(), &adminData)
	if len(adminData.RecentRoutes) == 0 {
		t.Fatalf("expected recent_routes entry")
	}
	topRoute := adminData.RecentRoutes[0]
	if topRoute.PrimaryName != "香港 CN2" || topRoute.Strategy != "both_probed" || topRoute.EstimatedRTTMs != 155 {
		t.Fatalf("unexpected route decision record: %+v", topRoute)
	}

	// 7. Now suppose HK suffers 20% packet loss -> US (238ms, 0% loss) should beat HK (155 + 300 = 455)!
	_ = doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/relay-probes?k=test-client-key-relay", "", map[string]any{
		"device_id": "200000002",
		"probes": []map[string]any{
			{"node_id": cnID, "rtt_ms": 250, "loss_pct": 0, "ok": true},
			{"node_id": hkID, "rtt_ms": 120, "loss_pct": 20, "ok": true},
			{"node_id": usID, "rtt_ms": 18, "loss_pct": 0, "ok": true},
		},
	})
	sendJSON(ctrlConn, map[string]any{
		"type":            "join_transmission",
		"transmission_id": "100000001@secret",
		"user_id":         "C-200000002",
	})
	hostJoin2 := recvJSON(hostReader)
	hostTurn2 := hostJoin2["turn"].(map[string]any)
	if hostTurn2["host"] != "us-relay.example.com" {
		t.Fatalf("expected US relay to win when HK has 20%% packet loss, got %+v", hostTurn2)
	}
	verifyCoturnHMAC(t, usSecret, hostTurn2["username"].(string), hostTurn2["password"].(string))

	// 8. Disable all nodes -> gateway passes upstream default-local.invalid untouched!
	for _, id := range []int64{cnID, hkID, usID} {
		_ = doJSON(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/relay-nodes/%d", id), adminAuth.AccessToken, map[string]any{"enabled": false})
	}
	sendJSON(ctrlConn, map[string]any{
		"type":            "join_transmission",
		"transmission_id": "100000001@secret",
		"user_id":         "C-200000002",
	})
	hostJoinFallback := recvJSON(hostReader)
	if hostJoinFallback["turn"].(map[string]any)["host"] != "default-local.invalid" {
		t.Fatalf("expected passthrough to default upstream TURN when all distributed nodes disabled, got %+v", hostJoinFallback["turn"])
	}
}
