package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/api"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/config"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

type mockSSHCapture struct {
	mu      sync.Mutex
	command string
	stdin   string
}

func startMockSSHServer(t *testing.T, expectedUser, expectedPassword string) (string, int, *mockSSHCapture) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPassword {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	cap := &mockSSHCapture{}
	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sshConn, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				defer func() { _ = sshConn.Close() }()
				go ssh.DiscardRequests(reqs)

				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer func() { _ = ch.Close() }()
						for req := range requests {
							if req.Type == "exec" {
								if len(req.Payload) >= 4 {
									cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
									cmd := string(req.Payload[4 : 4+cmdLen])
									_ = req.Reply(true, nil)
									stdinBytes, _ := io.ReadAll(ch)
									cap.mu.Lock()
									cap.command = cmd
									cap.stdin = string(stdinBytes)
									cap.mu.Unlock()
									_, _ = io.WriteString(ch, "[1/5] Mock Docker OK\n[5/5] Relay node deployed! secret=test-deploy-secret-9999\n")
									exitPayload := make([]byte, 4)
									_, _ = ch.SendRequest("exit-status", false, exitPayload)
									return
								}
							} else if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}(rawConn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, cap
}

func TestRelaySSHAutoDeployAndInstallScript(t *testing.T) {
	sshHost, sshPort, capture := startMockSSHServer(t, "root", "ssh-secret-pass-42")
	stunHost, stunPort := startMockSTUNUDPServer(t)

	cfg := &config.Config{
		ListenAddr:         ":0",
		DBPath:             ":memory:",
		AppSecretKey:       "unit-test-master-secret-key-0123456789",
		AccessTokenTTL:     time.Hour,
		RefreshTokenTTL:    24 * time.Hour,
		PublicBaseURL:      "https://uu.chengyifei.top",
		RelayCredentialTTL: time.Hour,
		RelayProbeInterval: 0,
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

	// 1. Public install script endpoint serves bash script with no secrets.
	scriptRes := doJSON(t, srv.Handler(), http.MethodGet, "/relay-node/install.sh", "", nil)
	if scriptRes.Code != http.StatusOK {
		t.Fatalf("expected 200 for /relay-node/install.sh, got %d", scriptRes.Code)
	}
	if !strings.Contains(scriptRes.Body.String(), "#!/usr/bin/env bash") || !strings.Contains(scriptRes.Body.String(), "crossdesk-relay-coturn") {
		t.Fatalf("unexpected install script content")
	}
	if strings.Contains(scriptRes.Body.String(), "--no-loopback-peers") {
		t.Fatalf("install script must not pass invalid coturn flag --no-loopback-peers")
	}

	// 2. Login as admin and trigger SSH auto-deploy.
	adminLogin := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "admin123456",
	})
	var adminAuth struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(adminLogin.Body.Bytes(), &adminAuth)

	deploySecret := "test-deploy-secret-9999"
	res := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/admin/relay-nodes/ssh-deploy", adminAuth.AccessToken, map[string]any{
		"name":         "香港自动节点",
		"region":       "hk",
		"host":         stunHost,
		"port":         stunPort,
		"auth_secret":  deploySecret,
		"supports_udp": true,
		"supports_tcp": false,
		"ssh_host":     sshHost,
		"ssh_port":     sshPort,
		"ssh_user":     "root",
		"ssh_password": "ssh-secret-pass-42",
	})
	if res.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for ssh-deploy, got %d %s", res.Code, res.Body.String())
	}
	var startOut struct {
		Job api.RelayDeployJobView `json:"job"`
	}
	_ = json.Unmarshal(res.Body.Bytes(), &startOut)
	if startOut.Job.ID == "" {
		t.Fatalf("expected non-empty job id")
	}

	// 3. Poll job until finished.
	var finalJob api.RelayDeployJobView
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pollRes := doJSON(t, srv.Handler(), http.MethodGet, "/api/v1/admin/relay-deploy-jobs/"+startOut.Job.ID, adminAuth.AccessToken, nil)
		if pollRes.Code != http.StatusOK {
			t.Fatalf("poll job failed: %d %s", pollRes.Code, pollRes.Body.String())
		}
		var pollOut struct {
			Job api.RelayDeployJobView `json:"job"`
		}
		_ = json.Unmarshal(pollRes.Body.Bytes(), &pollOut)
		finalJob = pollOut.Job
		if finalJob.Status != "running" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	if finalJob.Status != "succeeded" {
		t.Fatalf("expected succeeded job, got %+v", finalJob)
	}
	if finalJob.NodeID <= 0 {
		t.Fatalf("expected saved node id, got %+v", finalJob)
	}
	if finalJob.Health == nil || !finalJob.Health.Healthy || !finalJob.Health.UDPOK {
		t.Fatalf("expected healthy STUN probe after deploy, got %+v", finalJob.Health)
	}
	// Verify secret & ssh password are scrubbed from logs!
	if strings.Contains(finalJob.Logs, deploySecret) || strings.Contains(finalJob.Logs, "ssh-secret-pass-42") {
		t.Fatalf("secret leaked in deploy job logs: %s", finalJob.Logs)
	}
	if !strings.Contains(finalJob.Logs, "***REDACTED***") {
		t.Fatalf("expected redacted marker in logs: %s", finalJob.Logs)
	}

	// Verify SSH received script via stdin with exported COTURN_AUTH_SECRET, not in argv.
	capture.mu.Lock()
	cmdGot := capture.command
	stdinGot := capture.stdin
	capture.mu.Unlock()
	if strings.Contains(cmdGot, deploySecret) {
		t.Fatalf("secret should never be in remote command argv: %q", cmdGot)
	}
	if !strings.Contains(stdinGot, "export COTURN_AUTH_SECRET=") || !strings.Contains(stdinGot, "crossdesk-relay-coturn") {
		t.Fatalf("expected full install script with env vars on SSH stdin")
	}

	// 4. Verify one-click install command endpoint for the newly registered node.
	cmdRes := doJSON(t, srv.Handler(), http.MethodGet, fmt.Sprintf("/api/v1/admin/relay-nodes/%d/install-command", finalJob.NodeID), adminAuth.AccessToken, nil)
	if cmdRes.Code != http.StatusOK {
		t.Fatalf("install-command failed: %d %s", cmdRes.Code, cmdRes.Body.String())
	}
	var cmdOut struct {
		Command   string `json:"command"`
		ScriptURL string `json:"script_url"`
	}
	_ = json.Unmarshal(cmdRes.Body.Bytes(), &cmdOut)
	if cmdOut.ScriptURL != "https://uu.chengyifei.top/relay-node/install.sh" ||
		!strings.Contains(cmdOut.Command, "--secret '"+deploySecret+"'") ||
		!strings.Contains(cmdOut.Command, fmt.Sprintf("--port %d", stunPort)) {
		t.Fatalf("unexpected one-click command: %+v", cmdOut)
	}
}

func TestMasterRelayAutoSeedAndSSHConflictGuard(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{
		ListenAddr:          ":0",
		DBPath:              ":memory:",
		AppSecretKey:        "unit-test-master-secret-key-0123456789",
		AccessTokenTTL:      time.Hour,
		RefreshTokenTTL:     24 * time.Hour,
		PublicBaseURL:       "https://uu.chengyifei.top",
		RelayCredentialTTL:  time.Hour,
		RelayProbeInterval:  0,
		RelayMaxICENodes:    3,
		MasterRelayHost:     "154.44.24.159",
		MasterRelayPort:     3478,
		MasterRelaySecret:   "master-coturn-secret-123456",
		MasterRelayName:     "主控内置中继",
		MasterRelayRegion:   "us",
		MasterRelayPriority: 100,
	}
	adminHash, _ := crypto.HashPassword("admin123456")
	if _, err := st.CreateUser(context.Background(), "admin", "Admin", adminHash, "admin"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	cm := crypto.NewManager(cfg.AppSecretKey)

	srv := api.NewServer(cfg, st, cm)
	t.Cleanup(func() { srv.Close() })

	adminLogin := doJSON(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": "admin",
		"password": "admin123456",
	})
	var adminAuth struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(adminLogin.Body.Bytes(), &adminAuth)

	// 1. Master relay node should be auto-seeded and marked is_master=true.
	listRes := doJSON(t, srv.Handler(), http.MethodGet, "/api/v1/admin/relay-nodes", adminAuth.AccessToken, nil)
	if listRes.Code != http.StatusOK {
		t.Fatalf("list relay nodes failed: %d %s", listRes.Code, listRes.Body.String())
	}
	var listOut struct {
		ActiveEnabled bool `json:"active_enabled"`
		Nodes         []struct {
			ID       int64  `json:"id"`
			Name     string `json:"name"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Region   string `json:"region"`
			IsMaster bool   `json:"is_master"`
			Enabled  bool   `json:"enabled"`
		} `json:"nodes"`
	}
	_ = json.Unmarshal(listRes.Body.Bytes(), &listOut)
	if !listOut.ActiveEnabled || len(listOut.Nodes) != 1 {
		t.Fatalf("expected 1 auto-seeded active master relay node, got %+v", listOut)
	}
	masterNode := listOut.Nodes[0]
	if !masterNode.IsMaster || masterNode.Host != "154.44.24.159" || masterNode.Port != 3478 || masterNode.Region != "us" {
		t.Fatalf("unexpected auto-seeded master node: %+v", masterNode)
	}

	// 2. Restarting server against the same DB must be idempotent and preserve admin edits.
	patchRes := doJSON(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/relay-nodes/%d", masterNode.ID), adminAuth.AccessToken, map[string]any{
		"name":     "主控节点-美西",
		"priority": 80,
	})
	if patchRes.Code != http.StatusOK {
		t.Fatalf("patch master node failed: %d %s", patchRes.Code, patchRes.Body.String())
	}
	srv2 := api.NewServer(cfg, st, cm)
	defer srv2.Close()
	listRes2 := doJSON(t, srv2.Handler(), http.MethodGet, "/api/v1/admin/relay-nodes", adminAuth.AccessToken, nil)
	var listOut2 struct {
		Nodes []struct {
			Name     string `json:"name"`
			Priority int    `json:"priority"`
			IsMaster bool   `json:"is_master"`
		} `json:"nodes"`
	}
	_ = json.Unmarshal(listRes2.Body.Bytes(), &listOut2)
	if len(listOut2.Nodes) != 1 || listOut2.Nodes[0].Name != "主控节点-美西" || listOut2.Nodes[0].Priority != 80 || !listOut2.Nodes[0].IsMaster {
		t.Fatalf("expected idempotent master node preserving edits, got %+v", listOut2.Nodes)
	}

	// 3. SSH auto-deploy targeting master IP or domain on port 3478 must be blocked.
	for _, target := range []string{"154.44.24.159", "uu.chengyifei.top"} {
		blockedRes := doJSON(t, srv2.Handler(), http.MethodPost, "/api/v1/admin/relay-nodes/ssh-deploy", adminAuth.AccessToken, map[string]any{
			"name":         "误部署主控",
			"region":       "us",
			"ssh_host":     target,
			"ssh_user":     "root",
			"ssh_password": "dummy-password",
			"port":         3478,
		})
		if blockedRes.Code != http.StatusBadRequest || !strings.Contains(blockedRes.Body.String(), "master_relay_conflict") {
			t.Fatalf("expected master_relay_conflict for target=%s, got %d %s", target, blockedRes.Code, blockedRes.Body.String())
		}
	}
}
