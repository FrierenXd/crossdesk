package api

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

//go:embed relay_install.sh
var relayInstallScript []byte

const (
	deployJobStatusRunning   = "running"
	deployJobStatusSucceeded = "succeeded"
	deployJobStatusFailed    = "failed"

	maxDeployJobsHistory = 20
	maxDeployLogBytes    = 64 * 1024
	sshDeployTimeout     = 5 * time.Minute
)

type RelayDeployJobView struct {
	ID          string           `json:"id"`
	Status      string           `json:"status"`
	Step        string           `json:"step"`
	NodeName    string           `json:"node_name"`
	NodeRegion  string           `json:"node_region"`
	SSHHost     string           `json:"ssh_host"`
	NodeHost    string           `json:"node_host"`
	Port        int              `json:"port"`
	NodeID      int64            `json:"node_id,omitempty"`
	Health      *RelayNodeHealth `json:"health,omitempty"`
	Error       string           `json:"error,omitempty"`
	Logs        string           `json:"logs"`
	StartedAt   int64            `json:"started_at"`
	FinishedAt  int64            `json:"finished_at,omitempty"`
}

type relayDeployJob struct {
	mu      sync.Mutex
	view    RelayDeployJobView
	secrets []string
	logBuf  bytes.Buffer
}

func (j *relayDeployJob) appendLog(line string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, sec := range j.secrets {
		if sec != "" {
			line = strings.ReplaceAll(line, sec, "***REDACTED***")
		}
	}
	if j.logBuf.Len() < maxDeployLogBytes {
		j.logBuf.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			j.logBuf.WriteByte('\n')
		}
	}
}

func (j *relayDeployJob) setStep(step string) {
	j.mu.Lock()
	j.view.Step = step
	j.mu.Unlock()
}

func (j *relayDeployJob) fail(errMsg string) {
	j.mu.Lock()
	j.view.Status = deployJobStatusFailed
	j.view.Error = errMsg
	j.view.FinishedAt = time.Now().Unix()
	j.mu.Unlock()
	j.appendLog("[ERROR] " + errMsg)
}

func (j *relayDeployJob) succeed(nodeID int64, health *RelayNodeHealth) {
	j.mu.Lock()
	j.view.Status = deployJobStatusSucceeded
	j.view.Step = "completed"
	j.view.NodeID = nodeID
	j.view.Health = health
	j.view.FinishedAt = time.Now().Unix()
	j.mu.Unlock()
}

func (j *relayDeployJob) snapshot() RelayDeployJobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := j.view
	cp.Logs = j.logBuf.String()
	return cp
}

type relayDeployManager struct {
	mu    sync.RWMutex
	jobs  map[string]*relayDeployJob
	order []string
}

func newRelayDeployManager() *relayDeployManager {
	return &relayDeployManager{
		jobs: make(map[string]*relayDeployJob),
	}
}

func (m *relayDeployManager) create(initial RelayDeployJobView, secrets []string) *relayDeployJob {
	job := &relayDeployJob{
		view:    initial,
		secrets: secrets,
	}
	m.mu.Lock()
	m.jobs[initial.ID] = job
	m.order = append([]string{initial.ID}, m.order...)
	if len(m.order) > maxDeployJobsHistory {
		for _, oldID := range m.order[maxDeployJobsHistory:] {
			delete(m.jobs, oldID)
		}
		m.order = m.order[:maxDeployJobsHistory]
	}
	m.mu.Unlock()
	return job
}

func (m *relayDeployManager) get(id string) (*relayDeployJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	return j, ok
}

func (m *relayDeployManager) list() []RelayDeployJobView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RelayDeployJobView, 0, len(m.order))
	for _, id := range m.order {
		if j, ok := m.jobs[id]; ok {
			out = append(out, j.snapshot())
		}
	}
	return out
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *Server) relayInstallScriptURL(r *http.Request) string {
	base := strings.TrimRight(strings.TrimSpace(s.cfg.PublicBaseURL), "/")
	if base == "" && r != nil && r.Host != "" {
		scheme := "https"
		if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "http") || (r.TLS == nil && r.Header.Get("X-Forwarded-Proto") == "") {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	if base == "" {
		base = "https://uu.chengyifei.top"
	}
	return base + "/relay-node/install.sh"
}

func buildOneClickInstallCommand(scriptURL, externalIP string, port, minPort, maxPort int, secret string) string {
	if port <= 0 {
		port = 3478
	}
	if minPort <= 0 {
		minPort = 50000
	}
	if maxPort <= 0 {
		maxPort = 60000
	}
	return fmt.Sprintf(
		"curl -fsSL %s | sudo bash -s -- --external-ip %s --port %d --min-port %d --max-port %d --secret %s",
		shellSingleQuote(scriptURL),
		shellSingleQuote(externalIP),
		port,
		minPort,
		maxPort,
		shellSingleQuote(secret),
	)
}

func (s *Server) handleRelayInstallScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="install-relay-node.sh"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(relayInstallScript)
}

func (s *Server) handleAdminRelayNodeInstallCommand(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid relay node id")
		return
	}
	node, err := s.store.GetRelayNode(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "relay node not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load_failed", "failed to load relay node")
		return
	}
	secret, err := s.crypto.DecryptSecret(node.EncryptedAuthSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "decrypt_failed", "failed to decrypt relay secret")
		return
	}
	scriptURL := s.relayInstallScriptURL(r)
	cmd := buildOneClickInstallCommand(scriptURL, node.Host, node.Port, 50000, 60000, secret)
	envText := strings.Join([]string{
		"EXTERNAL_IP=" + node.Host,
		fmt.Sprintf("COTURN_PORT=%d", node.Port),
		"MIN_PORT=50000",
		"MAX_PORT=60000",
		"COTURN_AUTH_SECRET=" + secret,
	}, "\n")
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":    node.ID,
		"node_name":  node.Name,
		"script_url": scriptURL,
		"command":    cmd,
		"env_text":   envText,
	})
}

type sshDeployRequest struct {
	NodeID        int64  `json:"node_id"`
	Name          string `json:"name"`
	Region        string `json:"region"`
	Host          string `json:"host"`
	ExternalIP    string `json:"external_ip"`
	Port          int    `json:"port"`
	MinPort       int    `json:"min_port"`
	MaxPort       int    `json:"max_port"`
	AuthSecret    string `json:"auth_secret"`
	SupportsUDP   *bool  `json:"supports_udp"`
	SupportsTCP   *bool  `json:"supports_tcp"`
	Priority      int    `json:"priority"`
	MaxSessions   int    `json:"max_sessions"`
	Note          string `json:"note"`
	DockerImage   string `json:"docker_image"`
	SkipFirewall  bool   `json:"skip_firewall"`
	SSHHost       string `json:"ssh_host"`
	SSHPort       int    `json:"ssh_port"`
	SSHUser       string `json:"ssh_user"`
	SSHPassword   string `json:"ssh_password"`
	SSHPrivateKey string `json:"ssh_private_key"`
	SSHPassphrase string `json:"ssh_passphrase"`
}

func (s *Server) handleAdminSSHDeployRelayNode(w http.ResponseWriter, r *http.Request) {
	var req sshDeployRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	req.SSHHost = strings.TrimSpace(req.SSHHost)
	req.SSHUser = strings.TrimSpace(req.SSHUser)
	if req.SSHUser == "" {
		req.SSHUser = "root"
	}
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if !isValidRelayHost(req.SSHHost) {
		writeError(w, http.StatusBadRequest, "invalid_ssh_host", "ssh_host must be a valid IP or domain")
		return
	}
	if req.SSHPort < 1 || req.SSHPort > 65535 {
		writeError(w, http.StatusBadRequest, "invalid_ssh_port", "ssh_port must be 1..65535")
		return
	}
	if req.SSHPassword == "" && strings.TrimSpace(req.SSHPrivateKey) == "" {
		writeError(w, http.StatusBadRequest, "missing_ssh_auth", "ssh_password or ssh_private_key is required")
		return
	}

	var existingNode *store.RelayNode
	if req.NodeID > 0 {
		n, err := s.store.GetRelayNode(r.Context(), req.NodeID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "target relay node not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load_failed", "failed to load target relay node")
			return
		}
		existingNode = n
		if req.Name == "" {
			req.Name = n.Name
		}
		if req.Region == "" {
			req.Region = n.Region
		}
		if req.Host == "" {
			req.Host = n.Host
		}
		if req.Port == 0 {
			req.Port = n.Port
		}
		if req.AuthSecret == "" {
			if dec, err := s.crypto.DecryptSecret(n.EncryptedAuthSecret); err == nil {
				req.AuthSecret = dec
			}
		}
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" {
		req.Host = req.SSHHost
	}
	if !isValidRelayHost(req.Host) {
		writeError(w, http.StatusBadRequest, "invalid_host", "host must be a valid IP or domain")
		return
	}
	if req.Name == "" {
		req.Name = req.Host
	}
	req.ExternalIP = strings.TrimSpace(req.ExternalIP)
	if req.ExternalIP == "" {
		req.ExternalIP = req.Host
	}
	if strings.ContainsAny(req.ExternalIP, " \t\r\n'\"$;|&`") {
		writeError(w, http.StatusBadRequest, "invalid_external_ip", "external_ip contains invalid characters")
		return
	}
	if req.Port == 0 {
		req.Port = 3478
	}
	if s.isMasterRelayConflict(req.SSHHost, req.Host, req.ExternalIP, req.Port, existingNode) {
		writeError(w, http.StatusBadRequest, "master_relay_conflict", "主控节点已运行内置 crossdesk_coturn（同端口冲突）且已自动纳管，无需对主控执行 SSH 自动部署")
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "invalid_port", "port must be 1..65535")
		return
	}
	if req.MinPort == 0 {
		req.MinPort = 50000
	}
	if req.MaxPort == 0 {
		req.MaxPort = 60000
	}
	if req.MinPort < 1024 || req.MaxPort > 65535 || req.MinPort >= req.MaxPort {
		writeError(w, http.StatusBadRequest, "invalid_media_ports", "min_port/max_port must be 1024..65535 with min_port < max_port")
		return
	}
	req.DockerImage = strings.TrimSpace(req.DockerImage)
	if strings.ContainsAny(req.DockerImage, " \t\r\n'\"$;|&`") {
		writeError(w, http.StatusBadRequest, "invalid_image", "docker_image contains invalid characters")
		return
	}
	req.AuthSecret = strings.TrimSpace(req.AuthSecret)
	if req.AuthSecret == "" {
		sec, err := crypto.RandomHex(32)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "secret_failed", "failed to generate secret")
			return
		}
		req.AuthSecret = sec
	} else if len(req.AuthSecret) < 8 {
		writeError(w, http.StatusBadRequest, "invalid_secret", "auth_secret must be at least 8 characters")
		return
	}

	authMethods, err := buildSSHAuthMethods(req.SSHPassword, req.SSHPrivateKey, req.SSHPassphrase)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ssh_key", err.Error())
		return
	}

	jobID, err := crypto.RandomHex(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_id_failed", "failed to allocate deploy job id")
		return
	}

	job := s.deploys.create(RelayDeployJobView{
		ID:         jobID,
		Status:     deployJobStatusRunning,
		Step:       "connecting_ssh",
		NodeName:   req.Name,
		NodeRegion: req.Region,
		SSHHost:    req.SSHHost,
		NodeHost:   req.Host,
		Port:       req.Port,
		StartedAt:  time.Now().Unix(),
	}, []string{req.AuthSecret, req.SSHPassword, req.SSHPassphrase})

	go s.runSSHRelayDeployJob(job, req, existingNode, authMethods)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"job": job.snapshot(),
	})
}

func (s *Server) handleAdminListDeployJobs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs": s.deploys.list(),
	})
}

func (s *Server) handleAdminGetDeployJob(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	job, ok := s.deploys.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "deploy job not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job": job.snapshot(),
	})
}

func buildSSHAuthMethods(password, privateKey, passphrase string) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if strings.TrimSpace(privateKey) != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(privateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("invalid ssh private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if password != "" {
		methods = append(methods,
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = password
				}
				return answers, nil
			}),
		)
	}
	return methods, nil
}

func buildRemoteDeployStdin(req sshDeployRequest) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "export EXTERNAL_IP=%s\n", shellSingleQuote(req.ExternalIP))
	fmt.Fprintf(&buf, "export COTURN_PORT=%d\n", req.Port)
	fmt.Fprintf(&buf, "export MIN_PORT=%d\n", req.MinPort)
	fmt.Fprintf(&buf, "export MAX_PORT=%d\n", req.MaxPort)
	fmt.Fprintf(&buf, "export COTURN_AUTH_SECRET=%s\n", shellSingleQuote(req.AuthSecret))
	if req.DockerImage != "" {
		fmt.Fprintf(&buf, "export COTURN_IMAGE=%s\n", shellSingleQuote(req.DockerImage))
	}
	if req.SkipFirewall {
		buf.WriteString("export SKIP_FIREWALL=1\n")
	}
	buf.Write(relayInstallScript)
	return buf.Bytes()
}

func (s *Server) runSSHRelayDeployJob(job *relayDeployJob, req sshDeployRequest, existingNode *store.RelayNode, authMethods []ssh.AuthMethod) {
	addr := net.JoinHostPort(req.SSHHost, strconv.Itoa(req.SSHPort))
	job.appendLog(fmt.Sprintf("[master] Connecting to %s@%s via SSH...", req.SSHUser, addr))

	sshCfg := &ssh.ClientConfig{
		User:            req.SSHUser,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		job.fail(fmt.Sprintf("SSH connection failed: %v", err))
		return
	}
	defer func() { _ = client.Close() }()
	job.appendLog("[master] SSH connected. Running remote Coturn deployment script...")
	job.setStep("deploying_coturn")

	session, err := client.NewSession()
	if err != nil {
		job.fail(fmt.Sprintf("create SSH session failed: %v", err))
		return
	}
	defer func() { _ = session.Close() }()

	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		job.fail(fmt.Sprintf("open stdout pipe failed: %v", err))
		return
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		job.fail(fmt.Sprintf("open stderr pipe failed: %v", err))
		return
	}
	stdinPayload := buildRemoteDeployStdin(req)
	session.Stdin = bytes.NewReader(stdinPayload)

	remoteCmd := "bash -s"
	if req.SSHUser != "root" {
		if req.SSHPassword != "" {
			// Save stdin script to a 0600 temp file so sudo -S can read the password cleanly on stdin if needed.
			tmpSess, tmpErr := client.NewSession()
			if tmpErr == nil {
				tmpSess.Stdin = bytes.NewReader(stdinPayload)
				out, uploadErr := tmpSess.CombinedOutput("umask 077 && f=$(mktemp /tmp/cd-relay-XXXXXX.sh) && cat >\"$f\" && echo \"$f\"")
				_ = tmpSess.Close()
				tmpPath := strings.TrimSpace(string(out))
				if uploadErr == nil && strings.HasPrefix(tmpPath, "/tmp/cd-relay-") {
					session.Stdin = strings.NewReader(req.SSHPassword + "\n")
					remoteCmd = fmt.Sprintf("trap 'rm -f %s' EXIT; if [ \"$(id -u)\" -eq 0 ]; then bash %s; elif sudo -n true 2>/dev/null; then sudo -n bash %s; else sudo -S -p '' bash %s; fi",
						shellSingleQuote(tmpPath), shellSingleQuote(tmpPath), shellSingleQuote(tmpPath), shellSingleQuote(tmpPath))
				} else {
					remoteCmd = "if [ \"$(id -u)\" -eq 0 ]; then bash -s; else sudo -n bash -s; fi"
				}
			} else {
				remoteCmd = "if [ \"$(id -u)\" -eq 0 ]; then bash -s; else sudo -n bash -s; fi"
			}
		} else {
			remoteCmd = "if [ \"$(id -u)\" -eq 0 ]; then bash -s; else sudo -n bash -s; fi"
		}
	}

	if err := session.Start(remoteCmd); err != nil {
		job.fail(fmt.Sprintf("start remote script failed: %v", err))
		return
	}

	var readWG sync.WaitGroup
	streamPipe := func(r io.Reader) {
		defer readWG.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 4096), 64*1024)
		for sc.Scan() {
			job.appendLog(sc.Text())
		}
	}
	readWG.Add(2)
	go streamPipe(stdoutPipe)
	go streamPipe(stderrPipe)

	waitDone := make(chan error, 1)
	go func() {
		readWG.Wait()
		waitDone <- session.Wait()
	}()

	select {
	case err = <-waitDone:
	case <-time.After(sshDeployTimeout):
		_ = session.Close()
		_ = client.Close()
		job.fail("remote deployment timed out after 5 minutes")
		return
	}
	if err != nil {
		job.fail(fmt.Sprintf("remote deployment failed: %v", err))
		return
	}

	job.setStep("registering_node")
	job.appendLog("[master] Remote Coturn started. Registering node in master pool...")

	encSecret, err := s.crypto.EncryptSecret(req.AuthSecret)
	if err != nil {
		job.fail(fmt.Sprintf("encrypt auth secret failed: %v", err))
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var savedNode *store.RelayNode
	if existingNode != nil {
		savedNode, err = s.store.UpdateRelayNode(ctx, existingNode.ID, func(n *store.RelayNode) {
			n.Name = req.Name
			n.Region = req.Region
			n.Host = req.Host
			n.Port = req.Port
			n.EncryptedAuthSecret = encSecret
			n.SupportsUDP = udp
			n.SupportsTCP = tcp
			n.Enabled = true
			if req.Priority > 0 {
				n.Priority = req.Priority
			}
			if req.MaxSessions >= 0 {
				n.MaxSessions = req.MaxSessions
			}
			if req.Note != "" {
				n.Note = req.Note
			}
		})
	} else {
		savedNode, err = s.store.CreateRelayNode(ctx, store.RelayNode{
			Name:                req.Name,
			Region:              req.Region,
			Host:                req.Host,
			Port:                req.Port,
			EncryptedAuthSecret: encSecret,
			SupportsUDP:         udp,
			SupportsTCP:         tcp,
			Enabled:             true,
			Priority:            req.Priority,
			MaxSessions:         req.MaxSessions,
			Note:                req.Note,
		})
		if errors.Is(err, store.ErrConflict) {
			// Host:Port already exists in DB — update its secret and settings in place!
			if nodes, listErr := s.store.ListRelayNodes(ctx); listErr == nil {
				targetHost := strings.ToLower(strings.TrimSpace(req.Host))
				for _, n := range nodes {
					if strings.EqualFold(n.Host, targetHost) && n.Port == req.Port {
						savedNode, err = s.store.UpdateRelayNode(ctx, n.ID, func(cur *store.RelayNode) {
							cur.Name = req.Name
							cur.Region = req.Region
							cur.EncryptedAuthSecret = encSecret
							cur.SupportsUDP = udp
							cur.SupportsTCP = tcp
							cur.Enabled = true
							if req.Priority > 0 {
								cur.Priority = req.Priority
							}
							cur.MaxSessions = req.MaxSessions
							cur.Note = req.Note
						})
						break
					}
				}
			}
		}
	}
	if err != nil || savedNode == nil {
		job.fail(fmt.Sprintf("save relay node to database failed: %v", err))
		return
	}

	_ = s.relays.Reload(context.Background())
	job.setStep("probing_stun")
	job.appendLog(fmt.Sprintf("[master] Running STUN UDP/TCP health probe against %s:%d...", savedNode.Host, savedNode.Port))

	health, _ := s.relays.ProbeNode(savedNode.ID)
	if health.Healthy {
		job.appendLog(fmt.Sprintf("[master] STUN probe PASSED! RTT=%dms (UDP:%v TCP:%v). Node #%d is LIVE!",
			health.MasterRTTMs, health.UDPOK, health.TCPOK, savedNode.ID))
	} else {
		job.appendLog(fmt.Sprintf("[master] WARNING: Coturn is running on remote host, but master STUN probe failed (%s). Please ensure cloud security group opens %d TCP/UDP and %d-%d UDP, then click '探测' again.",
			health.LastError, req.Port, req.MinPort, req.MaxPort))
	}
	job.succeed(savedNode.ID, &health)
}

func (s *Server) isMasterRelayConflict(sshHost, host, externalIP string, port int, existingNode *store.RelayNode) bool {
	masterHost := strings.ToLower(strings.TrimSpace(s.cfg.MasterRelayHost))
	masterPort := s.cfg.MasterRelayPort
	if masterPort <= 0 {
		masterPort = 3478
	}
	if existingNode != nil && s.relays != nil && s.relays.IsMasterNode(existingNode.Host, existingNode.Port) && port == masterPort {
		return true
	}
	if masterHost == "" || port != masterPort {
		return false
	}
	candidates := []string{masterHost}
	if raw := strings.TrimSpace(s.cfg.PublicBaseURL); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" && h != masterHost {
				candidates = append(candidates, h)
			}
		}
	}
	targets := []string{
		strings.ToLower(strings.TrimSpace(sshHost)),
		strings.ToLower(strings.TrimSpace(host)),
		strings.ToLower(strings.TrimSpace(strings.Split(externalIP, "/")[0])),
	}
	for _, t := range targets {
		if t == "" {
			continue
		}
		for _, c := range candidates {
			if t == c {
				return true
			}
		}
	}
	return false
}
