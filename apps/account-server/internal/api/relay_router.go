package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

const (
	stunMagicCookie       = 0x2112A442
	stunBindingRequest    = 0x0001
	stunBindingSuccess    = 0x0101
	relayProbeTimeout     = 2 * time.Second
	clientProbeTTL        = 10 * time.Minute
	sessionRouteCacheTTL  = 5 * time.Minute
	maxRecentRouteRecords = 50
	maxTurnICEEndpoints   = 8
	maxStunICEEndpoints   = 8
)

type PublicRelayNode struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Region      string `json:"region"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	SupportsUDP bool   `json:"supports_udp"`
	SupportsTCP bool   `json:"supports_tcp"`
}

type RelayNodeHealth struct {
	Healthy             bool   `json:"healthy"`
	Probed              bool   `json:"probed"`
	UDPOK               bool   `json:"udp_ok"`
	TCPOK               bool   `json:"tcp_ok"`
	MasterRTTMs         int64  `json:"master_rtt_ms"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastProbeAt         int64  `json:"last_probe_at"`
	LastError           string `json:"last_error,omitempty"`
}

type RelayNodeView struct {
	store.RelayNode
	HasSecret        bool            `json:"has_secret"`
	IsMaster         bool            `json:"is_master"`
	Health           RelayNodeHealth `json:"health"`
	ActiveSessions   int             `json:"active_sessions"`
	ClientProbeCount int             `json:"client_probe_count"`
}

type ClientRelayProbeInput struct {
	NodeID  int64   `json:"node_id"`
	RTTMs   float64 `json:"rtt_ms"`
	LossPct float64 `json:"loss_pct"`
	OK      bool    `json:"ok"`
}

type clientProbeEntry struct {
	RTTMs      float64
	LossPct    float64
	OK         bool
	ReportedAt time.Time
}

type RouteDecisionRecord struct {
	Timestamp      int64    `json:"timestamp"`
	TransmissionID string   `json:"transmission_id"`
	ControllerID   string   `json:"controller_id"`
	HostIP         string   `json:"host_ip,omitempty"`
	ControllerIP   string   `json:"controller_ip,omitempty"`
	PrimaryNodeID  int64    `json:"primary_node_id"`
	PrimaryName    string   `json:"primary_name"`
	PrimaryRegion  string   `json:"primary_region"`
	NodeNames      []string `json:"node_names"`
	Strategy       string   `json:"strategy"`
	EstimatedRTTMs int64    `json:"estimated_rtt_ms"`
}

type cachedSessionRoute struct {
	nodes          []activeRelayNode
	strategy       string
	estimatedRTTMs int64
	expiresAt      time.Time
}

type activeRelayNode struct {
	store.RelayNode
	authSecret string
}

type relayManager struct {
	store        *store.Store
	crypto       *crypto.Manager
	credTTL      time.Duration
	probeEvery   time.Duration
	maxICENodes  int

	mu            sync.RWMutex
	masterHost    string
	masterPort    int
	nodes         map[int64]activeRelayNode
	health        map[int64]RelayNodeHealth
	deviceProbes  map[string]map[int64]clientProbeEntry // normalized device_id -> node_id -> probe
	ipProbes      map[string]map[int64]clientProbeEntry // client_ip -> node_id -> probe
	sessionRoutes map[string]cachedSessionRoute         // "txID|ctrlID" -> selected nodes
	recentRoutes  []RouteDecisionRecord

	stopOnce sync.Once
	stopCh   chan struct{}
}

func newRelayManager(st *store.Store, cm *crypto.Manager, credTTL, probeEvery time.Duration, maxICENodes int) *relayManager {
	if credTTL <= 0 {
		credTTL = time.Hour
	}
	if maxICENodes <= 0 {
		maxICENodes = 3
	}
	if maxICENodes > 4 {
		maxICENodes = 4
	}
	rm := &relayManager{
		store:         st,
		crypto:        cm,
		credTTL:       credTTL,
		probeEvery:    probeEvery,
		maxICENodes:   maxICENodes,
		nodes:         make(map[int64]activeRelayNode),
		health:        make(map[int64]RelayNodeHealth),
		deviceProbes:  make(map[string]map[int64]clientProbeEntry),
		ipProbes:      make(map[string]map[int64]clientProbeEntry),
		sessionRoutes: make(map[string]cachedSessionRoute),
		stopCh:        make(chan struct{}),
	}
	if err := rm.Reload(context.Background()); err != nil {
		log.Printf("relay-manager initial load failed: %v", err)
	}
	if probeEvery > 0 {
		go rm.probeLoop()
	}
	return rm
}

func (rm *relayManager) Close() {
	rm.stopOnce.Do(func() {
		close(rm.stopCh)
	})
}

func (rm *relayManager) EnsureMasterRelayNode(ctx context.Context, host string, port int, secret, name, region string, priority int) error {
	host = strings.ToLower(strings.TrimSpace(host))
	secret = strings.TrimSpace(secret)
	if host == "" || secret == "" {
		return nil
	}
	if port <= 0 || port > 65535 {
		port = 3478
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "主控内置中继"
	}
	region = strings.ToLower(strings.TrimSpace(region))
	if region == "" {
		region = "global"
	}
	if priority <= 0 || priority > 1000 {
		priority = 100
	}

	rm.mu.Lock()
	rm.masterHost = host
	rm.masterPort = port
	rm.mu.Unlock()

	existingList, err := rm.store.ListRelayNodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range existingList {
		if strings.EqualFold(strings.TrimSpace(n.Host), host) && n.Port == port {
			dec, decErr := rm.crypto.DecryptSecret(n.EncryptedAuthSecret)
			if decErr == nil && dec == secret {
				return nil
			}
			enc, encErr := rm.crypto.EncryptSecret(secret)
			if encErr != nil {
				return encErr
			}
			if _, updErr := rm.store.UpdateRelayNode(ctx, n.ID, func(rn *store.RelayNode) {
				rn.EncryptedAuthSecret = enc
			}); updErr != nil {
				return updErr
			}
			log.Printf("relay-manager synced master relay secret id=%d host=%s:%d", n.ID, host, port)
			return rm.Reload(ctx)
		}
	}

	enc, err := rm.crypto.EncryptSecret(secret)
	if err != nil {
		return err
	}
	created, err := rm.store.CreateRelayNode(ctx, store.RelayNode{
		Name:                name,
		Region:              region,
		Host:                host,
		Port:                port,
		EncryptedAuthSecret: enc,
		SupportsUDP:         true,
		SupportsTCP:         true,
		Enabled:             true,
		Priority:            priority,
		MaxSessions:         0,
		Note:                "主控内置 Coturn 自动纳管",
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return rm.Reload(ctx)
		}
		return err
	}
	log.Printf("relay-manager auto-registered master relay node id=%d host=%s:%d region=%s", created.ID, created.Host, created.Port, created.Region)
	return rm.Reload(ctx)
}

func (rm *relayManager) IsMasterNode(host string, port int) bool {
	rm.mu.RLock()
	mh, mp := rm.masterHost, rm.masterPort
	rm.mu.RUnlock()
	return mh != "" && strings.EqualFold(strings.TrimSpace(host), mh) && port == mp
}

func (rm *relayManager) Reload(ctx context.Context) error {
	list, err := rm.store.ListRelayNodes(ctx)
	if err != nil {
		return err
	}
	next := make(map[int64]activeRelayNode, len(list))
	for _, n := range list {
		secret, err := rm.crypto.DecryptSecret(n.EncryptedAuthSecret)
		if err != nil {
			log.Printf("relay-manager decrypt secret failed node=%d (%s): %v", n.ID, n.Name, err)
			continue
		}
		next[n.ID] = activeRelayNode{
			RelayNode:  n,
			authSecret: secret,
		}
	}
	rm.mu.Lock()
	rm.nodes = next
	for id := range rm.health {
		if _, ok := next[id]; !ok {
			delete(rm.health, id)
		}
	}
	rm.mu.Unlock()
	return nil
}

func (rm *relayManager) probeLoop() {
	// Run an initial probe pass shortly after startup.
	select {
	case <-time.After(2 * time.Second):
		rm.ProbeAllEnabled()
	case <-rm.stopCh:
		return
	}
	ticker := time.NewTicker(rm.probeEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			rm.ProbeAllEnabled()
			rm.gcStaleState()
		case <-rm.stopCh:
			return
		}
	}
}

func (rm *relayManager) gcStaleState() {
	now := time.Now()
	rm.mu.Lock()
	defer rm.mu.Unlock()
	for k, sr := range rm.sessionRoutes {
		if now.After(sr.expiresAt) {
			delete(rm.sessionRoutes, k)
		}
	}
	for dev, m := range rm.deviceProbes {
		for nid, e := range m {
			if now.Sub(e.ReportedAt) > clientProbeTTL {
				delete(m, nid)
			}
		}
		if len(m) == 0 {
			delete(rm.deviceProbes, dev)
		}
	}
	for ip, m := range rm.ipProbes {
		for nid, e := range m {
			if now.Sub(e.ReportedAt) > clientProbeTTL {
				delete(m, nid)
			}
		}
		if len(m) == 0 {
			delete(rm.ipProbes, ip)
		}
	}
}

func (rm *relayManager) ProbeAllEnabled() {
	rm.mu.RLock()
	targets := make([]activeRelayNode, 0, len(rm.nodes))
	for _, n := range rm.nodes {
		if n.Enabled {
			targets = append(targets, n)
		}
	}
	rm.mu.RUnlock()

	var wg sync.WaitGroup
	for _, n := range targets {
		wg.Add(1)
		go func(node activeRelayNode) {
			defer wg.Done()
			rm.ProbeNode(node.ID)
		}(n)
	}
	wg.Wait()
}

func (rm *relayManager) ProbeNode(id int64) (RelayNodeHealth, bool) {
	rm.mu.RLock()
	node, ok := rm.nodes[id]
	prev := rm.health[id]
	rm.mu.RUnlock()
	if !ok {
		return RelayNodeHealth{}, false
	}

	udpOK := false
	tcpOK := false
	var bestRTT int64 = -1
	var errs []string

	if node.SupportsUDP {
		rtt, err := probeSTUNUDP(node.Host, node.Port, relayProbeTimeout)
		if err == nil {
			udpOK = true
			bestRTT = rtt.Milliseconds()
			if bestRTT < 1 {
				bestRTT = 1
			}
		} else {
			errs = append(errs, "udp: "+err.Error())
		}
	}
	if node.SupportsTCP {
		rtt, err := probeSTUNTCP(node.Host, node.Port, relayProbeTimeout)
		if err == nil {
			tcpOK = true
			ms := rtt.Milliseconds()
			if ms < 1 {
				ms = 1
			}
			if bestRTT < 0 || ms < bestRTT {
				bestRTT = ms
			}
		} else {
			errs = append(errs, "tcp: "+err.Error())
		}
	}

	okNow := udpOK || tcpOK
	next := RelayNodeHealth{
		Probed:      true,
		UDPOK:       udpOK,
		TCPOK:       tcpOK,
		MasterRTTMs: bestRTT,
		LastProbeAt: time.Now().Unix(),
	}
	if okNow {
		next.Healthy = true
		next.ConsecutiveFailures = 0
		next.LastError = ""
	} else {
		next.ConsecutiveFailures = prev.ConsecutiveFailures + 1
		// Circuit breaker trips after 2 consecutive failures (or immediately if never healthy).
		if !prev.Probed || next.ConsecutiveFailures >= 2 {
			next.Healthy = false
		} else {
			next.Healthy = prev.Healthy
		}
		next.LastError = strings.Join(errs, "; ")
	}

	rm.mu.Lock()
	if _, stillExists := rm.nodes[id]; stillExists {
		rm.health[id] = next
	}
	rm.mu.Unlock()
	return next, true
}

// probeSTUNUDP sends an RFC 5389 STUN Binding Request over UDP and validates the Binding Success Response.
func probeSTUNUDP(host string, port int, timeout time.Duration) (time.Duration, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req, txID, err := buildSTUNBindingRequest()
	if err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return 0, err
	}
	if err := validateSTUNBindingResponse(resp[:n], txID); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// probeSTUNTCP dials TCP to the STUN/TURN port and verifies STUN Binding Response (falling back to TCP connect if server speaks TURN-only).
func probeSTUNTCP(host string, port int, timeout time.Duration) (time.Duration, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	dialRTT := time.Since(start)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req, txID, err := buildSTUNBindingRequest()
	if err != nil {
		return dialRTT, nil
	}
	reqStart := time.Now()
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return 0, err
	}
	if err := validateSTUNBindingResponse(resp[:n], txID); err != nil {
		return 0, err
	}
	return time.Since(reqStart), nil
}

func buildSTUNBindingRequest() ([]byte, [12]byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID, nil
}

func validateSTUNBindingResponse(resp []byte, txID [12]byte) error {
	if len(resp) < 20 {
		return fmt.Errorf("short stun response (%d bytes)", len(resp))
	}
	msgType := binary.BigEndian.Uint16(resp[0:2])
	if msgType != stunBindingSuccess {
		return fmt.Errorf("unexpected stun type 0x%04x", msgType)
	}
	cookie := binary.BigEndian.Uint32(resp[4:8])
	if cookie != stunMagicCookie {
		return fmt.Errorf("invalid stun magic cookie")
	}
	if !bytes.Equal(resp[8:20], txID[:]) {
		return fmt.Errorf("stun transaction id mismatch")
	}
	return nil
}

func (rm *relayManager) RecordClientProbes(deviceID, clientIP string, probes []ClientRelayProbeInput) int {
	if len(probes) == 0 {
		return 0
	}
	devKey := crypto.NormalizeDeviceID(strings.TrimPrefix(strings.TrimSpace(deviceID), "C-"))
	ipKey := strings.TrimSpace(clientIP)
	now := time.Now()

	rm.mu.Lock()
	defer rm.mu.Unlock()
	recorded := 0
	for _, p := range probes {
		if _, exists := rm.nodes[p.NodeID]; !exists {
			continue
		}
		rtt := p.RTTMs
		if math.IsNaN(rtt) || math.IsInf(rtt, 0) || rtt < 0 {
			rtt = 0
		}
		if rtt > 30000 {
			rtt = 30000
		}
		loss := p.LossPct
		if math.IsNaN(loss) || math.IsInf(loss, 0) || loss < 0 {
			loss = 0
		}
		if loss > 100 {
			loss = 100
		}
		entry := clientProbeEntry{
			RTTMs:      rtt,
			LossPct:    loss,
			OK:         p.OK,
			ReportedAt: now,
		}
		if devKey != "" {
			m := rm.deviceProbes[devKey]
			if m == nil {
				m = make(map[int64]clientProbeEntry)
				rm.deviceProbes[devKey] = m
			}
			m[p.NodeID] = entry
		}
		if ipKey != "" {
			m := rm.ipProbes[ipKey]
			if m == nil {
				m = make(map[int64]clientProbeEntry)
				rm.ipProbes[ipKey] = m
			}
			m[p.NodeID] = entry
		}
		recorded++
	}
	return recorded
}

func (rm *relayManager) lookupEndpointProbeLocked(deviceID, clientIP string, nodeID int64, now time.Time) (clientProbeEntry, bool) {
	devKey := crypto.NormalizeDeviceID(strings.TrimPrefix(strings.TrimSpace(deviceID), "C-"))
	if devKey != "" {
		if m, ok := rm.deviceProbes[devKey]; ok {
			if e, ok := m[nodeID]; ok && now.Sub(e.ReportedAt) <= clientProbeTTL {
				return e, true
			}
		}
	}
	ipKey := strings.TrimSpace(clientIP)
	if ipKey != "" {
		if m, ok := rm.ipProbes[ipKey]; ok {
			if e, ok := m[nodeID]; ok && now.Sub(e.ReportedAt) <= clientProbeTTL {
				return e, true
			}
		}
	}
	return clientProbeEntry{}, false
}

func (rm *relayManager) ListPublicNodes() []PublicRelayNode {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	out := make([]PublicRelayNode, 0, len(rm.nodes))
	for _, n := range rm.nodes {
		if !n.Enabled {
			continue
		}
		h := rm.health[n.ID]
		if h.Probed && !h.Healthy {
			continue
		}
		out = append(out, PublicRelayNode{
			ID:          n.ID,
			Name:        n.Name,
			Region:      n.Region,
			Host:        n.Host,
			Port:        n.Port,
			SupportsUDP: n.SupportsUDP,
			SupportsTCP: n.SupportsTCP,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func (rm *relayManager) ListAdminViews() ([]RelayNodeView, []RouteDecisionRecord) {
	now := time.Now()
	rm.mu.RLock()
	defer rm.mu.RUnlock()

	activeByNode := make(map[int64]int)
	for _, sr := range rm.sessionRoutes {
		if now.Before(sr.expiresAt) && len(sr.nodes) > 0 {
			activeByNode[sr.nodes[0].ID]++
		}
	}
	probeCountByNode := make(map[int64]int)
	for _, m := range rm.deviceProbes {
		for nid, e := range m {
			if now.Sub(e.ReportedAt) <= clientProbeTTL {
				probeCountByNode[nid]++
			}
		}
	}

	views := make([]RelayNodeView, 0, len(rm.nodes))
	for _, n := range rm.nodes {
		views = append(views, RelayNodeView{
			RelayNode:        n.RelayNode,
			HasSecret:        n.authSecret != "",
			IsMaster:         rm.masterHost != "" && strings.EqualFold(strings.TrimSpace(n.Host), rm.masterHost) && n.Port == rm.masterPort,
			Health:           rm.health[n.ID],
			ActiveSessions:   activeByNode[n.ID],
			ClientProbeCount: probeCountByNode[n.ID],
		})
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].Priority != views[j].Priority {
			return views[i].Priority < views[j].Priority
		}
		return views[i].ID < views[j].ID
	})

	recent := make([]RouteDecisionRecord, len(rm.recentRoutes))
	copy(recent, rm.recentRoutes)
	return views, recent
}

// HasActiveNodes reports whether at least one enabled & healthy (or not-yet-probed) node with a valid secret exists.
func (rm *relayManager) HasActiveNodes() bool {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return len(rm.eligibleNodesLocked()) > 0
}

func (rm *relayManager) eligibleNodesLocked() []activeRelayNode {
	out := make([]activeRelayNode, 0, len(rm.nodes))
	for _, n := range rm.nodes {
		if !n.Enabled || n.authSecret == "" || (!n.SupportsUDP && !n.SupportsTCP) {
			continue
		}
		h := rm.health[n.ID]
		if h.Probed && !h.Healthy {
			continue
		}
		out = append(out, n)
	}
	return out
}

func sessionRouteKey(transmissionID, controllerID string) string {
	return strings.TrimSpace(transmissionID) + "|" + strings.TrimSpace(controllerID)
}

// SelectNodesForSession picks (or reuses cached) optimal ordered relay nodes for a (host, controller) session.
// Reusing the cached list guarantees Host (user_join_transmission) and Controller (offer) get the exact same primary & fallback relay nodes.
func (rm *relayManager) SelectNodesForSession(transmissionID, hostID, hostIP, controllerID, controllerIP string, useCache bool) ([]activeRelayNode, string, int64) {
	key := sessionRouteKey(transmissionID, controllerID)
	now := time.Now()

	rm.mu.Lock()
	defer rm.mu.Unlock()

	if useCache && transmissionID != "" && controllerID != "" {
		if cached, ok := rm.sessionRoutes[key]; ok && now.Before(cached.expiresAt) {
			// Filter out any node that was disabled/deleted/unhealthy since caching.
			valid := make([]activeRelayNode, 0, len(cached.nodes))
			for _, cn := range cached.nodes {
				cur, exists := rm.nodes[cn.ID]
				if !exists || !cur.Enabled || cur.authSecret == "" {
					continue
				}
				if h := rm.health[cur.ID]; h.Probed && !h.Healthy {
					continue
				}
				valid = append(valid, cur)
			}
			if len(valid) > 0 {
				return valid, cached.strategy, cached.estimatedRTTMs
			}
		}
	}

	eligible := rm.eligibleNodesLocked()
	if len(eligible) == 0 {
		return nil, "", 0
	}

	activeSessions := make(map[int64]int)
	for _, sr := range rm.sessionRoutes {
		if now.Before(sr.expiresAt) && len(sr.nodes) > 0 {
			activeSessions[sr.nodes[0].ID]++
		}
	}

	type scoredNode struct {
		node           activeRelayNode
		score          float64
		estimatedRTTMs int64
		mode           string
	}

	scored := make([]scoredNode, 0, len(eligible))
	anyBothProbed := false
	anySingleProbed := false

	for _, n := range eligible {
		hp, hasH := rm.lookupEndpointProbeLocked(hostID, hostIP, n.ID, now)
		cp, hasC := rm.lookupEndpointProbeLocked(controllerID, controllerIP, n.ID, now)

		var score float64
		var estRTT int64
		var mode string

		switch {
		case hasH && hasC:
			anyBothProbed = true
			mode = "both_probed"
			if !hp.OK || !cp.OK {
				score = 20000
			} else {
				score = hp.RTTMs + cp.RTTMs + hp.LossPct*15 + cp.LossPct*15
				estRTT = int64(math.Round(hp.RTTMs + cp.RTTMs))
			}
		case hasH || hasC:
			anySingleProbed = true
			mode = "single_probed"
			p := hp
			if hasC {
				p = cp
			}
			if !p.OK {
				score = 20000
			} else {
				score = p.RTTMs*2 + p.LossPct*15 + 120
				estRTT = int64(math.Round(p.RTTMs * 2))
			}
		default:
			mode = "multi_region_ice"
			score = 500
			if h := rm.health[n.ID]; h.Probed && h.MasterRTTMs > 0 {
				// Mild tie-break using master RTT when no client probes exist.
				score += float64(h.MasterRTTMs) * 0.25
				estRTT = h.MasterRTTMs
			}
		}

		// Soft load penalty when node approaches or exceeds max_sessions.
		if n.MaxSessions > 0 {
			used := activeSessions[n.ID]
			if used >= n.MaxSessions {
				score += 5000 + float64(used-n.MaxSessions)*50
			} else {
				ratio := float64(used) / float64(n.MaxSessions)
				score += ratio * 40
			}
		}

		// Subtle priority tie-breaker (priority 100 is neutral).
		score += float64(n.Priority-100) * 0.2

		scored = append(scored, scoredNode{
			node:           n,
			score:          score,
			estimatedRTTMs: estRTT,
			mode:           mode,
		})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score < scored[j].score
		}
		if scored[i].node.Priority != scored[j].node.Priority {
			return scored[i].node.Priority < scored[j].node.Priority
		}
		return scored[i].node.ID < scored[j].node.ID
	})

	limit := rm.maxICENodes
	if limit > len(scored) {
		limit = len(scored)
	}

	selected := make([]activeRelayNode, 0, limit)
	if !anyBothProbed && !anySingleProbed && len(scored) > limit {
		// Without client probes, diversify regions in Top-K so ICE natively races
		// domestic + cross-border + overseas nodes in parallel.
		seenRegion := make(map[string]bool)
		usedIdx := make(map[int]bool)
		for i, sc := range scored {
			if len(selected) >= limit {
				break
			}
			if !seenRegion[sc.node.Region] {
				seenRegion[sc.node.Region] = true
				usedIdx[i] = true
				selected = append(selected, sc.node)
			}
		}
		for i, sc := range scored {
			if len(selected) >= limit {
				break
			}
			if !usedIdx[i] {
				selected = append(selected, sc.node)
			}
		}
	} else {
		for i := 0; i < limit; i++ {
			selected = append(selected, scored[i].node)
		}
	}

	strategy := scored[0].mode
	estRTT := scored[0].estimatedRTTMs

	if transmissionID != "" && controllerID != "" {
		rm.sessionRoutes[key] = cachedSessionRoute{
			nodes:          selected,
			strategy:       strategy,
			estimatedRTTMs: estRTT,
			expiresAt:      now.Add(sessionRouteCacheTTL),
		}
		names := make([]string, 0, len(selected))
		for _, n := range selected {
			names = append(names, n.Name)
		}
		rec := RouteDecisionRecord{
			Timestamp:      now.Unix(),
			TransmissionID: transmissionID,
			ControllerID:   controllerID,
			HostIP:         hostIP,
			ControllerIP:   controllerIP,
			PrimaryNodeID:  selected[0].ID,
			PrimaryName:    selected[0].Name,
			PrimaryRegion:  selected[0].Region,
			NodeNames:      names,
			Strategy:       strategy,
			EstimatedRTTMs: estRTT,
		}
		rm.recentRoutes = append([]RouteDecisionRecord{rec}, rm.recentRoutes...)
		if len(rm.recentRoutes) > maxRecentRouteRecords {
			rm.recentRoutes = rm.recentRoutes[:maxRecentRouteRecords]
		}
	}

	return selected, strategy, estRTT
}

// SelectBestNodeForSingleClient selects the best relay node for a single client (used on legacy login fallback).
func (rm *relayManager) SelectBestNodeForSingleClient(userID, clientIP string) (activeRelayNode, bool) {
	nodes, _, _ := rm.SelectNodesForSession("", userID, clientIP, "", "", false)
	if len(nodes) == 0 {
		return activeRelayNode{}, false
	}
	return nodes[0], true
}

func formatICEHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func mintTurnCredential(secret, recipient string, expiresAt int64) (username, password string) {
	username = strconv.FormatInt(expiresAt, 10) + ":" + recipient
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	password = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return username, password
}

// BuildICEPayload constructs exact MiniRTC-compatible "ice" and legacy "turn" JSON objects
// matching kunkundi/crossdesk-server's IceServerConfigIssuer::Issue format.
func (rm *relayManager) BuildICEPayload(nodes []activeRelayNode, recipient string) (iceObj map[string]any, turnObj map[string]any, err error) {
	if len(nodes) == 0 || strings.TrimSpace(recipient) == "" {
		return nil, nil, fmt.Errorf("empty nodes or recipient")
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, nil, err
	}
	configID := hex.EncodeToString(rnd[:])
	now := time.Now().Unix()
	expiresAt := now + int64(rm.credTTL.Seconds())

	servers := make([]map[string]any, 0, len(nodes)*2)
	seenHostPort := make(map[string]bool)
	turnEndpoints := 0
	stunEndpoints := 0

	for _, n := range nodes {
		hostPortKey := strings.ToLower(n.Host) + ":" + strconv.Itoa(n.Port)
		if seenHostPort[hostPortKey] {
			continue
		}
		seenHostPort[hostPortKey] = true

		// Calculate how many TURN URLs this node will add.
		turnURLs := make([]string, 0, 2)
		iceHost := formatICEHost(n.Host)
		portStr := strconv.Itoa(n.Port)
		if n.SupportsUDP {
			turnURLs = append(turnURLs, fmt.Sprintf("turn:%s:%s?transport=udp", iceHost, portStr))
		}
		if n.SupportsTCP {
			turnURLs = append(turnURLs, fmt.Sprintf("turn:%s:%s?transport=tcp", iceHost, portStr))
		}
		if len(turnURLs) == 0 {
			continue
		}
		if turnEndpoints+len(turnURLs) > maxTurnICEEndpoints {
			break
		}

		if stunEndpoints < maxStunICEEndpoints && n.SupportsUDP {
			servers = append(servers, map[string]any{
				"urls": []string{fmt.Sprintf("stun:%s:%s", iceHost, portStr)},
			})
			stunEndpoints++
		}

		username, password := mintTurnCredential(n.authSecret, recipient+":"+configID, expiresAt)
		servers = append(servers, map[string]any{
			"urls":       turnURLs,
			"username":   username,
			"credential": password,
			"expires_at": expiresAt,
		})
		turnEndpoints += len(turnURLs)

		if turnObj == nil {
			turnObj = map[string]any{
				"host":       n.Host,
				"port":       n.Port,
				"username":   username,
				"password":   password,
				"expires_at": expiresAt,
			}
		}
	}

	if turnObj == nil {
		return nil, nil, fmt.Errorf("no valid turn endpoints")
	}

	iceObj = map[string]any{
		"version":    1,
		"id":         configID,
		"expires_at": expiresAt,
		"servers":    servers,
	}
	return iceObj, turnObj, nil
}
