package p2p

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aran-fs/aran-core/aran"
)

// BlockStore provides read-only access to locally cached ciphertext blocks for P2P seeding.
type BlockStore interface {
	Get(hash string) ([]byte, bool)
}

// Options configures a P2P UDP swarm node (fetcher + seeder).
type Options struct {
	Group           string
	DiscoveryURL    string
	Token           string
	Port            int
	StaticPeers     []string
	ServeEnabled    bool
	ServeRateBPS    int64 // per-peer bytes/sec (default 4 MiB/s)
	ServeCacheBytes int64 // bounded in-memory hot cache for seeding (default 32 MiB)
	Timeout         time.Duration
	LocalStore      BlockStore
}

// Stats reports live P2P swarm telemetry.
type Stats struct {
	Enabled         bool     `json:"enabled"`
	Running         bool     `json:"running"`
	Healthy         bool     `json:"healthy"`
	PeerID          string   `json:"peer_id"`
	Group           string   `json:"group"`
	DiscoveryURL    string   `json:"discovery_url"`
	DiscoveryError  string   `json:"discovery_error,omitempty"`
	ListenAddr      string   `json:"listen_addr"`
	PublicIP        string   `json:"public_ip,omitempty"`
	STUNAddr        string   `json:"stun_addr,omitempty"`
	DiscoveredPeers int      `json:"discovered_peers"`
	StaticPeers     []string `json:"static_peers,omitempty"`
	ServeEnabled    bool     `json:"serve_enabled"`
	RaceHTTP        bool     `json:"race_http"`
	LastError       string   `json:"last_error,omitempty"`
	BlocksFetched   int64    `json:"blocks_fetched"`
	BlocksServed    int64    `json:"blocks_served"`
	BytesDownloaded int64    `json:"bytes_downloaded"`
	BytesUploaded   int64    `json:"bytes_uploaded"`
	P2PWins         int64    `json:"p2p_wins"`
	HTTPWins        int64    `json:"http_wins"`
}

type serveJob struct {
	pkt    *Packet
	remote *net.UDPAddr
}

type pingJob struct {
	pkt    *Packet
	remote *net.UDPAddr
}

// Node implements a Metafile / BlockServer compatible UDP P2P peer (fetcher + seeder).
type Node struct {
	opts        Options
	peerID      string
	peerIDBytes []byte
	conn        *net.UDPConn
	disc        *DiscoveryClient

	lifecycleMu sync.Mutex
	started     bool
	closed      bool

	stopCh     chan struct{}
	stopOnce   sync.Once
	discCtx    context.Context
	discCancel context.CancelFunc
	discWg     sync.WaitGroup
	wg         sync.WaitGroup
	nextReqID  atomic.Uint32

	serveCh    chan serveJob
	pingAuthCh chan pingJob
	serveCache *serveBlockCache

	peersMu          sync.RWMutex
	discovered       []DiscoveredPeer
	knownDiscPeerIDs map[string]bool
	knownDiscAddrs   map[string]bool
	knownDiscIPs     map[string]bool
	staticPeerAddrs  map[string]bool
	lastOnDemandRef  time.Time

	authMu        sync.RWMutex
	authPeers     map[string]time.Time
	authLastPrune time.Time

	liveMu        sync.RWMutex
	livePeers     map[string]livePeerEntry
	liveLastPrune time.Time

	discErrMu sync.RWMutex
	discErr   string

	waitersMu    sync.Mutex
	pongWaiters  map[uint32]chan pongMsg
	fetchWaiters map[uint32]chan blockMsg

	pacerMu        sync.Mutex
	pacers         map[string]*tokenBucket
	pacerLastPrune time.Time

	blocksFetched   atomic.Int64
	blocksServed    atomic.Int64
	bytesDownloaded atomic.Int64
	bytesUploaded   atomic.Int64
	p2pWins         atomic.Int64
	httpWins        atomic.Int64
}

type pongMsg struct {
	pkt  *Packet
	addr *net.UDPAddr
}

type blockMsg struct {
	pkt  *Packet
	addr *net.UDPAddr
}

type livePeerEntry struct {
	addr      *net.UDPAddr
	peerID    string
	rtt       time.Duration
	expiresAt time.Time
}

func randomPeerID() (string, []byte) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b), b
}

// canonicalUDPKey normalizes IPv4-mapped IPv6 addresses (e.g. [::ffff:127.0.0.1]:1234 -> 127.0.0.1:1234)
// so dual-stack UDP sockets match addresses consistently.
func canonicalUDPKey(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	ip := addr.IP
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(addr.Port))
}

func canonicalIP(addr *net.UDPAddr) string {
	if addr == nil || addr.IP == nil {
		return ""
	}
	ip := addr.IP
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.String()
}

// decodePeerIDPayload normalizes both 16-byte raw binary IDs (Metafile / BlockServer wire format)
// and 32-char hex string IDs into lowercase 32-char hex.
func decodePeerIDPayload(payload []byte) string {
	switch len(payload) {
	case 16:
		return hex.EncodeToString(payload)
	case 32:
		if _, err := hex.DecodeString(string(payload)); err == nil {
			return strings.ToLower(string(payload))
		}
	}
	return ""
}

func NewNode(opts Options) *Node {
	if opts.ServeRateBPS <= 0 {
		opts.ServeRateBPS = 4 * 1024 * 1024 // 4 MiB/s default
	}
	if opts.ServeCacheBytes <= 0 {
		opts.ServeCacheBytes = 32 * 1024 * 1024 // 32 MiB hot seeding cache
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	pidHex, pidBytes := randomPeerID()
	discCtx, discCancel := context.WithCancel(context.Background())

	staticSet := make(map[string]bool, len(opts.StaticPeers))
	for _, sp := range opts.StaticPeers {
		sp = strings.TrimSpace(sp)
		if sp == "" {
			continue
		}
		if ua, err := net.ResolveUDPAddr("udp", sp); err == nil {
			staticSet[canonicalUDPKey(ua)] = true
		}
	}

	n := &Node{
		opts:             opts,
		peerID:           pidHex,
		peerIDBytes:      pidBytes,
		stopCh:           make(chan struct{}),
		discCtx:          discCtx,
		discCancel:       discCancel,
		serveCh:          make(chan serveJob, 256),
		pingAuthCh:       make(chan pingJob, 32),
		serveCache:       newServeBlockCache(opts.ServeCacheBytes),
		knownDiscPeerIDs: make(map[string]bool),
		knownDiscAddrs:   make(map[string]bool),
		knownDiscIPs:     make(map[string]bool),
		staticPeerAddrs:  staticSet,
		authPeers:        make(map[string]time.Time),
		livePeers:        make(map[string]livePeerEntry),
		pongWaiters:      make(map[uint32]chan pongMsg),
		fetchWaiters:     make(map[uint32]chan blockMsg),
		pacers:           make(map[string]*tokenBucket),
	}
	n.nextReqID.Store(1)
	return n
}

func (n *Node) Start() error {
	n.lifecycleMu.Lock()
	defer n.lifecycleMu.Unlock()
	if n.closed {
		return errors.New("p2p node is closed")
	}
	if n.started {
		return errors.New("p2p node already started")
	}

	addr := &net.UDPAddr{Port: n.opts.Port}
	// Prefer dual-stack ("udp") to support both IPv4 and IPv6 peers; fall back to "udp4".
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		conn, err = net.ListenUDP("udp4", addr)
		if err != nil {
			return fmt.Errorf("p2p listen udp: %w", err)
		}
	}
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	n.conn = conn
	n.started = true

	localPort := conn.LocalAddr().(*net.UDPAddr).Port
	if strings.TrimSpace(n.opts.DiscoveryURL) != "" && strings.TrimSpace(n.opts.Group) != "" {
		n.disc = NewDiscoveryClient(n.opts.DiscoveryURL, n.opts.Group, localPort, n.opts.Token, n.peerID)
	}

	// Bounded seeding worker pool (prevents unbounded goroutines & disk reads under burst traffic)
	const serveWorkers = 8
	for i := 0; i < serveWorkers; i++ {
		n.wg.Add(1)
		go n.serveWorker()
	}

	// Bounded worker pool for on-demand discovery verification of incoming PINGs
	const pingWorkers = 2
	for i := 0; i < pingWorkers; i++ {
		n.wg.Add(1)
		go n.pingAuthWorker()
	}

	n.wg.Add(1)
	go n.readLoop()

	n.wg.Add(1)
	go n.maintenanceLoop()

	if n.disc != nil {
		n.discWg.Add(1)
		go n.discoveryLoop()
	}

	log.Printf("[p2p] started peer=%s group=%s udp=%s discovery=%s static=%d serve=%v",
		n.peerID[:8], n.opts.Group, n.conn.LocalAddr().String(), n.opts.DiscoveryURL, len(n.opts.StaticPeers), n.opts.ServeEnabled)
	return nil
}

func (n *Node) Close() {
	n.stopOnce.Do(func() {
		n.lifecycleMu.Lock()
		n.closed = true
		conn := n.conn
		disc := n.disc
		n.lifecycleMu.Unlock()

		// 1. Cancel and wait for discoveryLoop to stop BEFORE unregistering so no in-flight
		//    register/heartbeat can recreate our peer entry after Unregister completes.
		n.discCancel()
		close(n.stopCh)
		n.discWg.Wait()

		if disc != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = disc.Unregister(ctx)
			cancel()
		}
		if conn != nil {
			_ = conn.Close()
		}
		n.wg.Wait()
	})
}

func (n *Node) ListenAddr() string {
	if n.conn == nil {
		return ""
	}
	return n.conn.LocalAddr().String()
}

func (n *Node) PeerID() string { return n.peerID }

func (n *Node) RecordWin(isP2P bool) {
	if isP2P {
		n.p2pWins.Add(1)
	} else {
		n.httpWins.Add(1)
	}
}

func (n *Node) setDiscErr(msg string) {
	n.discErrMu.Lock()
	n.discErr = msg
	n.discErrMu.Unlock()
}

func (n *Node) getDiscErr() string {
	n.discErrMu.RLock()
	defer n.discErrMu.RUnlock()
	return n.discErr
}

func (n *Node) Stats() Stats {
	n.peersMu.RLock()
	dpCount := len(n.discovered)
	n.peersMu.RUnlock()

	var pubIP, stun string
	if n.disc != nil {
		pubIP = n.disc.PublicIP()
		stun = n.disc.StunAddr()
	}
	discErr := n.getDiscErr()
	running := n.conn != nil
	healthy := running && discErr == ""
	return Stats{
		Enabled:         true,
		Running:         running,
		Healthy:         healthy,
		PeerID:          n.peerID,
		Group:           n.opts.Group,
		DiscoveryURL:    n.opts.DiscoveryURL,
		DiscoveryError:  discErr,
		LastError:       discErr,
		ListenAddr:      n.ListenAddr(),
		PublicIP:        pubIP,
		STUNAddr:        stun,
		DiscoveredPeers: dpCount,
		StaticPeers:     append([]string(nil), n.opts.StaticPeers...),
		ServeEnabled:    n.opts.ServeEnabled,
		BlocksFetched:   n.blocksFetched.Load(),
		BlocksServed:    n.blocksServed.Load(),
		BytesDownloaded: n.bytesDownloaded.Load(),
		BytesUploaded:   n.bytesUploaded.Load(),
		P2PWins:         n.p2pWins.Load(),
		HTTPWins:        n.httpWins.Load(),
	}
}

// --- Discovery, STUN v2 & Reciprocal NAT Hole-Punching Loop ---

func (n *Node) updateDiscoveredPeers(peers []DiscoveredPeer) {
	idSet := make(map[string]bool, len(peers))
	addrSet := make(map[string]bool, len(peers)*2)
	ipSet := make(map[string]bool, len(peers)*2)
	for _, dp := range peers {
		if dp.ID == n.peerID {
			continue
		}
		if dp.ID != "" {
			idSet[strings.ToLower(dp.ID)] = true
		}
		for _, c := range dp.Cands {
			if ua, err := net.ResolveUDPAddr("udp", c.Addr); err == nil {
				addrSet[canonicalUDPKey(ua)] = true
				if ip := canonicalIP(ua); ip != "" {
					ipSet[ip] = true
				}
			}
		}
	}
	n.peersMu.Lock()
	n.discovered = peers
	n.knownDiscPeerIDs = idSet
	n.knownDiscAddrs = addrSet
	n.knownDiscIPs = ipSet
	n.peersMu.Unlock()
}

func (n *Node) discoveryLoop() {
	defer n.discWg.Done()

	doRegisterAndRefresh := func() {
		ctx, cancel := context.WithTimeout(n.discCtx, 10*time.Second)
		defer cancel()
		stunAddr, err := n.disc.Register(ctx)
		if err != nil {
			if n.discCtx.Err() == nil {
				n.setDiscErr(err.Error())
				log.Printf("[p2p] discovery register warning: %v", err)
			}
		} else {
			n.setDiscErr("")
			if stunAddr != "" {
				n.sendSTUN(stunAddr)
			}
		}
		peers, err := n.disc.RefreshPeers(ctx)
		if err != nil {
			if n.discCtx.Err() == nil && n.getDiscErr() == "" {
				n.setDiscErr(err.Error())
			}
		} else {
			n.updateDiscoveredPeers(peers)
			n.probeDiscoveredForNAT(peers)
		}
	}

	doRegisterAndRefresh()

	hbTicker := time.NewTicker(45 * time.Second)
	peerTicker := time.NewTicker(20 * time.Second)
	stunTicker := time.NewTicker(25 * time.Second)
	defer hbTicker.Stop()
	defer peerTicker.Stop()
	defer stunTicker.Stop()

	for {
		select {
		case <-n.discCtx.Done():
			return
		case <-hbTicker.C:
			ctx, cancel := context.WithTimeout(n.discCtx, 8*time.Second)
			if err := n.disc.Heartbeat(ctx); err != nil {
				if stunAddr, rerr := n.disc.Register(ctx); rerr != nil {
					if n.discCtx.Err() == nil {
						n.setDiscErr(rerr.Error())
					}
				} else {
					n.setDiscErr("")
					if stunAddr != "" {
						n.sendSTUN(stunAddr)
					}
				}
			} else {
				n.setDiscErr("")
			}
			cancel()
		case <-peerTicker.C:
			ctx, cancel := context.WithTimeout(n.discCtx, 8*time.Second)
			if peers, err := n.disc.RefreshPeers(ctx); err == nil {
				n.updateDiscoveredPeers(peers)
				n.probeDiscoveredForNAT(peers)
			} else if n.discCtx.Err() == nil && n.getDiscErr() == "" {
				n.setDiscErr(err.Error())
			}
			cancel()
		case <-stunTicker.C:
			if sa := n.disc.StunAddr(); sa != "" {
				n.sendSTUN(sa)
			}
			n.peersMu.RLock()
			peers := append([]DiscoveredPeer(nil), n.discovered...)
			n.peersMu.RUnlock()
			n.probeDiscoveredForNAT(peers)
		}
	}
}

// probeDiscoveredForNAT sends bounded reciprocal PING probes to discovered peers so
// idle seeders behind address-filtering NATs open pinholes for incoming leecher PINGs.
func (n *Node) probeDiscoveredForNAT(peers []DiscoveredPeer) {
	if n.conn == nil || len(peers) == 0 {
		return
	}
	const maxProbes = 32
	pingPkt := &Packet{
		Type:      MsgPING,
		RequestID: 0, // unsolicited NAT keepalive probe
		Group:     n.opts.Group,
		Payload:   n.peerIDBytes,
	}
	wire, err := pingPkt.MarshalBinary()
	if err != nil {
		return
	}
	sent := 0
	for _, dp := range peers {
		if dp.ID == n.peerID {
			continue
		}
		for _, c := range dp.Cands {
			if sent >= maxProbes {
				return
			}
			ua, err := net.ResolveUDPAddr("udp", c.Addr)
			if err != nil {
				continue
			}
			_, _ = n.conn.WriteToUDP(wire, ua)
			sent++
		}
	}
}

func (n *Node) sendSTUN(stunAddr string) {
	if n.conn == nil {
		return
	}
	ua, err := net.ResolveUDPAddr("udp", stunAddr)
	if err != nil {
		return
	}
	wire, err := EncodeSTUNReq(n.opts.Group, n.opts.Token, n.peerID)
	if err != nil {
		return
	}
	_, _ = n.conn.WriteToUDP(wire, ua)
}

// --- Session Authorization & Map Maintenance ---

const (
	peerAuthTTL          = 3 * time.Minute
	pacerIdleTTL         = 5 * time.Minute
	pacerPruneInterval   = time.Minute
	burstPruneCooldown   = 5 * time.Second
	maxPacersBeforePrune = 256
	livePeerCacheTTL     = 20 * time.Second
	maxLivePeersCache    = 512
)

func (n *Node) maintenanceLoop() {
	defer n.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-n.stopCh:
			return
		case now := <-ticker.C:
			n.pruneMaps(now)
		}
	}
}

func (n *Node) pruneMaps(now time.Time) {
	n.authMu.Lock()
	for k, exp := range n.authPeers {
		if now.After(exp) {
			delete(n.authPeers, k)
		}
	}
	n.authLastPrune = now
	n.authMu.Unlock()

	n.pacerMu.Lock()
	n.prunePacersLocked(now)
	n.pacerMu.Unlock()

	n.liveMu.Lock()
	for k, ent := range n.livePeers {
		if now.After(ent.expiresAt) {
			delete(n.livePeers, k)
		}
	}
	n.liveLastPrune = now
	n.liveMu.Unlock()
}

func (n *Node) recordLivePeer(addr *net.UDPAddr, peerID string, rtt time.Duration) {
	key := canonicalUDPKey(addr)
	if key == "" {
		return
	}
	now := time.Now()
	n.liveMu.Lock()
	n.livePeers[key] = livePeerEntry{
		addr:      addr,
		peerID:    strings.ToLower(peerID),
		rtt:       rtt,
		expiresAt: now.Add(livePeerCacheTTL),
	}
	if len(n.livePeers) > maxLivePeersCache && now.Sub(n.liveLastPrune) >= burstPruneCooldown {
		for k, ent := range n.livePeers {
			if now.After(ent.expiresAt) {
				delete(n.livePeers, k)
			}
		}
		n.liveLastPrune = now
	}
	n.liveMu.Unlock()
}

func (n *Node) touchLivePeer(addr *net.UDPAddr) {
	key := canonicalUDPKey(addr)
	if key == "" {
		return
	}
	now := time.Now()
	n.liveMu.Lock()
	if ent, ok := n.livePeers[key]; ok {
		ent.expiresAt = now.Add(livePeerCacheTTL)
		n.livePeers[key] = ent
	}
	n.liveMu.Unlock()
}

func (n *Node) invalidateLivePeers(addrs []*net.UDPAddr) {
	if len(addrs) == 0 {
		return
	}
	n.liveMu.Lock()
	for _, a := range addrs {
		delete(n.livePeers, canonicalUDPKey(a))
	}
	n.liveMu.Unlock()
}

func (n *Node) getCachedLivePeers(targets []peerCandidate) []*net.UDPAddr {
	now := time.Now()
	type scoredPeer struct {
		addr *net.UDPAddr
		rtt  time.Duration
	}
	var matched []scoredPeer
	n.liveMu.RLock()
	if len(n.livePeers) == 0 {
		n.liveMu.RUnlock()
		return nil
	}
	seenTarget := make(map[string]bool, len(targets))
	for _, t := range targets {
		if seenTarget[t.key] {
			continue
		}
		var best *scoredPeer
		for _, ua := range t.addrs {
			if ent, ok := n.livePeers[canonicalUDPKey(ua)]; ok && now.Before(ent.expiresAt) {
				if t.id != "" && ent.peerID != t.id {
					continue
				}
				if best == nil || ent.rtt < best.rtt {
					cand := scoredPeer{addr: ent.addr, rtt: ent.rtt}
					best = &cand
				}
			}
		}
		if best != nil {
			seenTarget[t.key] = true
			matched = append(matched, *best)
		}
	}
	n.liveMu.RUnlock()
	if len(matched) == 0 {
		return nil
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].rtt < matched[j].rtt })
	out := make([]*net.UDPAddr, len(matched))
	for i, m := range matched {
		out[i] = m.addr
	}
	return out
}

func (n *Node) markPeerAuthorized(addr *net.UDPAddr) {
	key := canonicalUDPKey(addr)
	if key == "" {
		return
	}
	now := time.Now()
	n.authMu.Lock()
	n.authPeers[key] = now.Add(peerAuthTTL)
	// Throttled opportunistic prune if map grows
	if len(n.authPeers) > 1024 && now.Sub(n.authLastPrune) >= burstPruneCooldown {
		for k, exp := range n.authPeers {
			if now.After(exp) {
				delete(n.authPeers, k)
			}
		}
		n.authLastPrune = now
	}
	n.authMu.Unlock()
}

func (n *Node) isAuthorizedPeer(addr *net.UDPAddr) bool {
	key := canonicalUDPKey(addr)
	if key == "" {
		return false
	}
	n.authMu.RLock()
	exp, ok := n.authPeers[key]
	n.authMu.RUnlock()
	if ok && time.Now().Before(exp) {
		return true
	}
	n.peersMu.RLock()
	inDisc := n.knownDiscAddrs[key]
	inStatic := n.staticPeerAddrs[key]
	n.peersMu.RUnlock()
	return inDisc || inStatic
}

func (n *Node) isKnownMemberForPing(addr *net.UDPAddr, senderID string) bool {
	key := canonicalUDPKey(addr)
	ip := canonicalIP(addr)
	n.peersMu.RLock()
	defer n.peersMu.RUnlock()
	if n.staticPeerAddrs[key] {
		return true
	}
	if n.disc == nil {
		// When static peers are explicitly configured without discovery, treat them as an allowlist.
		if len(n.staticPeerAddrs) > 0 {
			return false
		}
		// Open group seeder mode (neither discovery nor static allowlist): require matching group + valid peer ID.
		return senderID != ""
	}
	if n.knownDiscAddrs[key] {
		return true
	}
	// Allow NAT-remapped ports from the same discovered peer IP when the peer ID matches discovery.
	return senderID != "" && n.knownDiscPeerIDs[senderID] && ip != "" && n.knownDiscIPs[ip]
}

func (n *Node) sendPong(pkt *Packet, remote *net.UDPAddr) {
	pong := &Packet{
		Type:      MsgPONG,
		RequestID: pkt.RequestID,
		Group:     n.opts.Group,
		Payload:   n.peerIDBytes,
	}
	if wire, err := pong.MarshalBinary(); err == nil {
		_, _ = n.conn.WriteToUDP(wire, remote)
	}
}

func (n *Node) pingAuthWorker() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		case job := <-n.pingAuthCh:
			senderID := decodePeerIDPayload(job.pkt.Payload)
			// Rate-limit on-demand discovery refreshes to 1/sec
			shouldRefresh := false
			n.peersMu.Lock()
			if time.Since(n.lastOnDemandRef) >= time.Second {
				n.lastOnDemandRef = time.Now()
				shouldRefresh = true
			}
			n.peersMu.Unlock()

			if shouldRefresh && n.disc != nil {
				ctx, cancel := context.WithTimeout(n.discCtx, 3*time.Second)
				if peers, err := n.disc.RefreshPeers(ctx); err == nil {
					n.updateDiscoveredPeers(peers)
				}
				cancel()
			}
			if n.isKnownMemberForPing(job.remote, senderID) {
				n.markPeerAuthorized(job.remote)
				n.sendPong(job.pkt, job.remote)
			}
		}
	}
}

// --- UDP Read & Bounded Seeding Loop ---

func (n *Node) readLoop() {
	defer n.wg.Done()
	buf := make([]byte, 65536)
	for {
		rn, remote, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-n.stopCh:
				return
			default:
				continue
			}
		}
		if rn < 4 {
			continue
		}
		// Ignore STUN v2 responses (byte 2 == 0x02, byte 3 == 0x07)
		if buf[0] == MagicByte0 && buf[1] == MagicByte1 && buf[2] == STUNVersion {
			continue
		}
		pkt, err := UnmarshalPacket(buf[:rn])
		if err != nil {
			continue
		}

		switch pkt.Type {
		case MsgPING:
			if n.opts.Group != "" && pkt.Group != n.opts.Group {
				continue
			}
			senderID := decodePeerIDPayload(pkt.Payload)
			if senderID != "" && senderID == n.peerID {
				continue
			}
			if n.isKnownMemberForPing(remote, senderID) {
				n.markPeerAuthorized(remote)
				n.sendPong(pkt, remote)
			} else if n.disc != nil && senderID != "" {
				// Peer might have joined discovery since our last poll; verify asynchronously
				select {
				case n.pingAuthCh <- pingJob{pkt: pkt, remote: remote}:
				default:
				}
			}

		case MsgPONG:
			if pkt.RequestID == 0 {
				// Response to NAT keepalive probe: authorize if group & peer match
				if (n.opts.Group == "" || pkt.Group == n.opts.Group) &&
					n.isKnownMemberForPing(remote, decodePeerIDPayload(pkt.Payload)) {
					n.markPeerAuthorized(remote)
				}
				continue
			}
			n.waitersMu.Lock()
			ch := n.pongWaiters[pkt.RequestID]
			n.waitersMu.Unlock()
			if ch != nil {
				select {
				case ch <- pongMsg{pkt: pkt, addr: remote}:
				default:
				}
			}

		case MsgBlockRequest:
			// Enqueue to bounded worker pool; drop excess so peers retransmit
			select {
			case n.serveCh <- serveJob{pkt: pkt, remote: remote}:
			default:
			}

		case MsgBlockResponse, MsgBlockNotFound:
			n.waitersMu.Lock()
			ch := n.fetchWaiters[pkt.RequestID]
			n.waitersMu.Unlock()
			if ch != nil {
				select {
				case ch <- blockMsg{pkt: pkt, addr: remote}:
				default:
				}
			}
		}
	}
}

func (n *Node) serveWorker() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		case job := <-n.serveCh:
			n.handleBlockRequest(job.pkt, job.remote)
		}
	}
}

func (n *Node) sendNotFound(remote *net.UDPAddr, reqID uint32, hash string) {
	nf := &Packet{
		Type:      MsgBlockNotFound,
		RequestID: reqID,
		Payload:   EncodeBlockNotFoundPayload(hash),
	}
	if wire, err := nf.MarshalBinary(); err == nil {
		_, _ = n.conn.WriteToUDP(wire, remote)
	}
}

func (n *Node) handleBlockRequest(pkt *Packet, remote *net.UDPAddr) {
	// Enforce swarm membership / authorization before accessing cache or replying
	if !n.isAuthorizedPeer(remote) {
		return
	}
	hash, fragIdx, ok := DecodeBlockRequestPayload(pkt.Payload)
	if !ok || aran.ValidateHash(hash) != nil {
		return
	}

	// Fetch-only nodes promptly return BlockNotFound to authorized peers so requesters
	// don't stall waiting for a holder-probe timeout.
	if !n.opts.ServeEnabled || n.opts.LocalStore == nil {
		n.sendNotFound(remote, pkt.RequestID, hash)
		return
	}

	// Reuse recently verified block in bounded seeding cache (avoids re-reading & re-hashing
	// disk-backed blocks ~3,000 times per 4 MiB transfer).
	data, found := n.serveCache.get(hash)
	if !found {
		data, found = n.opts.LocalStore.Get(hash)
		if found && len(data) > 0 && len(data) <= MaxTransferableBlockSize {
			n.serveCache.put(hash, data)
		}
	}
	if !found || len(data) == 0 || len(data) > MaxTransferableBlockSize {
		n.sendNotFound(remote, pkt.RequestID, hash)
		return
	}

	total := (len(data) + MaxFragmentDataSize - 1) / MaxFragmentDataSize
	startIdx, endIdx := int(fragIdx), int(fragIdx)+1
	if fragIdx == FragmentAll {
		startIdx, endIdx = 0, total
	} else if int(fragIdx) >= total {
		n.sendNotFound(remote, pkt.RequestID, hash)
		return
	}

	hashUpper := strings.ToUpper(hash)
	pacer := n.getPacer(canonicalUDPKey(remote))
	var wireBuf [maxBlockResponseWireLen]byte
	var waitTimer *time.Timer
	defer func() {
		if waitTimer != nil {
			waitTimer.Stop()
		}
	}()
	for i := startIdx; i < endIdx; i++ {
		sOff := i * MaxFragmentDataSize
		eOff := sOff + MaxFragmentDataSize
		if eOff > len(data) {
			eOff = len(data)
		}
		frag := data[sOff:eOff]
		wire, err := MarshalBlockResponseTo(wireBuf[:], pkt.RequestID, hashUpper, uint16(i), uint16(total), frag)
		if err != nil {
			continue
		}
		if wait := pacer.reserve(len(wire), time.Now()); wait > 0 {
			if waitTimer == nil {
				waitTimer = time.NewTimer(wait)
			} else {
				if !waitTimer.Stop() {
					select {
					case <-waitTimer.C:
					default:
					}
				}
				waitTimer.Reset(wait)
			}
			select {
			case <-waitTimer.C:
			case <-n.stopCh:
				return
			}
		}
		if _, err := n.conn.WriteToUDP(wire, remote); err == nil {
			n.bytesUploaded.Add(int64(len(frag)))
		}
	}
	if fragIdx == FragmentAll || int(fragIdx) == total-1 {
		n.blocksServed.Add(1)
	}
}

// --- Multi-Peer Swarm Block Fetch ---

type peerCandidate struct {
	key   string
	id    string
	addrs []*net.UDPAddr
}

func (n *Node) collectTargets() []peerCandidate {
	var targets []peerCandidate
	seenAddr := make(map[string]bool)

	n.peersMu.RLock()
	for _, dp := range n.discovered {
		if dp.ID == n.peerID {
			continue
		}
		var uas []*net.UDPAddr
		for _, c := range dp.Cands {
			if ua, err := net.ResolveUDPAddr("udp", c.Addr); err == nil {
				k := canonicalUDPKey(ua)
				if !seenAddr[k] {
					seenAddr[k] = true
					uas = append(uas, ua)
				}
			}
		}
		if len(uas) > 0 {
			targets = append(targets, peerCandidate{key: strings.ToLower(dp.ID), id: strings.ToLower(dp.ID), addrs: uas})
		}
	}
	n.peersMu.RUnlock()

	for _, sp := range n.opts.StaticPeers {
		sp = strings.TrimSpace(sp)
		if sp == "" {
			continue
		}
		if ua, err := net.ResolveUDPAddr("udp", sp); err == nil {
			k := canonicalUDPKey(ua)
			if !seenAddr[k] {
				seenAddr[k] = true
				targets = append(targets, peerCandidate{key: k, addrs: []*net.UDPAddr{ua}})
			}
		}
	}
	return targets
}

// FetchBlock fetches a complete SHA-1 verified ciphertext block from P2P peers.
func (n *Node) FetchBlock(ctx context.Context, hash string) ([]byte, error) {
	if n == nil || n.conn == nil {
		return nil, errors.New("p2p node not running")
	}
	if err := aran.ValidateHash(hash); err != nil {
		return nil, err
	}
	hash = strings.ToUpper(hash)

	targets := n.collectTargets()
	if len(targets) == 0 {
		return nil, errors.New("no p2p peers available")
	}

	fetchCtx, cancel := context.WithTimeout(ctx, n.opts.Timeout)
	defer cancel()

	// Fast path: reuse recently verified live peers (ordered by lowest RTT) to skip
	// per-block PING handshake overhead during streaming fetches. Use a bounded hold/stall
	// budget so a dead cached peer cannot starve fallback probing of uncached targets.
	var alreadyAbsent map[string]bool
	if cachedLive := n.getCachedLivePeers(targets); len(cachedLive) > 0 {
		cachedHoldCap := 800 * time.Millisecond
		cachedStallCap := 4 * time.Second
		if dl, ok := fetchCtx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, fmt.Errorf("p2p fetch %s: %w", hash, context.DeadlineExceeded)
			}
			if budget := rem / 3; budget < cachedHoldCap {
				cachedHoldCap = budget
			}
			if cachedHoldCap < 100*time.Millisecond {
				cachedHoldCap = min(rem/2, 100*time.Millisecond)
			}
			if stallBudget := rem / 2; stallBudget < cachedStallCap {
				cachedStallCap = stallBudget
			}
		}
		data, absent, stale, err := n.fetchFromLivePeers(fetchCtx, hash, cachedLive, cachedHoldCap, cachedStallCap)
		if err == nil {
			return data, nil
		}
		if len(stale) > 0 {
			n.invalidateLivePeers(stale)
		}
		if fetchCtx.Err() != nil {
			return nil, err
		}
		// If every known target explicitly answered BlockNotFound, fail fast without re-probing.
		if len(stale) == 0 && len(cachedLive) >= len(targets) {
			return nil, err
		}
		alreadyAbsent = absent
	}

	// Phase 1: Parallel PING probe across contacted candidate addresses
	livePeers, err := n.probeLivePeers(fetchCtx, targets)
	if err != nil || len(livePeers) == 0 {
		return nil, errors.New("no p2p peer answered ping")
	}
	if len(alreadyAbsent) > 0 {
		filtered := livePeers[:0]
		for _, p := range livePeers {
			if !alreadyAbsent[canonicalUDPKey(p)] {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) == 0 {
			return nil, fmt.Errorf("block %s absent from all %d p2p peers", hash, len(livePeers))
		}
		livePeers = filtered
	}

	data, _, stale, err := n.fetchFromLivePeers(fetchCtx, hash, livePeers, 0, 0)
	if err != nil {
		if len(stale) > 0 {
			n.invalidateLivePeers(stale)
		}
		return nil, err
	}
	return data, nil
}

func (n *Node) fetchFromLivePeers(fetchCtx context.Context, hash string, livePeers []*net.UDPAddr, holdCap, stallCap time.Duration) (out []byte, absentSet map[string]bool, stalePeers []*net.UDPAddr, err error) {
	liveSet := make(map[string]bool, len(livePeers))
	for _, p := range livePeers {
		liveSet[canonicalUDPKey(p)] = true
	}

	// Phase 2: Swarm fetch with bounded frag-0 retry, sliding window & retransmission
	reqID := n.nextReqID.Add(1)
	respCh := make(chan blockMsg, 2048)
	n.waitersMu.Lock()
	n.fetchWaiters[reqID] = respCh
	n.waitersMu.Unlock()
	defer func() {
		n.waitersMu.Lock()
		delete(n.fetchWaiters, reqID)
		n.waitersMu.Unlock()
	}()

	sendFragReq := func(peer *net.UDPAddr, idx uint16) {
		pkt := &Packet{
			Type:      MsgBlockRequest,
			RequestID: reqID,
			Payload:   EncodeBlockRequestPayload(hash, idx),
		}
		if wire, err := pkt.MarshalBinary(); err == nil {
			_, _ = n.conn.WriteToUDP(wire, peer)
		}
	}

	for _, p := range livePeers {
		sendFragReq(p, 0)
	}

	var (
		totalFrags    int
		frags         [][]byte
		received      int
		receivedBytes int
		holders       []*net.UDPAddr
		holderSet    = make(map[string]bool)
		inflight     = make(map[int]time.Time)
		nextToAsk    = 1
		startTime    = time.Now()
		lastRx       = startTime
		lastFrag0Req = startTime
		frag0Retries = 0
		holderRR     = 0
	)
	absentSet = make(map[string]bool)

	collectSilent := func() []*net.UDPAddr {
		var silent []*net.UDPAddr
		for _, p := range livePeers {
			k := canonicalUDPKey(p)
			if !absentSet[k] && !holderSet[k] {
				silent = append(silent, p)
			}
		}
		return silent
	}

	const (
		windowPerHolder = 48
		retransTimeout  = 450 * time.Millisecond
		frag0RetryEvery = 500 * time.Millisecond
		maxFrag0Retries = 2
		stallTimeout    = 4 * time.Second
		probeHoldCap    = 2500 * time.Millisecond
	)
	effectiveHoldCap := holdCap
	if effectiveHoldCap <= 0 {
		effectiveHoldCap = probeHoldCap
	}
	effectiveStallTimeout := stallCap
	if effectiveStallTimeout <= 0 {
		effectiveStallTimeout = stallTimeout
	}
	effectiveFrag0Retry := frag0RetryEvery
	if half := effectiveHoldCap / 2; half < effectiveFrag0Retry && half >= 50*time.Millisecond {
		effectiveFrag0Retry = half
	}

	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case <-fetchCtx.Done():
			return nil, absentSet, collectSilent(), fmt.Errorf("p2p fetch %s: %w", hash, fetchCtx.Err())

		case msg := <-respCh:
			// Ignore unsolicited replies from addresses not selected in Phase 1
			senderKey := canonicalUDPKey(msg.addr)
			if !liveSet[senderKey] {
				continue
			}

			switch msg.pkt.Type {
			case MsgBlockNotFound:
				if nfHash, ok := DecodeBlockNotFoundPayload(msg.pkt.Payload); ok && nfHash == hash {
					n.touchLivePeer(msg.addr)
					absentSet[senderKey] = true
					if len(holders) == 0 && len(absentSet) >= len(livePeers) {
						return nil, absentSet, nil, fmt.Errorf("block %s absent from all %d p2p peers", hash, len(livePeers))
					}
				}

			case MsgBlockResponse:
				rHash, idx, tot, fragData, ok := DecodeBlockResponsePayload(msg.pkt.Payload)
				if !ok || rHash != hash || tot == 0 || int(idx) >= int(tot) {
					continue
				}
				if len(fragData) == 0 || len(fragData) > MaxFragmentDataSize {
					continue
				}
				if !reassemblyTotalAllowed(int(tot)) {
					continue
				}
				lastRx = time.Now()
				n.touchLivePeer(msg.addr)
				if !holderSet[senderKey] {
					holderSet[senderKey] = true
					holders = append(holders, msg.addr)
				}
				if totalFrags == 0 {
					totalFrags = int(tot)
					frags = make([][]byte, totalFrags)
				}
				if int(tot) != totalFrags {
					continue
				}
				if frags[idx] == nil {
					if !reassemblyBytesAllowed(receivedBytes, len(fragData)) {
						continue
					}
					// UnmarshalPacket already owns an independent copy of pkt.Payload, so fragData needs no second copy.
					frags[idx] = fragData
					received++
					receivedBytes += len(fragData)
					n.bytesDownloaded.Add(int64(len(fragData)))
				}
				delete(inflight, int(idx))

				if received == totalFrags {
					totalLen := receivedBytes
					out := make([]byte, 0, totalLen)
					for _, f := range frags {
						out = append(out, f...)
					}
					if aran.BlockHash(out) != hash {
						return nil, absentSet, nil, fmt.Errorf("p2p corrupt block %s (sha1 mismatch)", hash)
					}
					n.blocksFetched.Add(1)
					return out, absentSet, nil, nil
				}
			}

		case now := <-tick.C:
			if len(holders) == 0 {
				if now.Sub(startTime) > effectiveHoldCap {
					return nil, absentSet, collectSilent(), fmt.Errorf("p2p no holder responded for %s", hash)
				}
				// Bounded retry for initial fragment-0 possession check in case of UDP packet loss
				if frag0Retries < maxFrag0Retries && now.Sub(lastFrag0Req) >= effectiveFrag0Retry {
					frag0Retries++
					lastFrag0Req = now
					for _, p := range livePeers {
						if !absentSet[canonicalUDPKey(p)] {
							sendFragReq(p, 0)
						}
					}
				}
				continue
			}
			if now.Sub(lastRx) > effectiveStallTimeout {
				return nil, absentSet, holders, fmt.Errorf("p2p stalled for %s (%d/%d frags)", hash, received, totalFrags)
			}

			// Retransmit timed-out in-flight fragments
			for idx, sentAt := range inflight {
				if frags[idx] != nil {
					delete(inflight, idx)
					continue
				}
				if now.Sub(sentAt) >= retransTimeout {
					peer := holders[holderRR%len(holders)]
					holderRR++
					sendFragReq(peer, uint16(idx))
					inflight[idx] = now
				}
			}

			// Fill pipeline window across holders
			maxWin := len(holders) * windowPerHolder
			for len(inflight) < maxWin && nextToAsk < totalFrags {
				if frags[nextToAsk] == nil {
					peer := holders[holderRR%len(holders)]
					holderRR++
					sendFragReq(peer, uint16(nextToAsk))
					inflight[nextToAsk] = now
				}
				nextToAsk++
			}
		}
	}
}

func (n *Node) probeLivePeers(ctx context.Context, targets []peerCandidate) ([]*net.UDPAddr, error) {
	reqID := n.nextReqID.Add(1)
	pongCh := make(chan pongMsg, 64)
	n.waitersMu.Lock()
	n.pongWaiters[reqID] = pongCh
	n.waitersMu.Unlock()
	defer func() {
		n.waitersMu.Lock()
		delete(n.pongWaiters, reqID)
		n.waitersMu.Unlock()
	}()

	pingPkt := &Packet{
		Type:      MsgPING,
		RequestID: reqID,
		Group:     n.opts.Group,
		Payload:   n.peerIDBytes,
	}
	wire, err := pingPkt.MarshalBinary()
	if err != nil {
		return nil, err
	}

	// Track every contacted candidate address -> expected peer ID (empty for static peers)
	probeStart := time.Now()
	expectedAddrs := make(map[string]string, len(targets)*2)
	for _, t := range targets {
		for _, ua := range t.addrs {
			expectedAddrs[canonicalUDPKey(ua)] = t.id
			_, _ = n.conn.WriteToUDP(wire, ua)
		}
	}

	var live []*net.UDPAddr
	seenPeer := make(map[string]bool)
	firstTimer := time.NewTimer(800 * time.Millisecond)
	defer firstTimer.Stop()
	var graceTimer *time.Timer
	var graceCh <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return live, ctx.Err()
		case <-firstTimer.C:
			return live, nil
		case <-graceCh:
			return live, nil
		case ev := <-pongCh:
			if n.opts.Group != "" && ev.pkt.Group != n.opts.Group {
				continue
			}
			addrKey := canonicalUDPKey(ev.addr)
			expID, contacted := expectedAddrs[addrKey]
			if !contacted {
				continue
			}
			gotID := decodePeerIDPayload(ev.pkt.Payload)
			if gotID == n.peerID {
				continue
			}
			if expID != "" && gotID != expID {
				continue
			}
			n.markPeerAuthorized(ev.addr)
			n.recordLivePeer(ev.addr, gotID, time.Since(probeStart))

			peerKey := gotID
			if peerKey == "" {
				peerKey = addrKey
			}
			if !seenPeer[peerKey] {
				seenPeer[peerKey] = true
				live = append(live, ev.addr)
				if len(live) >= len(targets) {
					return live, nil
				}
				// Wait briefly (120ms) after first PONG so faster/additional peers can also join
				if graceTimer == nil {
					graceTimer = time.NewTimer(120 * time.Millisecond)
					defer graceTimer.Stop()
					graceCh = graceTimer.C
				}
			}
		}
	}
}

// --- Bounded Seeding Block Cache ---

type serveBlockCache struct {
	mu       sync.Mutex
	maxBytes int64
	size     int64
	ll       *list.List
	items    map[string]*list.Element
}

type serveCacheEntry struct {
	hash string
	data []byte
}

func newServeBlockCache(maxBytes int64) *serveBlockCache {
	return &serveBlockCache{
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    make(map[string]*list.Element),
	}
}

func (c *serveBlockCache) get(hash string) ([]byte, bool) {
	if c == nil || c.maxBytes <= 0 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[hash]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*serveCacheEntry).data, true
	}
	return nil, false
}

func (c *serveBlockCache) put(hash string, data []byte) {
	if c == nil || c.maxBytes <= 0 || int64(len(data)) > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[hash]; ok {
		c.ll.MoveToFront(el)
		ent := el.Value.(*serveCacheEntry)
		c.size += int64(len(data)) - int64(len(ent.data))
		ent.data = data
	} else {
		el := c.ll.PushFront(&serveCacheEntry{hash: hash, data: data})
		c.items[hash] = el
		c.size += int64(len(data))
	}
	for c.size > c.maxBytes {
		tail := c.ll.Back()
		if tail == nil {
			break
		}
		c.ll.Remove(tail)
		ent := tail.Value.(*serveCacheEntry)
		delete(c.items, ent.hash)
		c.size -= int64(len(ent.data))
	}
}

// --- Per-Peer Token Bucket Pacer ---

type tokenBucket struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	tokens     float64
	last       time.Time
	lastAccess time.Time
}

const (
	// maxReassemblyBytes caps a single reassembled ciphertext block (64 MiB plaintext + 28 B AEAD overhead).
	maxReassemblyBytes = aran.MaxCiphertextBytes
	// maxReassemblyFrags is ceil(maxReassemblyBytes / MaxFragmentDataSize), allowing a short final fragment (<1400 B).
	maxReassemblyFrags = (maxReassemblyBytes + MaxFragmentDataSize - 1) / MaxFragmentDataSize
)

func reassemblyTotalAllowed(tot int) bool {
	return tot > 0 && tot <= maxReassemblyFrags
}

func reassemblyBytesAllowed(receivedBytes, fragLen int) bool {
	return fragLen > 0 && fragLen <= MaxFragmentDataSize && receivedBytes+fragLen <= maxReassemblyBytes
}

func newTokenBucket(rate int64) *tokenBucket {
	now := time.Now()
	b := &tokenBucket{rate: float64(rate), last: now, lastAccess: now}
	if rate > 0 {
		b.burst = float64(rate) / 20
		if minBurst := float64(16 * (MaxFragmentDataSize + 64)); b.burst < minBurst {
			b.burst = minBurst
		}
		b.tokens = b.burst
	}
	return b
}

func (b *tokenBucket) reserve(n int, now time.Time) time.Duration {
	if b == nil || b.rate <= 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens += el * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / b.rate * float64(time.Second))
}

func (n *Node) prunePacersLocked(now time.Time) {
	for k, b := range n.pacers {
		if now.Sub(b.lastAccess) > pacerIdleTTL {
			delete(n.pacers, k)
		}
	}
	n.pacerLastPrune = now
}

func (n *Node) getPacer(addrKey string) *tokenBucket {
	now := time.Now()
	n.pacerMu.Lock()
	defer n.pacerMu.Unlock()
	b, ok := n.pacers[addrKey]
	if !ok {
		b = newTokenBucket(n.opts.ServeRateBPS)
		n.pacers[addrKey] = b
	}
	b.lastAccess = now
	sincePrune := now.Sub(n.pacerLastPrune)
	if sincePrune >= pacerPruneInterval || (len(n.pacers) > maxPacersBeforePrune && sincePrune >= burstPruneCooldown) {
		n.prunePacersLocked(now)
	}
	return b
}
