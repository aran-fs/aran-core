package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aran-fs/aran-core/aran"
	"github.com/aran-fs/aran-core/cache"
)

func loopbackAddr(listenAddr, host string) string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	return net.JoinHostPort(host, port)
}

func TestWireRoundTripAndSTUN(t *testing.T) {
	ping := &Packet{
		Type:      MsgPING,
		RequestID: 42,
		Group:     "team-alpha",
	}
	raw, err := ping.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary PING: %v", err)
	}
	got, err := UnmarshalPacket(raw)
	if err != nil {
		t.Fatalf("UnmarshalPacket PING: %v", err)
	}
	if got.Type != MsgPING || got.RequestID != 42 || got.Group != "team-alpha" {
		t.Fatalf("PING mismatch: %+v", got)
	}

	sample := []byte("hello-p2p-block")
	h := aran.BlockHash(sample)
	reqPayload := EncodeBlockRequestPayload(h, FragmentAll)
	reqPkt := &Packet{Type: MsgBlockRequest, RequestID: 99, Payload: reqPayload}
	rawReq, err := reqPkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary BlockRequest: %v", err)
	}
	gotReq, err := UnmarshalPacket(rawReq)
	if err != nil {
		t.Fatalf("UnmarshalPacket BlockRequest: %v", err)
	}
	gotH, gotIdx, ok := DecodeBlockRequestPayload(gotReq.Payload)
	if !ok || gotH != h || gotIdx != FragmentAll {
		t.Fatalf("BlockRequest payload mismatch: h=%s idx=%d ok=%v", gotH, gotIdx, ok)
	}

	respPayload := EncodeBlockResponsePayload(h, 3, 10, sample)
	rH, rIdx, rTot, rData, ok := DecodeBlockResponsePayload(respPayload)
	if !ok || rH != h || rIdx != 3 || rTot != 10 || !bytes.Equal(rData, sample) {
		t.Fatalf("BlockResponse mismatch: h=%s idx=%d tot=%d ok=%v", rH, rIdx, rTot, ok)
	}

	stunReq, err := EncodeSTUNReq("default", "tok", "0123456789abcdef0123456789abcdef")
	if err != nil || len(stunReq) < 20 || stunReq[0] != 0xAD || stunReq[1] != 0xAD || stunReq[2] != STUNVersion || stunReq[3] != STUNTypeReq {
		t.Fatalf("EncodeSTUNReq unexpected: err=%v len=%d", err, len(stunReq))
	}
}

func newMockDiscoveryServer(t *testing.T) *httptest.Server {
	t.Helper()
	type peerEntry struct {
		ID    string
		Group string
		Port  int
	}
	var mu sync.Mutex
	peers := make(map[string]peerEntry)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /p2p/register", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID    string `json:"id"`
			Group string `json:"group"`
			Port  int    `json:"port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		peers[req.ID] = peerEntry{ID: req.ID, Group: req.Group, Port: req.Port}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":        true,
			"id":        req.ID,
			"public_ip": "127.0.0.1",
			"udp_addr":  "",
		})
	})
	mux.HandleFunc("POST /p2p/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /p2p/peers", func(w http.ResponseWriter, r *http.Request) {
		grp := r.URL.Query().Get("group")
		selfID := r.URL.Query().Get("self")
		mu.Lock()
		var out []map[string]any
		for id, p := range peers {
			if id == selfID {
				continue
			}
			if grp != "" && p.Group != grp {
				continue
			}
			out = append(out, map[string]any{
				"id": p.ID,
				"cands": []map[string]string{
					{"t": "host", "a": fmt.Sprintf("127.0.0.1:%d", p.Port)},
				},
			})
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": out})
	})
	mux.HandleFunc("DELETE /p2p/unregister", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		delete(peers, req.ID)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	return httptest.NewServer(mux)
}

func TestTwoNodeSwarmDiscoveryAndSeeding(t *testing.T) {
	discTS := newMockDiscoveryServer(t)
	defer discTS.Close()

	blockData := make([]byte, 256*1024)
	if _, err := rand.Read(blockData); err != nil {
		t.Fatal(err)
	}
	blockHash := aran.BlockHash(blockData)

	seederCache := cache.NewTieredCache(4<<20, t.TempDir(), 8<<20)
	seederCache.Put(blockHash, blockData)

	nodeA := NewNode(Options{
		Group:        "swarm-test",
		DiscoveryURL: discTS.URL + "/p2p",
		ServeEnabled: true,
		ServeRateBPS: 32 << 20,
		Timeout:      10 * time.Second,
		LocalStore:   seederCache,
	})
	if err := nodeA.Start(); err != nil {
		t.Fatalf("nodeA.Start: %v", err)
	}
	defer nodeA.Close()

	time.Sleep(150 * time.Millisecond)

	nodeB := NewNode(Options{
		Group:        "swarm-test",
		DiscoveryURL: discTS.URL + "/p2p",
		ServeEnabled: true,
		Timeout:      10 * time.Second,
		LocalStore:   cache.NewTieredCache(4<<20, t.TempDir(), 8<<20),
	})
	if err := nodeB.Start(); err != nil {
		t.Fatalf("nodeB.Start: %v", err)
	}
	defer nodeB.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if nodeB.Stats().DiscoveredPeers >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if nodeB.Stats().DiscoveredPeers < 1 {
		t.Fatalf("expected nodeB to discover nodeA, got stats=%+v", nodeB.Stats())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	got, err := nodeB.FetchBlock(ctx, blockHash)
	if err != nil {
		t.Fatalf("nodeB.FetchBlock: %v", err)
	}
	if !bytes.Equal(got, blockData) {
		t.Fatalf("fetched block data mismatch: got %d bytes want %d bytes", len(got), len(blockData))
	}

	stA := nodeA.Stats()
	stB := nodeB.Stats()
	if !stA.Healthy || !stB.Healthy {
		t.Fatalf("expected healthy nodes, got A=%+v B=%+v", stA, stB)
	}
	if stA.BlocksServed < 1 || stA.BytesUploaded < int64(len(blockData)) {
		t.Fatalf("expected nodeA to serve block, got %+v", stA)
	}
	if stB.BlocksFetched != 1 || stB.BytesDownloaded != int64(len(blockData)) {
		t.Fatalf("expected nodeB to record fetch, got %+v", stB)
	}
}

type countingStore struct {
	inner BlockStore
	gets  atomic.Int64
}

func (c *countingStore) Get(hash string) ([]byte, bool) {
	c.gets.Add(1)
	return c.inner.Get(hash)
}

func TestStaticPeerFetchNotFoundAndServeCacheReuse(t *testing.T) {
	seederCache := cache.NewTieredCache(2<<20, t.TempDir(), 4<<20)
	payload := make([]byte, 64*1024+137) // ~47 fragments
	_, _ = rand.Read(payload)
	hash := aran.BlockHash(payload)
	seederCache.Put(hash, payload)

	cs := &countingStore{inner: seederCache}
	seeder := NewNode(Options{
		Group:        "static-g",
		ServeEnabled: true,
		ServeRateBPS: 32 << 20,
		LocalStore:   cs,
	})
	if err := seeder.Start(); err != nil {
		t.Fatal(err)
	}
	defer seeder.Close()

	seederAddr := loopbackAddr(seeder.ListenAddr(), "127.0.0.1")
	leecher := NewNode(Options{
		Group:        "static-g",
		StaticPeers:  []string{seederAddr},
		ServeEnabled: false,
		Timeout:      5 * time.Second,
	})
	if err := leecher.Start(); err != nil {
		t.Fatal(err)
	}
	defer leecher.Close()

	got, err := leecher.FetchBlock(context.Background(), hash)
	if err != nil {
		t.Fatalf("static peer FetchBlock: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("static peer payload mismatch")
	}
	// Serve cache must reuse the block across all ~47 fragment requests (1 store read, not 47!)
	if gets := cs.gets.Load(); gets > 2 {
		t.Fatalf("expected serveBlockCache to reuse block (<=2 reads), got %d reads", gets)
	}

	missingHash := aran.BlockHash([]byte("non-existent-block"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := leecher.FetchBlock(ctx, missingHash); err == nil {
		t.Fatalf("expected error for missing block")
	}
}

func TestUnauthorizedRequesterDroppedAnd16BytePongFormat(t *testing.T) {
	seederCache := cache.NewTieredCache(2<<20, t.TempDir(), 4<<20)
	payload := []byte("confidential-plaintext-block")
	hash := aran.BlockHash(payload)
	seederCache.Put(hash, payload)

	seeder := NewNode(Options{
		Group:        "secret-group",
		ServeEnabled: true,
		LocalStore:   seederCache,
	})
	if err := seeder.Start(); err != nil {
		t.Fatal(err)
	}
	defer seeder.Close()

	target, err := net.ResolveUDPAddr("udp", loopbackAddr(seeder.ListenAddr(), "127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}

	rawConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()

	// 1. Unauthenticated BlockRequest without prior same-group PING must be silently dropped
	reqWire, _ := (&Packet{
		Type:      MsgBlockRequest,
		RequestID: 7,
		Payload:   EncodeBlockRequestPayload(hash, 0),
	}).MarshalBinary()
	_, _ = rawConn.WriteToUDP(reqWire, target)

	buf := make([]byte, 4096)
	_ = rawConn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if n, _, err := rawConn.ReadFromUDP(buf); err == nil && n > 0 {
		t.Fatalf("expected unauthorized BlockRequest to be silently dropped, got %d bytes", n)
	}
	if seeder.Stats().BlocksServed != 0 {
		t.Fatalf("expected 0 served blocks to unauthorized peer")
	}

	// 2. Wrong-group PING must also be silently dropped
	badPing, _ := (&Packet{
		Type:      MsgPING,
		RequestID: 8,
		Group:     "wrong-group",
		Payload:   make([]byte, 16),
	}).MarshalBinary()
	_, _ = rawConn.WriteToUDP(badPing, target)
	_ = rawConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := rawConn.ReadFromUDP(buf); err == nil && n > 0 {
		t.Fatalf("expected wrong-group PING to be dropped, got %d bytes", n)
	}

	// 3. Valid same-group PING with 16-byte peer ID must get 16-byte raw binary PONG
	callerID := make([]byte, 16)
	_, _ = rand.Read(callerID)
	goodPing, _ := (&Packet{
		Type:      MsgPING,
		RequestID: 9,
		Group:     "secret-group",
		Payload:   callerID,
	}).MarshalBinary()
	_, _ = rawConn.WriteToUDP(goodPing, target)
	_ = rawConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	n, _, err := rawConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected PONG reply: %v", err)
	}
	pongPkt, err := UnmarshalPacket(buf[:n])
	if err != nil || pongPkt.Type != MsgPONG {
		t.Fatalf("unexpected reply: err=%v pkt=%+v", err, pongPkt)
	}
	if len(pongPkt.Payload) != 16 {
		t.Fatalf("expected 16-byte raw binary peer ID in PONG (Metafile wire compat), got %d bytes", len(pongPkt.Payload))
	}
	if hex.EncodeToString(pongPkt.Payload) != seeder.PeerID() {
		t.Fatalf("PONG peer ID mismatch: got %s want %s", hex.EncodeToString(pongPkt.Payload), seeder.PeerID())
	}
}

func TestFetchOnlyPeerReturnsNotFoundPromptly(t *testing.T) {
	fetchOnly := NewNode(Options{
		Group:        "fo-group",
		ServeEnabled: false,
	})
	if err := fetchOnly.Start(); err != nil {
		t.Fatal(err)
	}
	defer fetchOnly.Close()

	leecher := NewNode(Options{
		Group:        "fo-group",
		StaticPeers:  []string{loopbackAddr(fetchOnly.ListenAddr(), "127.0.0.1")},
		ServeEnabled: false,
		Timeout:      5 * time.Second,
	})
	if err := leecher.Start(); err != nil {
		t.Fatal(err)
	}
	defer leecher.Close()

	start := time.Now()
	_, err := leecher.FetchBlock(context.Background(), aran.BlockHash([]byte("any-block")))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected error from fetch-only peer")
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("expected prompt BlockNotFound from fetch-only peer (<1.2s), took %v", elapsed)
	}
}

func TestDiscoveryFailureSurfacedAsDegradedAndCloseOrdering(t *testing.T) {
	var regStarted atomic.Bool
	var regFinished atomic.Bool
	var unregSawRegDone atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("POST /p2p/register", func(w http.ResponseWriter, r *http.Request) {
		regStarted.Store(true)
		http.Error(w, "unauthorized", http.StatusForbidden)
		regFinished.Store(true)
	})
	mux.HandleFunc("GET /p2p/peers", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusForbidden)
	})
	mux.HandleFunc("DELETE /p2p/unregister", func(w http.ResponseWriter, r *http.Request) {
		unregSawRegDone.Store(regFinished.Load())
		w.WriteHeader(http.StatusOK)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	node := NewNode(Options{
		Group:        "bad-group",
		DiscoveryURL: ts.URL + "/p2p",
		Token:        "",
		ServeEnabled: true,
	})
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if node.Stats().DiscoveryError != "" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	st := node.Stats()
	if !st.Running || st.Healthy || st.DiscoveryError == "" {
		t.Fatalf("expected degraded P2P stats on 403 register, got %+v", st)
	}

	node.Close()
	if regStarted.Load() && !unregSawRegDone.Load() {
		t.Fatalf("expected discoveryLoop to finish before Unregister ran")
	}
}

func TestMarshalBlockResponseToParityAndZeroAlloc(t *testing.T) {
	sample := bytes.Repeat([]byte("p2p-frag-"), 150) // 1350 bytes <= MaxFragmentDataSize
	hash := aran.BlockHash(sample)

	expected, err := (&Packet{
		Type:      MsgBlockResponse,
		RequestID: 12345,
		Payload:   EncodeBlockResponsePayload(hash, 7, 42, sample),
	}).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	var buf [maxBlockResponseWireLen]byte
	got, err := MarshalBlockResponseTo(buf[:], 12345, hash, 7, 42, sample)
	if err != nil {
		t.Fatalf("MarshalBlockResponseTo: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("wire mismatch between MarshalBlockResponseTo and Packet.MarshalBinary")
	}

	allocs := testing.AllocsPerRun(100, func() {
		_, _ = MarshalBlockResponseTo(buf[:], 12345, hash, 7, 42, sample)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs in MarshalBlockResponseTo, got %.1f", allocs)
	}
}

func TestPacerAndAuthPrune(t *testing.T) {
	n := NewNode(Options{Group: "prune-test"})
	stale := time.Now().Add(-10 * time.Minute)
	fresh := time.Now().Add(2 * time.Minute)

	n.authMu.Lock()
	n.authPeers["127.0.0.1:1000"] = stale
	n.authPeers["127.0.0.1:1001"] = fresh
	n.authMu.Unlock()

	n.pacerMu.Lock()
	stalePacer := newTokenBucket(1 << 20)
	stalePacer.lastAccess = stale
	freshPacer := newTokenBucket(1 << 20)
	freshPacer.lastAccess = time.Now()
	n.pacers["127.0.0.1:1000"] = stalePacer
	n.pacers["127.0.0.1:1001"] = freshPacer
	n.pacerMu.Unlock()

	n.liveMu.Lock()
	n.livePeers["127.0.0.1:1000"] = livePeerEntry{expiresAt: stale}
	n.livePeers["127.0.0.1:1001"] = livePeerEntry{expiresAt: fresh}
	n.liveMu.Unlock()

	n.pruneMaps(time.Now())

	n.authMu.RLock()
	if _, exists := n.authPeers["127.0.0.1:1000"]; exists {
		t.Fatalf("expected stale authPeer to be pruned")
	}
	if _, exists := n.authPeers["127.0.0.1:1001"]; !exists {
		t.Fatalf("expected fresh authPeer to remain")
	}
	n.authMu.RUnlock()

	n.pacerMu.Lock()
	if _, exists := n.pacers["127.0.0.1:1000"]; exists {
		t.Fatalf("expected idle pacer to be pruned")
	}
	if _, exists := n.pacers["127.0.0.1:1001"]; !exists {
		t.Fatalf("expected active pacer to remain")
	}
	n.pacerMu.Unlock()

	n.liveMu.RLock()
	if _, exists := n.livePeers["127.0.0.1:1000"]; exists {
		t.Fatalf("expected expired livePeer to be pruned")
	}
	if _, exists := n.livePeers["127.0.0.1:1001"]; !exists {
		t.Fatalf("expected fresh livePeer to remain")
	}
	n.liveMu.RUnlock()
}

func TestLivePeerCacheReuseAndStaleFallback(t *testing.T) {
	seederCache := cache.NewTieredCache(2<<20, t.TempDir(), 4<<20)
	b1 := bytes.Repeat([]byte("block-one-"), 512)
	b2 := bytes.Repeat([]byte("block-two-"), 512)
	h1, h2 := aran.BlockHash(b1), aran.BlockHash(b2)
	seederCache.Put(h1, b1)
	seederCache.Put(h2, b2)

	seeder := NewNode(Options{
		Group:        "cache-g",
		ServeEnabled: true,
		ServeRateBPS: 32 << 20,
		LocalStore:   seederCache,
	})
	if err := seeder.Start(); err != nil {
		t.Fatal(err)
	}
	defer seeder.Close()

	seederAddr := loopbackAddr(seeder.ListenAddr(), "127.0.0.1")
	leecher := NewNode(Options{
		Group:        "cache-g",
		StaticPeers:  []string{seederAddr},
		ServeEnabled: false,
		Timeout:      5 * time.Second,
	})
	if err := leecher.Start(); err != nil {
		t.Fatal(err)
	}
	defer leecher.Close()

	got1, err := leecher.FetchBlock(context.Background(), h1)
	if err != nil || !bytes.Equal(got1, b1) {
		t.Fatalf("first fetch failed: err=%v", err)
	}
	// Verify seeder was cached as a live peer.
	if cached := leecher.getCachedLivePeers(leecher.collectTargets()); len(cached) != 1 {
		t.Fatalf("expected 1 cached live peer after first fetch, got %d", len(cached))
	}
	// Second fetch should hit live-peer cache without waiting for PING grace period.
	got2, err := leecher.FetchBlock(context.Background(), h2)
	if err != nil || !bytes.Equal(got2, b2) {
		t.Fatalf("second cached fetch failed: err=%v", err)
	}
}

func TestDeadCachedPeerDoesNotStarveUncachedPeer(t *testing.T) {
	b1 := bytes.Repeat([]byte("peer1-"), 256)
	b2 := bytes.Repeat([]byte("peer2-"), 256)
	h1, h2 := aran.BlockHash(b1), aran.BlockHash(b2)

	cache1 := cache.NewTieredCache(2<<20, t.TempDir(), 4<<20)
	cache1.Put(h1, b1)
	deadSeeder := NewNode(Options{
		Group:        "starve-g",
		ServeEnabled: true,
		ServeRateBPS: 32 << 20,
		LocalStore:   cache1,
	})
	if err := deadSeeder.Start(); err != nil {
		t.Fatal(err)
	}
	deadAddr := loopbackAddr(deadSeeder.ListenAddr(), "127.0.0.1")

	cache2 := cache.NewTieredCache(2<<20, t.TempDir(), 4<<20)
	cache2.Put(h2, b2)
	liveSeeder := NewNode(Options{
		Group:        "starve-g",
		ServeEnabled: true,
		ServeRateBPS: 32 << 20,
		LocalStore:   cache2,
	})
	if err := liveSeeder.Start(); err != nil {
		deadSeeder.Close()
		t.Fatal(err)
	}
	defer liveSeeder.Close()
	liveAddr := loopbackAddr(liveSeeder.ListenAddr(), "127.0.0.1")

	leecher := NewNode(Options{
		Group:        "starve-g",
		StaticPeers:  []string{deadAddr, liveAddr},
		ServeEnabled: false,
		Timeout:      5 * time.Second,
	})
	if err := leecher.Start(); err != nil {
		deadSeeder.Close()
		t.Fatal(err)
	}
	defer leecher.Close()

	// Seed cache with deadSeeder only, then kill deadSeeder before fetching b2 from uncached liveSeeder.
	deadUDP, err := net.ResolveUDPAddr("udp", deadAddr)
	if err != nil {
		deadSeeder.Close()
		t.Fatal(err)
	}
	leecher.recordLivePeer(deadUDP, "", 5*time.Millisecond)
	deadSeeder.Close()

	// Short deadline (< default 2.5s probeHoldCap) must still leave budget to fall back to liveSeeder.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := leecher.FetchBlock(ctx, h2)
	if err != nil {
		t.Fatalf("expected fallback to uncached liveSeeder within 2s, got err=%v", err)
	}
	if !bytes.Equal(got, b2) {
		t.Fatalf("fallback block payload mismatch")
	}
}

func TestCachedLivePeerValidatesPeerID(t *testing.T) {
	n := NewNode(Options{Group: "id-check"})
	ua := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
	n.recordLivePeer(ua, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 10*time.Millisecond)

	reboundTarget := []peerCandidate{{
		key:   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		id:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		addrs: []*net.UDPAddr{ua},
	}}
	if got := n.getCachedLivePeers(reboundTarget); len(got) != 0 {
		t.Fatalf("expected peer ID mismatch to miss live cache, got %d hits", len(got))
	}

	matchingTarget := []peerCandidate{{
		key:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		id:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		addrs: []*net.UDPAddr{ua},
	}}
	if got := n.getCachedLivePeers(matchingTarget); len(got) != 1 {
		t.Fatalf("expected matching peer ID to hit live cache, got %d hits", len(got))
	}
}

func TestPacerBurstPruneThrottled(t *testing.T) {
	n := NewNode(Options{Group: "pacer-throttle"})
	now := time.Now()
	n.pacerMu.Lock()
	for i := 0; i < maxPacersBeforePrune+10; i++ {
		b := newTokenBucket(1 << 20)
		b.lastAccess = now
		n.pacers[fmt.Sprintf("10.0.%d.%d:4000", i/256, i%256)] = b
	}
	n.pacerLastPrune = now.Add(-burstPruneCooldown - time.Second)
	n.pacerMu.Unlock()

	_ = n.getPacer("10.1.0.1:4000")
	n.pacerMu.Lock()
	firstPrune := n.pacerLastPrune
	// Insert an expired entry immediately after prune; cooldown should throttle immediate rescan.
	expired := newTokenBucket(1 << 20)
	expired.lastAccess = now.Add(-pacerIdleTTL - time.Minute)
	n.pacers["10.2.0.1:4000"] = expired
	n.pacerMu.Unlock()

	_ = n.getPacer("10.1.0.2:4000")
	n.pacerMu.Lock()
	secondPrune := n.pacerLastPrune
	_, stillPresent := n.pacers["10.2.0.1:4000"]
	n.pacerMu.Unlock()

	if !secondPrune.Equal(firstPrune) || !stillPresent {
		t.Fatalf("expected burst prune cooldown to throttle immediate full-map rescan")
	}
}

func TestP2PReassemblyMaxAEADBlockBounds(t *testing.T) {
	// 64 MiB + 28 bytes = 67,108,892 bytes -> 47,934 full 1400-byte fragments + 1,292-byte final fragment.
	const aeadMax = aran.MaxBlockBytes + 28
	fullFrags := aeadMax / MaxFragmentDataSize
	lastLen := aeadMax % MaxFragmentDataSize
	tot := fullFrags + 1
	if lastLen == 0 || lastLen >= MaxFragmentDataSize {
		t.Fatalf("expected short final fragment, got %d", lastLen)
	}
	if !reassemblyTotalAllowed(tot) {
		t.Fatalf("expected tot=%d (for 64 MiB + 28 B) to pass pre-allocation check", tot)
	}
	if reassemblyTotalAllowed(tot + 1) {
		t.Fatalf("expected tot=%d to be rejected before allocation", tot+1)
	}
	// Cumulative bytes of 47,934*1400 + 1,292 must pass; +1 byte (1,293) must be rejected.
	if !reassemblyBytesAllowed(fullFrags*MaxFragmentDataSize, lastLen) {
		t.Fatalf("expected exact 64 MiB + 28 B cumulative bytes to pass")
	}
	if reassemblyBytesAllowed(fullFrags*MaxFragmentDataSize, lastLen+1) {
		t.Fatalf("expected 64 MiB + 29 B cumulative bytes to be rejected")
	}
	if reassemblyBytesAllowed(fullFrags*MaxFragmentDataSize, MaxFragmentDataSize) {
		t.Fatalf("expected 47935*1400 cumulative bytes to be rejected")
	}
}
