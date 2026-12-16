package aran

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memPool struct {
	mu     sync.Mutex
	blocks map[string][]byte
}

func newMemPool() *memPool { return &memPool{blocks: make(map[string][]byte)} }

func (p *memPool) FetchBlock(_ context.Context, hash string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.blocks[strings.ToUpper(hash)]
	if !ok {
		return nil, io.EOF
	}
	return b, nil
}

func (p *memPool) CheckBlocks(_ context.Context, hashes []string) (map[string]bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]bool)
	for _, h := range hashes {
		u := strings.ToUpper(h)
		if _, ok := p.blocks[u]; ok {
			out[u] = true
		}
	}
	return out, nil
}

func (p *memPool) UploadBlock(_ context.Context, ct []byte) (string, error) {
	h := BlockHash(ct)
	cp := make([]byte, len(ct))
	copy(cp, ct)
	p.mu.Lock()
	p.blocks[h] = cp
	p.mu.Unlock()
	return h, nil
}

func TestAllCiphersRoundTrip(t *testing.T) {
	plaintext := []byte("Hello Aran MetaServer! Testing multi-cipher round trip 1234567890.")
	for _, method := range SupportedMethods() {
		t.Run(method, func(t *testing.T) {
			var encKey, decKey []byte
			if method == "RSA" {
				priv, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatalf("generate rsa key: %v", err)
				}
				encKey = pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey)})
				decKey = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
			} else {
				encKey = []byte("custom-test-key-42")
				decKey = encKey
			}
			ct, hash, err := EncryptBlock(plaintext, method, encKey, 128)
			if err != nil {
				t.Fatalf("encrypt %s: %v", method, err)
			}
			if BlockHash(ct) != hash {
				t.Fatalf("hash mismatch: %s != %s", BlockHash(ct), hash)
			}
			pt, err := DecryptBlock(ct, method, decKey, len(plaintext))
			if err != nil {
				t.Fatalf("decrypt %s: %v", method, err)
			}
			if !bytes.Equal(pt, plaintext) {
				t.Fatalf("plaintext mismatch for %s", method)
			}
		})
	}
}

func TestKeyWrapAndResolveKey(t *testing.T) {
	secretKey := []byte("super-secret-aran-block-key")
	pass := []byte("my-strong-pass")

	kw, err := WrapKey(secretKey, pass)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}
	unwrapped, err := UnwrapKey(kw, pass)
	if err != nil {
		t.Fatalf("UnwrapKey: %v", err)
	}
	if !bytes.Equal(unwrapped, secretKey) {
		t.Fatalf("unwrapped key mismatch")
	}
	if _, err := UnwrapKey(kw, []byte("wrong-pass")); err == nil {
		t.Fatalf("expected error on wrong password")
	}

	m := &Manifest{
		BlockList: []BlockEntry{{Hash: strings.Repeat("A", 40), DataSize: 10}},
		BlockSize: 1024,
		Method:    "AES",
		Size:      10,
		KeyWrap:   kw,
	}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	eff, err := ResolveKey(nil, parsed, pass)
	if err != nil || !bytes.Equal(eff, secretKey) {
		t.Fatalf("ResolveKey failed: %v", err)
	}
}

func TestEncryptStreamAndRandomAccessReader(t *testing.T) {
	pool := newMemPool()
	data := make([]byte, 3000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}

	key := []byte("stream-secret-key")
	m, raw, err := EncryptStream(context.Background(), bytes.NewReader(data), EncryptOptions{
		Method:    "AES",
		BlockSize: 1024,
		Key:       key,
	}, pool)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if len(m.BlockList) != 3 || m.Size != 3000 {
		t.Fatalf("unexpected manifest: blocks=%d size=%d", len(m.BlockList), m.Size)
	}

	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}

	r := NewReader(context.Background(), parsed, key, pool, 1)
	defer r.Close()

	// Full read
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("full read mismatch")
	}

	// Cross-block range seek & read
	if _, err := r.Seek(900, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	sub := make([]byte, 1400)
	if _, err := io.ReadFull(r, sub); err != nil {
		t.Fatalf("ReadFull range: %v", err)
	}
	if !bytes.Equal(sub, data[900:2300]) {
		t.Fatalf("range read mismatch")
	}
}

func TestManifestZeroByteSentinelAndMultiBlockZeroRejection(t *testing.T) {
	pool := newMemPool()
	m, raw, err := EncryptStream(context.Background(), bytes.NewReader(nil), EncryptOptions{
		Method:    "AES-GCM-DET",
		BlockSize: 64,
		Key:       []byte("zero-byte-key"),
	}, pool)
	if err != nil {
		t.Fatalf("EncryptStream empty: %v", err)
	}
	if len(m.BlockList) != 1 || m.BlockList[0].DataSize != 0 || m.Size != 0 {
		t.Fatalf("unexpected zero sentinel manifest: %+v", m)
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest zero sentinel: %v", err)
	}
	r := NewReader(context.Background(), parsed, []byte("zero-byte-key"), pool, 0)
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil || len(got) != 0 {
		t.Fatalf("read zero sentinel: len=%d err=%v", len(got), err)
	}

	h1 := strings.Repeat("A", 40)
	h2 := strings.Repeat("B", 40)
	badTrailing := fmt.Sprintf(`{"block_list":["%s,16","%s,0"],"block_size":16,"method":"AES-GCM","size":16}`, h1, h2)
	if _, err := ParseManifest([]byte(badTrailing)); err == nil {
		t.Fatalf("expected multi-block trailing data_size=0 to be rejected")
	}
	badLeading := fmt.Sprintf(`{"block_list":["%s,0","%s,16"],"block_size":16,"method":"AES-GCM","size":16}`, h1, h2)
	if _, err := ParseManifest([]byte(badLeading)); err == nil {
		t.Fatalf("expected multi-block leading data_size=0 to be rejected")
	}
}

type trackingUploader struct {
	pool         *memPool
	checkCalls   atomic.Int32
	uploadCalls  atomic.Int32
	inFlight     atomic.Int32
	maxInFlight  atomic.Int32
	uploadDelay  time.Duration
}

func (u *trackingUploader) CheckBlocks(ctx context.Context, hashes []string) (map[string]bool, error) {
	u.checkCalls.Add(1)
	return u.pool.CheckBlocks(ctx, hashes)
}

func (u *trackingUploader) UploadBlock(ctx context.Context, ct []byte) (string, error) {
	cur := u.inFlight.Add(1)
	for {
		prev := u.maxInFlight.Load()
		if cur <= prev || u.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer u.inFlight.Add(-1)
	u.uploadCalls.Add(1)
	if u.uploadDelay > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(u.uploadDelay):
		}
	}
	return u.pool.UploadBlock(ctx, ct)
}

func TestEncryptStreamBatchedDedupConcurrencyAndValidation(t *testing.T) {
	pool := newMemPool()
	u := &trackingUploader{pool: pool, uploadDelay: 15 * time.Millisecond}

	// 6 identical full blocks -> intra-batch dedup should issue 1 CheckBlocks call and 1 UploadBlock call!
	block := bytes.Repeat([]byte("A"), 64)
	payload := bytes.Repeat(block, 6)
	m, _, err := EncryptStream(context.Background(), bytes.NewReader(payload), EncryptOptions{
		Method:      "AES-GCM-DET",
		BlockSize:   64,
		Key:         []byte("batch-dedup-key"),
		Concurrency: 4,
	}, u)
	if err != nil {
		t.Fatalf("EncryptStream dedup: %v", err)
	}
	if len(m.BlockList) != 6 {
		t.Fatalf("expected 6 blocks, got %d", len(m.BlockList))
	}
	if u.checkCalls.Load() != 1 {
		t.Fatalf("expected 1 batched CheckBlocks call, got %d", u.checkCalls.Load())
	}
	if u.uploadCalls.Load() != 1 {
		t.Fatalf("expected 1 deduplicated UploadBlock call, got %d", u.uploadCalls.Load())
	}

	// Distinct blocks -> parallel uploads should reach > 1 inFlight
	u2 := &trackingUploader{pool: newMemPool(), uploadDelay: 25 * time.Millisecond}
	var distinct bytes.Buffer
	for i := 0; i < 8; i++ {
		distinct.Write(bytes.Repeat([]byte{byte('0' + i)}, 64))
	}
	m2, raw2, err := EncryptStream(context.Background(), bytes.NewReader(distinct.Bytes()), EncryptOptions{
		Method:      "AES-GCM-DET",
		BlockSize:   64,
		Key:         []byte("batch-parallel-key"),
		Concurrency: 4,
	}, u2)
	if err != nil {
		t.Fatalf("EncryptStream parallel: %v", err)
	}
	if u2.checkCalls.Load() != 1 || u2.uploadCalls.Load() != 8 {
		t.Fatalf("expected 1 check & 8 uploads, got check=%d upload=%d", u2.checkCalls.Load(), u2.uploadCalls.Load())
	}
	if u2.maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent uploads >= 2, got %d", u2.maxInFlight.Load())
	}
	parsed2, err := ParseManifest(raw2)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	r2 := NewReader(context.Background(), parsed2, []byte("batch-parallel-key"), u2.pool, 2)
	defer r2.Close()
	got2, err := io.ReadAll(r2)
	if err != nil || !bytes.Equal(got2, distinct.Bytes()) || len(m2.BlockList) != 8 {
		t.Fatalf("roundtrip mismatch: err=%v len=%d", err, len(got2))
	}

	// Context cancellation
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := EncryptStream(ctx, bytes.NewReader(distinct.Bytes()), EncryptOptions{
		Method:    "AES-GCM-DET",
		BlockSize: 64,
		Key:       []byte("cancel-key"),
	}, u2); err == nil {
		t.Fatalf("expected context cancellation error")
	}

	// Mutually exclusive wrap options rejected
	if _, _, err := EncryptStream(context.Background(), bytes.NewReader(block), EncryptOptions{
		Method:        "AES-GCM",
		BlockSize:     64,
		Key:           []byte("k"),
		EmbedPlainKey: true,
		WrapPassword:  []byte("pw"),
	}, nil); err == nil {
		t.Fatalf("expected mutually exclusive embedding options error")
	}
}

func TestEncryptStreamRSAAndUTF8ValidationAndOneByteZeroSentinel(t *testing.T) {
	// 1. RSA wrap without explicit key fails
	if _, _, err := EncryptStream(context.Background(), bytes.NewReader([]byte("rsa")), EncryptOptions{
		Method:       "RSA",
		BlockSize:    64,
		WrapPassword: []byte("pw"),
	}, nil); err == nil {
		t.Fatalf("expected error wrapping RSA manifest without explicit private key")
	}

	// 2. EmbedPlainKey with invalid UTF-8 fails
	if _, _, err := EncryptStream(context.Background(), bytes.NewReader([]byte("utf8")), EncryptOptions{
		Method:        "AES-GCM-DET",
		BlockSize:     64,
		Key:           []byte{0xff, 0xfe, 0xfd},
		EmbedPlainKey: true,
	}, nil); err == nil {
		t.Fatalf("expected error embedding non-UTF-8 plain key")
	}

	// 3. Zero-byte sentinel with BlockSize=1 (AES-GCM-DET) roundtrips via Reader
	pool := newMemPool()
	m, _, err := EncryptStream(context.Background(), bytes.NewReader(nil), EncryptOptions{
		Method:    "AES-GCM-DET",
		BlockSize: 1,
		Key:       []byte("zero-sentinel-key"),
	}, pool)
	if err != nil {
		t.Fatalf("zero sentinel BlockSize=1 failed: %v", err)
	}
	if m.Size != 0 || len(m.BlockList) != 1 || m.BlockList[0].DataSize != 0 {
		t.Fatalf("unexpected zero sentinel manifest: %+v", m)
	}
	r := NewReader(context.Background(), m, []byte("zero-sentinel-key"), pool, 0)
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected 0-byte read, got len=%d err=%v", len(got), err)
	}
}

type countingPool struct {
	*memPool
	mu      sync.Mutex
	fetches map[string]int
}

func (c *countingPool) FetchBlock(ctx context.Context, hash string) ([]byte, error) {
	c.mu.Lock()
	c.fetches[strings.ToUpper(hash)]++
	c.mu.Unlock()
	return c.memPool.FetchBlock(ctx, hash)
}

func TestReaderMaxItemsScalesWithPrefetchAhead(t *testing.T) {
	pool := &countingPool{memPool: newMemPool(), fetches: make(map[string]int)}
	// 16 distinct 64-byte blocks (1024 bytes total)
	data := make([]byte, 16*64)
	for i := range data {
		data[i] = byte((i*31 + i/64) & 0xff)
	}
	m, _, err := EncryptStream(context.Background(), bytes.NewReader(data), EncryptOptions{
		Method:    "AES-GCM-DET",
		BlockSize: 64,
		Key:       []byte("prefetch-key"),
	}, pool)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	r := NewReader(context.Background(), m, []byte("prefetch-key"), pool, 12)
	defer r.Close()
	if r.maxItems < 2*12+2 {
		t.Fatalf("expected maxItems >= 2*prefetchAhead+2 (26), got %d", r.maxItems)
	}

	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("ReadAll payload mismatch")
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for h, count := range pool.fetches {
		if count > 1 {
			t.Fatalf("block %s fetched %d times (cache thrashing under prefetchAhead=12)", h, count)
		}
	}
}

type aliasUploader struct {
	mu     sync.Mutex
	blocks map[string][]byte
}

func (a *aliasUploader) CheckBlocks(_ context.Context, _ []string) (map[string]bool, error) {
	return nil, nil
}

func (a *aliasUploader) UploadBlock(_ context.Context, ct []byte) (string, error) {
	h := BlockHash(ct)
	// Intentionally retain ct without copying to catch buffer aliasing bugs.
	a.mu.Lock()
	a.blocks[h] = ct
	a.mu.Unlock()
	return h, nil
}

func TestEncryptStreamNoneNoBufferAliasing(t *testing.T) {
	up := &aliasUploader{blocks: make(map[string][]byte)}
	data := bytes.Repeat([]byte("A"), 64)
	data = append(data, bytes.Repeat([]byte("B"), 64)...)
	data = append(data, bytes.Repeat([]byte("C"), 32)...)

	m, _, err := EncryptStream(context.Background(), bytes.NewReader(data), EncryptOptions{
		Method:    "NONE",
		BlockSize: 64,
	}, up)
	if err != nil {
		t.Fatalf("EncryptStream NONE: %v", err)
	}
	for i, e := range m.BlockList {
		stored := up.blocks[e.Hash]
		if gotHash := BlockHash(stored); gotHash != e.Hash {
			t.Fatalf("block %d aliased/corrupted: hash %s != expected %s", i, gotHash, e.Hash)
		}
	}
}
