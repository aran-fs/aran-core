package cache

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aran-fs/aran-core/aran"
)

func TestTieredCacheMemoryAndDisk(t *testing.T) {
	dir := t.TempDir()
	c := NewTieredCache(1024, dir, 4096)

	payload := bytes.Repeat([]byte("aran-block-"), 16)
	hash := aran.BlockHash(payload)

	c.Put(hash, payload)

	got, ok := c.Get(hash)
	if !ok || !bytes.Equal(got, payload) {
		t.Fatalf("expected cache hit with matching payload, ok=%v len=%d", ok, len(got))
	}

	// Re-open disk cache on same directory and verify disk persistence.
	c2 := NewTieredCache(1024, dir, 4096)
	got2, ok := c2.Get(hash)
	if !ok || !bytes.Equal(got2, payload) {
		t.Fatalf("expected disk cache hit after reopen, ok=%v", ok)
	}

	c2.Purge("all")
	if _, ok := c2.Get(hash); ok {
		t.Fatal("expected cache miss after Purge")
	}
}

func TestTieredCacheRejectsTraversalAndCopiesOnRead(t *testing.T) {
	parent := t.TempDir()
	victim := parent + "/victim.txt"
	if err := os.WriteFile(victim, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := parent + "/cache"
	c := NewTieredCache(4096, dir, 4096)

	if _, ok := c.Get("../victim.txt"); ok {
		t.Fatal("expected traversal hash to be rejected")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim file should not be touched or deleted: %v", err)
	}

	payload := []byte("immutable-cache-entry")
	h := aran.BlockHash(payload)
	c.Put(h, payload)
	got1, ok := c.Get(h)
	if !ok {
		t.Fatal("expected cache hit")
	}
	got1[0] = 'X'
	got2, ok := c.Get(h)
	if !ok || !bytes.Equal(got2, payload) {
		t.Fatal("mutating returned slice corrupted internal cache")
	}
}

func TestTieredCacheDynamicPercentWatermark(t *testing.T) {
	dir := t.TempDir()
	c := NewTieredCache(0, dir, 0)

	// Simulate a 1000-byte disk where baseline non-cache usage starts at 500B (50%).
	var fakeOtherUsed int64 = 500
	const totalVol int64 = 1000
	dirBytes := func() int64 {
		entries, _ := os.ReadDir(dir)
		var sum int64
		for _, e := range entries {
			if fi, err := e.Info(); err == nil {
				sum += fi.Size()
			}
		}
		return sum
	}
	c.volumeUsageFn = func(string) (VolumeUsage, error) {
		used := fakeOtherUsed + dirBytes()
		return VolumeUsage{
			TotalBytes:  totalVol,
			UsedBytes:   used,
			AvailBytes:  totalVol - used,
			UsedPercent: float64(used) * 100.0 / float64(totalVol),
		}, nil
	}
	c.SetDiskLimit(0, 80)

	b1 := bytes.Repeat([]byte("A"), 100)
	b2 := bytes.Repeat([]byte("B"), 100)
	b3 := bytes.Repeat([]byte("C"), 100)
	h1, h2, h3 := aran.BlockHash(b1), aran.BlockHash(b2), aran.BlockHash(b3)

	// Total becomes 500 + 300 = 800 (80%): all 3 blocks stay cached.
	c.Put(h1, b1)
	c.Put(h2, b2)
	c.Put(h3, b3)
	// Ensure distinct deterministic ModTimes: h1 oldest, h2 middle, h3 newest.
	t0 := time.Now().Add(-30 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, h1), t0, t0)
	_ = os.Chtimes(filepath.Join(dir, h2), t0.Add(10*time.Second), t0.Add(10*time.Second))
	_ = os.Chtimes(filepath.Join(dir, h3), t0.Add(20*time.Second), t0.Add(20*time.Second))

	c.EnforceDiskLimits()
	if _, ok := c.Get(h1); !ok {
		t.Fatal("h1 should remain cached at exactly 80%")
	}
	// Reset h1 back to oldest after Get updated its mtime
	_ = os.Chtimes(filepath.Join(dir, h1), t0, t0)

	// Another process writes 150B, pushing disk to 950/1000 (95% > 80%).
	// Need to free 150B -> evicts h1 (100B) and h2 (100B), leaving h3 (100B) -> 75%.
	fakeOtherUsed = 650
	c.EnforceDiskLimits()

	if _, ok := c.Get(h1); ok {
		t.Fatal("oldest block h1 should be evicted when disk exceeds 80%")
	}
	if _, ok := c.Get(h2); ok {
		t.Fatal("second oldest block h2 should be evicted to bring usage <= 80%")
	}
	if _, ok := c.Get(h3); !ok {
		t.Fatal("newest block h3 should remain cached")
	}

	st := c.Stats()
	if st.DiskMaxPercent != 80 {
		t.Fatalf("expected DiskMaxPercent=80, got %v", st.DiskMaxPercent)
	}
	if st.DiskVolumeTotalBytes != totalVol {
		t.Fatalf("expected DiskVolumeTotalBytes=%d, got %d", totalVol, st.DiskVolumeTotalBytes)
	}

	// If other files alone exceed 80% and cache is empty, Put should skip writing to disk.
	c.Purge("disk")
	fakeOtherUsed = 850
	b4 := bytes.Repeat([]byte("D"), 50)
	h4 := aran.BlockHash(b4)
	c.Put(h4, b4)
	if _, ok := c.Get(h4); ok {
		t.Fatal("expected Put to skip disk write when volume is already over watermark with no evictable cache")
	}
}

func TestTieredCacheConcurrentMemGetPutIsolation(t *testing.T) {
	c := NewTieredCache(2<<20, "", 0)
	blocks := make([][]byte, 16)
	hashes := make([]string, len(blocks))
	for i := range blocks {
		blocks[i] = bytes.Repeat([]byte{byte(i + 1)}, 64*1024)
		hashes[i] = aran.BlockHash(blocks[i])
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for round := 0; round < 32; round++ {
				idx := (worker + round) % len(blocks)
				c.Put(hashes[idx], blocks[idx])
				got, ok := c.Get(hashes[idx])
				if !ok {
					continue
				}
				if !bytes.Equal(got, blocks[idx]) {
					t.Errorf("block %d content mismatch", idx)
					return
				}
				// Mutate returned slice to verify caller isolation.
				got[0] ^= 0xff
			}
		}(g)
	}
	wg.Wait()
}

func TestTieredCacheRejectsCorruptPutAndRepairsCorruptDiskConcurrently(t *testing.T) {
	// 1. Memory-only path: putting wrong bytes under h must not poison cache; subsequent valid Put must succeed.
	good := []byte("ok")
	h := aran.BlockHash(good)
	memOnly := NewTieredCache(32, "", 0)
	memOnly.Put(h, []byte("err"))
	if got, ok := memOnly.Get(h); ok {
		t.Fatalf("expected corrupt memory Put to be rejected, got %q", got)
	}
	memOnly.Put(h, good)
	if got, ok := memOnly.Get(h); !ok || !bytes.Equal(got, good) {
		t.Fatalf("expected valid memory Put after bad Put to hit %q, got ok=%v data=%q", good, ok, got)
	}

	// 2. Disk path: pre-existing corrupt file on disk is a miss (not unlinked), and Put atomically repairs it.
	dir := t.TempDir()
	c := NewTieredCache(0, dir, 1<<20)
	diskPath := filepath.Join(dir, h)
	if err := os.WriteFile(diskPath, []byte("corrupt-on-disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get(h); ok {
		t.Fatal("expected corrupt disk entry to miss")
	}
	// Per ARAN-FORMAT.md §3, Get must not unlink based on stale read results.
	if _, err := os.Stat(diskPath); err != nil {
		t.Fatalf("expected Get not to unlink corrupt disk entry: %v", err)
	}
	// Put must atomically replace the existing corrupt file instead of skipping on os.Stat == nil.
	c.Put(h, good)
	if got, ok := c.Get(h); !ok || !bytes.Equal(got, good) {
		t.Fatalf("expected Put to repair corrupt disk entry, got ok=%v data=%q", ok, got)
	}

	// 3. Concurrent readers, corrupt writers, and valid repair writers must never return corrupt bytes or race.
	dir2 := t.TempDir()
	c2 := NewTieredCache(4096, dir2, 1<<20)
	validPayload := bytes.Repeat([]byte("repaired-valid-block-"), 16)
	vh := aran.BlockHash(validPayload)
	if err := os.WriteFile(filepath.Join(dir2, vh), []byte("bad-initial"), 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if id%3 == 0 {
					c2.Put(vh, []byte("bad-attempt"))
				} else if id%3 == 1 {
					c2.Put(vh, validPayload)
				} else {
					if got, ok := c2.Get(vh); ok && !bytes.Equal(got, validPayload) {
						t.Errorf("concurrent Get returned corrupt bytes: len=%d", len(got))
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()

	// After concurrent repair, cache must hold validPayload.
	c2.Put(vh, validPayload)
	if got, ok := c2.Get(vh); !ok || !bytes.Equal(got, validPayload) {
		t.Fatalf("final Get after concurrent repair failed: ok=%v", ok)
	}
}
