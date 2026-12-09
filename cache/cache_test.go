package cache

import (
	"bytes"
	"testing"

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
