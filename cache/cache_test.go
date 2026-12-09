package cache

import (
	"bytes"
	"os"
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
