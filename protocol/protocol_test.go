package protocol

import (
	"testing"

	"github.com/google/uuid"
)

func TestPathAndSlugHelpers(t *testing.T) {
	norm, err := NormalizePath(`\movies\demo.mp4`)
	if err != nil || norm != "/movies/demo.mp4" {
		t.Fatalf("NormalizePath unexpected: %q, err=%v", norm, err)
	}
	if _, err := NormalizePath("/a/../secret"); err == nil {
		t.Fatal("expected traversal path to be rejected")
	}
	parent, base := SplitPath(norm)
	if parent != "/movies" || base != "demo.mp4" {
		t.Fatalf("SplitPath unexpected: parent=%q base=%q", parent, base)
	}
	if stripped, ok := StripAranSuffix("demo.mp4.Aran"); !ok || stripped != "demo.mp4" {
		t.Fatalf("StripAranSuffix unexpected: %q ok=%v", stripped, ok)
	}
	if !HasAranSuffix("a.ARAN") || HasAranSuffix(".aran") {
		t.Fatal("HasAranSuffix mismatch")
	}
	if got := SanitizeSlug(" My.Vault_01 "); got != "my-vault_01" {
		t.Fatalf("SanitizeSlug unexpected: %q", got)
	}
}

func TestParseByteSizeAndDefaults(t *testing.T) {
	cases := map[string]int64{
		"0":      0,
		"1024":   1024,
		"128MB":  128_000_000,
		"4GiB":   4 << 30,
		"512KiB": 512 << 10,
	}
	for in, want := range cases {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Fatalf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseByteSize("-5MB"); err == nil {
		t.Fatal("expected negative size to fail")
	}
	for _, bad := range []string{"NaNB", "InfGB", "1e30B"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	cfg := DefaultClientConfig(uuid.Nil)
	if cfg.WebDAVListen == "" || cfg.CacheMemBytes == "" || cfg.CacheDiskBytes == "" {
		t.Fatalf("DefaultClientConfig missing defaults: %+v", cfg)
	}
}

func TestParseDiskCacheLimit(t *testing.T) {
	b, p, err := ParseDiskCacheLimit("80%")
	if err != nil || b != 0 || p != 80 {
		t.Fatalf("ParseDiskCacheLimit(80%%) = %d, %v, %v", b, p, err)
	}
	b, p, err = ParseDiskCacheLimit("75.5%")
	if err != nil || b != 0 || p != 75.5 {
		t.Fatalf("ParseDiskCacheLimit(75.5%%) = %d, %v, %v", b, p, err)
	}
	b, p, err = ParseDiskCacheLimit("4GB")
	if err != nil || b != 4_000_000_000 || p != 0 {
		t.Fatalf("ParseDiskCacheLimit(4GB) = %d, %v, %v", b, p, err)
	}
	for _, bad := range []string{"0%", "-10%", "100%", "120%", "abc%"} {
		if _, _, err := ParseDiskCacheLimit(bad); err == nil {
			t.Fatalf("expected %q to fail", bad)
		}
	}
}
