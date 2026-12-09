package protocol

import (
	"errors"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrInvalidPath = errors.New("invalid path")

const (
	BlockSourceBlockServer = "blockserver"
	BlockSourceCDN         = "cdn"
	BlockSourceLocal       = "local"
)

// Tenant describes the tenant metadata returned by Aran MetaServer.
type Tenant struct {
	ID                uuid.UUID `json:"id"`
	Slug              string    `json:"slug"`
	Name              string    `json:"name"`
	Status            string    `json:"status"`
	PlanCode          string    `json:"plan_code"`
	MaxVaults         int       `json:"max_vaults"`
	MaxFiles          int       `json:"max_files"`
	StorageQuotaBytes int64     `json:"storage_quota_bytes"`
	EgressQuotaBytes  int64     `json:"egress_quota_bytes"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// ClientConfig holds per-tenant configuration synchronized to cross-platform Aran clients.
type ClientConfig struct {
	TenantID         uuid.UUID      `json:"tenant_id,omitempty"`
	Version          int64          `json:"version"`
	DefaultVault     string         `json:"default_vault"`
	WebDAVListen     string         `json:"webdav_listen"`
	WebDAVMode       string         `json:"webdav_mode"` // decrypted | raw | both
	MountPoint       string         `json:"mount_point"` // e.g. Z:, /Volumes/Aran, /mnt/aran, or "" for auto
	CacheDir         string         `json:"cache_dir"`   // "" = OS user cache dir
	CacheMemBytes    string         `json:"cache_mem_bytes"`
	CacheDiskBytes   string         `json:"cache_disk_bytes"`
	PrefetchAhead    int            `json:"prefetch_ahead"`
	SyncIntervalSecs int            `json:"sync_interval_secs"`
	DirectBlockFetch bool           `json:"direct_block_fetch"`
	AllowWrite       bool           `json:"allow_write"`
	P2PEnabled       bool           `json:"p2p_enabled"`
	P2PGroup         string         `json:"p2p_group"`
	P2PDiscovery     string         `json:"p2p_discovery"`
	P2PToken         string         `json:"p2p_token,omitempty"`
	HasP2PToken      bool           `json:"has_p2p_token"`
	P2PPort          int            `json:"p2p_port"`
	P2PPeers         []string       `json:"p2p_peers,omitempty"`
	P2PRaceHTTP      bool           `json:"p2p_race_http"`
	P2PServeEnabled  bool           `json:"p2p_serve_enabled"`
	P2PServeRateBPS  int64          `json:"p2p_serve_rate_bps"`
	P2PTimeoutSecs   int            `json:"p2p_timeout_secs"`
	SMBEnabled       bool           `json:"smb_enabled"`
	SMBListen        string         `json:"smb_listen"`
	SMBUser          string         `json:"smb_user,omitempty"`
	SMBPass          string         `json:"smb_pass,omitempty"`
	HasSMBPass       bool           `json:"has_smb_pass"`
	NFSEnabled       bool           `json:"nfs_enabled"`
	NFSListen        string         `json:"nfs_listen"`
	Extra            map[string]any `json:"extra,omitempty"`
	UpdatedAt        time.Time      `json:"updated_at"`
}

// DefaultClientConfig returns sensible defaults for a tenant's local Aran client.
func DefaultClientConfig(tenantID uuid.UUID) *ClientConfig {
	return &ClientConfig{
		TenantID:         tenantID,
		Version:          1,
		DefaultVault:     "default",
		WebDAVListen:     "127.0.0.1:18080",
		WebDAVMode:       "both",
		MountPoint:       "",
		CacheDir:         "",
		CacheMemBytes:    "128MB",
		CacheDiskBytes:   "4GB",
		PrefetchAhead:    2,
		SyncIntervalSecs: 30,
		DirectBlockFetch: true,
		AllowWrite:       true,
		P2PEnabled:       false,
		P2PGroup:         "default",
		P2PDiscovery:     "",
		P2PToken:         "",
		P2PPort:          0,
		P2PPeers:         nil,
		P2PRaceHTTP:      true,
		P2PServeEnabled:  true,
		P2PServeRateBPS:  4 * 1024 * 1024,
		P2PTimeoutSecs:   15,
		SMBEnabled:       false,
		SMBListen:        "127.0.0.1:14450",
		SMBUser:          "",
		SMBPass:          "",
		NFSEnabled:       false,
		NFSListen:        "127.0.0.1:12049",
	}
}

// NormalizePath cleans a virtual filesystem path into canonical POSIX form starting with "/".
// Rejects null bytes and ".." traversal escaping root.
func NormalizePath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", ErrInvalidPath
	}
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" || s == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", ErrInvalidPath
		}
	}
	cleaned := path.Clean(s)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

// SplitPath returns the parent directory path and base name of a normalized non-root path.
func SplitPath(norm string) (parent, name string) {
	if norm == "/" || norm == "" {
		return "", ""
	}
	parent = path.Dir(norm)
	name = path.Base(norm)
	return parent, name
}

// StripAranSuffix removes a trailing .Aran suffix case-insensitively.
func StripAranSuffix(name string) (string, bool) {
	if len(name) > 5 && strings.EqualFold(name[len(name)-5:], ".aran") {
		return name[:len(name)-5], true
	}
	return name, false
}

// HasAranSuffix reports whether name ends with .Aran (case-insensitive).
func HasAranSuffix(name string) bool {
	return len(name) > 5 && strings.EqualFold(name[len(name)-5:], ".aran")
}

// SanitizeSlug validates/normalizes a URL-safe slug (lowercase a-z, 0-9, -, _).
func SanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '.' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

// ParseByteSize parses integer byte counts or human-readable sizes like "128MB", "4GiB".
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("byte size must be >= 0: %s", raw)
		}
		return n, nil
	}
	upper := strings.ToUpper(s)
	units := []struct {
		suffix string
		mult   int64
	}{
		{"TIB", 1 << 40}, {"TB", 1_000_000_000_000},
		{"GIB", 1 << 30}, {"GB", 1_000_000_000},
		{"MIB", 1 << 20}, {"MB", 1_000_000},
		{"KIB", 1 << 10}, {"KB", 1_000},
		{"B", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(upper, u.suffix) {
			numStr := strings.TrimSpace(upper[:len(upper)-len(u.suffix)])
			f, err := strconv.ParseFloat(numStr, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
				return 0, fmt.Errorf("invalid byte size %q", raw)
			}
			scaled := f * float64(u.mult)
			if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled > float64(math.MaxInt64) {
				return 0, fmt.Errorf("byte size overflow %q", raw)
			}
			return int64(scaled), nil
		}
	}
	return 0, fmt.Errorf("invalid byte size %q", raw)
}

// ParseDiskCacheLimit parses either a fixed byte size (e.g. "4GB", "0") or a
// dynamic disk usage watermark percentage (e.g. "80%", "75.5%").
// When a percentage is given, maxBytes is 0 and maxPercent is in (0, 99].
func ParseDiskCacheLimit(raw string) (maxBytes int64, maxPercent float64, err error) {
	s := strings.TrimSpace(raw)
	if strings.HasSuffix(s, "%") {
		numStr := strings.TrimSpace(strings.TrimSuffix(s, "%"))
		f, parseErr := strconv.ParseFloat(numStr, 64)
		if parseErr != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > 99 {
			return 0, 0, fmt.Errorf("invalid disk cache percentage %q (must be > 0%% and <= 99%%)", raw)
		}
		return 0, f, nil
	}
	n, parseErr := ParseByteSize(s)
	if parseErr != nil {
		return 0, 0, parseErr
	}
	return n, 0, nil
}
