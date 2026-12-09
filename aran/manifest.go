package aran

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DefaultKey is the built-in placeholder key defined in ARAN-FORMAT.md.
var DefaultKey = []byte("Yes,We_Loving_U.")

// DefaultBlockSize is the standard manifest block size (4 MiB).
const (
	DefaultBlockSize = 4 * 1024 * 1024
	MaxManifestBytes = 16 * 1024 * 1024
	MaxBlockBytes    = 64 * 1024 * 1024
	MaxEntries       = 200_000
)

var ErrBlockIntegrity = errors.New("block hash mismatch")

// BlockEntry represents one "<SHA1>,<data_size>" record in a .Aran manifest.
type BlockEntry struct {
	Hash     string
	DataSize int
}

// Manifest is the deserialized representation of a .Aran JSON file.
type Manifest struct {
	BlockList []BlockEntry `json:"block_list"`
	BlockSize int          `json:"block_size"`
	Method    string       `json:"method"`
	Size      int64        `json:"size"`
	Key       string       `json:"key,omitempty"`
	KeyWrap   *KeyWrap     `json:"key_wrap,omitempty"`
}

// ValidateHash checks that hash is exactly 40 ASCII hex characters.
func ValidateHash(hash string) error {
	if len(hash) != 40 {
		return fmt.Errorf("invalid SHA-1 hash %q", hash)
	}
	for i := range hash {
		c := hash[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return fmt.Errorf("invalid SHA-1 hash %q", hash)
		}
	}
	return nil
}

// BlockHash returns the uppercase SHA-1 hex digest of ciphertext bytes.
func BlockHash(data []byte) string {
	h := sha1.Sum(data)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// ParseManifest parses and validates a .Aran manifest JSON document.
func ParseManifest(raw []byte) (*Manifest, error) {
	if len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("invalid .Aran manifest: size %d exceeds %d byte limit", len(raw), MaxManifestBytes)
	}
	var wire struct {
		BlockList []string `json:"block_list"`
		BlockSize *int     `json:"block_size"`
		Method    string   `json:"method"`
		Size      *int64   `json:"size"`
		Key       *string  `json:"key"`
		KeyWrap   *KeyWrap `json:"key_wrap"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("parse .Aran manifest: %w", err)
	}
	if len(wire.BlockList) == 0 || len(wire.BlockList) > MaxEntries {
		return nil, fmt.Errorf("invalid .Aran manifest: block_list length %d (must be 1..%d)", len(wire.BlockList), MaxEntries)
	}
	if wire.Key != nil && wire.KeyWrap != nil {
		return nil, errors.New("invalid .Aran manifest: key and key_wrap are mutually exclusive")
	}

	keyStr := ""
	if wire.Key != nil {
		keyStr = *wire.Key
	}
	m := &Manifest{
		Method:  "AES",
		Key:     keyStr,
		KeyWrap: wire.KeyWrap,
	}
	if strings.TrimSpace(wire.Method) != "" {
		m.Method = strings.ToUpper(strings.TrimSpace(wire.Method))
	}
	if wire.BlockSize != nil {
		if *wire.BlockSize <= 0 || *wire.BlockSize > MaxBlockBytes {
			return nil, fmt.Errorf("invalid .Aran manifest: block_size %d out of range 1..%d", *wire.BlockSize, MaxBlockBytes)
		}
		m.BlockSize = *wire.BlockSize
	} else {
		m.BlockSize = DefaultBlockSize
	}

	m.BlockList = make([]BlockEntry, 0, len(wire.BlockList))
	var sumSize int64
	lastIdx := len(wire.BlockList) - 1
	for i, entry := range wire.BlockList {
		parts := strings.SplitN(entry, ",", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid block_list entry %q", entry)
		}
		hash := strings.TrimSpace(parts[0])
		if err := ValidateHash(hash); err != nil {
			return nil, err
		}
		ds, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		minDS := 0
		if len(wire.BlockList) > 1 {
			minDS = 1
		}
		if err != nil || ds < minDS || ds > m.BlockSize {
			return nil, fmt.Errorf("invalid data_size in %q (must be %d..%d)", entry, minDS, m.BlockSize)
		}
		if i < lastIdx && ds != m.BlockSize {
			return nil, fmt.Errorf("invalid interior block %d data_size %d != block_size %d", i, ds, m.BlockSize)
		}
		if sumSize > (1<<62)-int64(ds) {
			return nil, errors.New("invalid .Aran manifest: total size overflow")
		}
		m.BlockList = append(m.BlockList, BlockEntry{
			Hash:     strings.ToUpper(hash),
			DataSize: ds,
		})
		sumSize += int64(ds)
	}

	if wire.Size != nil {
		if *wire.Size < 0 {
			return nil, fmt.Errorf("invalid .Aran manifest: negative size")
		}
		if *wire.Size != sumSize {
			return nil, fmt.Errorf("invalid .Aran manifest: declared size %d != sum of block sizes %d", *wire.Size, sumSize)
		}
		m.Size = *wire.Size
	} else {
		m.Size = sumSize
	}
	return m, nil
}

// Marshal serializes a Manifest to canonical .Aran JSON bytes.
func (m *Manifest) Marshal() ([]byte, error) {
	if len(m.BlockList) == 0 || len(m.BlockList) > MaxEntries {
		return nil, fmt.Errorf("cannot marshal manifest with %d entries (must be 1..%d)", len(m.BlockList), MaxEntries)
	}
	if m.Key != "" && m.KeyWrap != nil {
		return nil, errors.New("cannot marshal manifest with both key and key_wrap")
	}
	list := make([]string, len(m.BlockList))
	for i, e := range m.BlockList {
		if err := ValidateHash(e.Hash); err != nil {
			return nil, err
		}
		list[i] = fmt.Sprintf("%s,%d", strings.ToUpper(e.Hash), e.DataSize)
	}
	method := m.Method
	if method == "" {
		method = "AES"
	}
	bs := m.BlockSize
	if bs <= 0 {
		bs = DefaultBlockSize
	}
	wire := struct {
		BlockList []string `json:"block_list"`
		BlockSize int      `json:"block_size"`
		Method    string   `json:"method"`
		Size      int64    `json:"size"`
		Key       string   `json:"key,omitempty"`
		KeyWrap   *KeyWrap `json:"key_wrap,omitempty"`
	}{
		BlockList: list,
		BlockSize: bs,
		Method:    strings.ToUpper(method),
		Size:      m.Size,
		Key:       m.Key,
		KeyWrap:   m.KeyWrap,
	}
	return json.Marshal(wire)
}

// UniqueHashes returns deduplicated uppercase SHA-1 hashes referenced by the manifest.
func (m *Manifest) UniqueHashes() []string {
	seen := make(map[string]struct{}, len(m.BlockList))
	out := make([]string, 0, len(m.BlockList))
	for _, b := range m.BlockList {
		h := strings.ToUpper(b.Hash)
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out
}
