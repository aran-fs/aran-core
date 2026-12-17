package aran

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// DefaultKey is the built-in placeholder key defined in ARAN-FORMAT.md.
var DefaultKey = []byte("Yes,We_Loving_U.")

// DefaultBlockSize is the standard manifest block size (4 MiB).
const (
	DefaultBlockSize   = 4 * 1024 * 1024
	MaxManifestBytes   = 16 * 1024 * 1024
	MaxBlockBytes      = 64 * 1024 * 1024
	MaxCiphertextBytes = MaxBlockBytes + 28 // 64 MiB plaintext + 12-byte GCM nonce + 16-byte tag
	MaxEntries         = 200_000
)

var ErrBlockIntegrity = errors.New("block hash mismatch")

// BlockEntry represents one "<SHA1>,<data_size>[@<offset>]" record in a .Aran manifest.
type BlockEntry struct {
	Hash     string
	DataSize int
	Offset   int
}

// Manifest is the deserialized representation of a .Aran JSON file.
type Manifest struct {
	BlockList   []BlockEntry `json:"block_list"`
	BlockSize   int          `json:"block_size"`
	Method      string       `json:"method"`
	Size        int64        `json:"size"`
	Key         string       `json:"key,omitempty"`
	KeyWrap     *KeyWrap     `json:"key_wrap,omitempty"`
	entryStarts []int64
	uniform     bool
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

func parseNonNegDecimal(s string) (int, error) {
	if len(s) == 0 {
		return 0, errors.New("empty integer")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid decimal integer %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("integer out of range %q", s)
	}
	return v, nil
}

func parseEntrySizeOffset(spec string) (dataSize, offset int, err error) {
	atParts := strings.Split(spec, "@")
	if len(atParts) > 2 {
		return 0, 0, fmt.Errorf("invalid size[@offset] token %q", spec)
	}
	dataSize, err = parseNonNegDecimal(atParts[0])
	if err != nil {
		return 0, 0, err
	}
	if len(atParts) == 2 {
		offset, err = parseNonNegDecimal(atParts[1])
		if err != nil {
			return 0, 0, err
		}
	}
	return dataSize, offset, nil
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
		uniform: true,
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
	m.entryStarts = make([]int64, 0, len(wire.BlockList))
	var sumSize int64
	lastIdx := len(wire.BlockList) - 1
	for i, entry := range wire.BlockList {
		parts := strings.SplitN(entry, ",", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid block_list entry %q", entry)
		}
		hash := parts[0]
		if err := ValidateHash(hash); err != nil {
			return nil, err
		}
		ds, off, err := parseEntrySizeOffset(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid data_size in %q: %w", entry, err)
		}
		minDS := 0
		if len(wire.BlockList) > 1 {
			minDS = 1
		}
		if ds < minDS || off < 0 || off > m.BlockSize || ds > m.BlockSize-off {
			return nil, fmt.Errorf("invalid extent %d@%d in %q (must fit block_size %d)", ds, off, entry, m.BlockSize)
		}
		if ds == 0 && off != 0 {
			return nil, fmt.Errorf("invalid zero-data entry with non-zero offset in %q", entry)
		}
		if i < lastIdx && ds != m.BlockSize {
			if off == 0 {
				return nil, fmt.Errorf("invalid interior block %d data_size %d != block_size %d", i, ds, m.BlockSize)
			}
			m.uniform = false
		}
		if sumSize > (1<<62)-int64(ds) {
			return nil, errors.New("invalid .Aran manifest: total size overflow")
		}
		m.entryStarts = append(m.entryStarts, sumSize)
		m.BlockList = append(m.BlockList, BlockEntry{
			Hash:     strings.ToUpper(hash),
			DataSize: ds,
			Offset:   off,
		})
		sumSize += int64(ds)
	}

	if wire.Size != nil {
		if *wire.Size < 0 {
			return nil, fmt.Errorf("invalid .Aran manifest: negative size")
		}
		if *wire.Size > sumSize {
			return nil, fmt.Errorf("invalid .Aran manifest: declared size %d exceeds sum of block sizes %d", *wire.Size, sumSize)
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
	method := m.Method
	if method == "" {
		method = "AES"
	}
	bs := m.BlockSize
	if bs <= 0 {
		bs = DefaultBlockSize
	}
	list := make([]string, len(m.BlockList))
	lastIdx := len(m.BlockList) - 1
	minDS := 0
	if len(m.BlockList) > 1 {
		minDS = 1
	}
	var sumSize int64
	for i, e := range m.BlockList {
		if err := ValidateHash(e.Hash); err != nil {
			return nil, err
		}
		if e.DataSize < minDS || e.Offset < 0 || e.Offset > bs || e.DataSize > bs-e.Offset {
			return nil, fmt.Errorf("cannot marshal invalid extent %d@%d for block_size %d", e.DataSize, e.Offset, bs)
		}
		if e.DataSize == 0 && e.Offset != 0 {
			return nil, fmt.Errorf("cannot marshal zero-data entry with non-zero offset %d", e.Offset)
		}
		if i < lastIdx && e.DataSize != bs && e.Offset == 0 {
			return nil, fmt.Errorf("cannot marshal un-offset short interior block %d (data_size=%d < block_size=%d)", i, e.DataSize, bs)
		}
		sumSize += int64(e.DataSize)
		if e.Offset > 0 {
			list[i] = fmt.Sprintf("%s,%d@%d", strings.ToUpper(e.Hash), e.DataSize, e.Offset)
		} else {
			list[i] = fmt.Sprintf("%s,%d", strings.ToUpper(e.Hash), e.DataSize)
		}
	}
	if m.Size < 0 || m.Size > sumSize {
		return nil, fmt.Errorf("cannot marshal manifest with size %d outside 0..%d", m.Size, sumSize)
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

// HasPackedEntries reports whether the manifest contains any sub-block offset or variable-length packed extent.
func (m *Manifest) HasPackedEntries() bool {
	if m == nil {
		return false
	}
	bs := m.BlockSize
	if bs <= 0 {
		bs = DefaultBlockSize
	}
	lastIdx := len(m.BlockList) - 1
	for i, b := range m.BlockList {
		if b.Offset > 0 || (i < lastIdx && b.DataSize != bs) {
			return true
		}
	}
	return false
}

// BlockStart returns the 0-based plaintext starting offset covered by BlockList[index].
func (m *Manifest) BlockStart(index int) int64 {
	if index <= 0 || m == nil {
		return 0
	}
	if len(m.entryStarts) == len(m.BlockList) && index < len(m.entryStarts) {
		return m.entryStarts[index]
	}
	var start int64
	for i := 0; i < index && i < len(m.BlockList); i++ {
		start += int64(m.BlockList[i].DataSize)
	}
	return start
}

// LocateOffset returns the index of the BlockEntry covering plaintext byte position pos (0 <= pos < Size)
// and the intra-entry plaintext offset within that slice.
func (m *Manifest) LocateOffset(pos int64) (int, int64) {
	if m == nil || len(m.BlockList) == 0 || pos <= 0 {
		return 0, 0
	}
	bs := m.BlockSize
	if bs <= 0 {
		bs = DefaultBlockSize
	}
	if len(m.entryStarts) == len(m.BlockList) {
		if m.uniform {
			idx := int(pos / int64(bs))
			if idx >= len(m.BlockList) {
				idx = len(m.BlockList) - 1
			}
			return idx, pos - int64(idx)*int64(bs)
		}
		// Find largest idx where entryStarts[idx] <= pos
		idx := sort.Search(len(m.entryStarts), func(i int) bool {
			return m.entryStarts[i] > pos
		}) - 1
		if idx < 0 {
			idx = 0
		}
		return idx, pos - m.entryStarts[idx]
	}
	var start int64
	for i, b := range m.BlockList {
		end := start + int64(b.DataSize)
		if pos < end || i == len(m.BlockList)-1 {
			return i, pos - start
		}
		start = end
	}
	return len(m.BlockList) - 1, 0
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
