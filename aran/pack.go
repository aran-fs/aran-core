package aran

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	PackStrategyHybrid = "hybrid"
	PackStrategyFFD    = "ffd"
	PackStrategyStream = "stream"
)

// NormalizePackStrategy validates and canonicalizes a fragment packing strategy ("hybrid", "ffd", or "stream").
func NormalizePackStrategy(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "hybrid":
		return PackStrategyHybrid, nil
	case "ffd", "binpack":
		return PackStrategyFFD, nil
	case "stream", "concat":
		return PackStrategyStream, nil
	default:
		return "", fmt.Errorf("unsupported pack strategy %q (expected hybrid, ffd, or stream)", raw)
	}
}

// PackFragmentSize identifies a plaintext fragment and its byte length for dry-run or live layout planning.
type PackFragmentSize struct {
	ID   string
	Size int
}

// PackFragment holds the plaintext bytes of one small file or non-full file tail to pack.
type PackFragment struct {
	ID   string
	Data []byte
}

// PackSlice describes one planned contiguous byte slice of a fragment inside a packed bin.
type PackSlice struct {
	FragmentID  string
	FragmentOff int
	Length      int
	BinIndex    int
	BlockOffset int
}

// PackBinPlan describes the packed slices assembled into a single block_size bin.
type PackBinPlan struct {
	UsedBytes int
	Slices    []PackSlice
}

// PackPlan holds the deterministic packing layout for a batch of fragments.
type PackPlan struct {
	Strategy    string
	BlockSize   int
	Bins        []PackBinPlan
	ByFragment  map[string][]PackSlice
	TotalData   int64
	WastedBytes int64
}

// PackBlocksResult holds the encrypted/uploaded block hashes and BlockEntry placements per fragment ID.
type PackBlocksResult struct {
	Plan            *PackPlan
	Placements      map[string][]BlockEntry
	PackBlockHashes []string
	PackBlocks      int
	TotalData       int64
	WastedBytes     int64
}

// PlanFragmentPacking computes a deterministic sub-block bin-packing plan over fragment sizes
// without touching ciphertexts or performing network I/O.
func PlanFragmentPacking(sizes []PackFragmentSize, blockSize int, strategy string) (*PackPlan, error) {
	normStrat, err := NormalizePackStrategy(strategy)
	if err != nil {
		return nil, err
	}
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	if blockSize > MaxBlockBytes {
		return nil, fmt.Errorf("block_size %d exceeds maximum %d", blockSize, MaxBlockBytes)
	}

	byFrag := make(map[string][]PackSlice, len(sizes))
	var items []PackFragmentSize
	seenIDs := make(map[string]struct{}, len(sizes))
	var totalData int64
	for _, s := range sizes {
		if s.ID == "" {
			return nil, errors.New("pack fragment ID cannot be empty")
		}
		if _, dup := seenIDs[s.ID]; dup {
			return nil, fmt.Errorf("duplicate pack fragment ID %q", s.ID)
		}
		seenIDs[s.ID] = struct{}{}
		if s.Size < 0 || s.Size > blockSize {
			return nil, fmt.Errorf("fragment %q size %d out of range 0..%d", s.ID, s.Size, blockSize)
		}
		byFrag[s.ID] = nil
		if s.Size == 0 {
			continue
		}
		totalData += int64(s.Size)
		items = append(items, s)
	}

	if len(items) == 0 {
		return &PackPlan{
			Strategy:   normStrat,
			BlockSize:  blockSize,
			ByFragment: byFrag,
		}, nil
	}

	var bins []PackBinPlan
	switch normStrat {
	case PackStrategyFFD:
		bins = packFFDBins(items, blockSize)
	case PackStrategyStream:
		bins = packStreamBins(items, blockSize)
	case PackStrategyHybrid:
		bins = packHybridBins(items, blockSize)
	}

	for bi, bin := range bins {
		for _, sl := range bin.Slices {
			sl.BinIndex = bi
			byFrag[sl.FragmentID] = append(byFrag[sl.FragmentID], sl)
		}
		// Keep slice indices inside bin consistent too
		for si := range bins[bi].Slices {
			bins[bi].Slices[si].BinIndex = bi
		}
	}
	for id, sls := range byFrag {
		if len(sls) > 1 {
			sort.Slice(sls, func(i, j int) bool {
				return sls[i].FragmentOff < sls[j].FragmentOff
			})
			byFrag[id] = sls
		}
	}

	var capSum int64 = int64(len(bins)) * int64(blockSize)
	return &PackPlan{
		Strategy:    normStrat,
		BlockSize:   blockSize,
		Bins:        bins,
		ByFragment:  byFrag,
		TotalData:   totalData,
		WastedBytes: capSum - totalData,
	}, nil
}

func packFFDBins(items []PackFragmentSize, blockSize int) []PackBinPlan {
	sorted := append([]PackFragmentSize(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Size != sorted[j].Size {
			return sorted[i].Size > sorted[j].Size
		}
		return sorted[i].ID < sorted[j].ID
	})

	var bins []PackBinPlan
	for _, it := range sorted {
		placed := false
		for bi := range bins {
			if bins[bi].UsedBytes+it.Size <= blockSize {
				bins[bi].Slices = append(bins[bi].Slices, PackSlice{
					FragmentID:  it.ID,
					FragmentOff: 0,
					Length:      it.Size,
					BlockOffset: bins[bi].UsedBytes,
				})
				bins[bi].UsedBytes += it.Size
				placed = true
				break
			}
		}
		if !placed {
			bins = append(bins, PackBinPlan{
				UsedBytes: it.Size,
				Slices: []PackSlice{{
					FragmentID:  it.ID,
					FragmentOff: 0,
					Length:      it.Size,
					BlockOffset: 0,
				}},
			})
		}
	}
	return bins
}

func packStreamBins(items []PackFragmentSize, blockSize int) []PackBinPlan {
	sorted := append([]PackFragmentSize(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})

	var bins []PackBinPlan
	cur := PackBinPlan{}
	for _, it := range sorted {
		pos := 0
		rem := it.Size
		for rem > 0 {
			avail := blockSize - cur.UsedBytes
			if avail == 0 {
				bins = append(bins, cur)
				cur = PackBinPlan{}
				avail = blockSize
			}
			take := rem
			if take > avail {
				take = avail
			}
			cur.Slices = append(cur.Slices, PackSlice{
				FragmentID:  it.ID,
				FragmentOff: pos,
				Length:      take,
				BlockOffset: cur.UsedBytes,
			})
			cur.UsedBytes += take
			pos += take
			rem -= take
		}
	}
	if cur.UsedBytes > 0 {
		bins = append(bins, cur)
	}
	return bins
}

func packHybridBins(items []PackFragmentSize, blockSize int) []PackBinPlan {
	// 1. Place large items (> blockSize/2) first (each opens one bin), then FFD all small items
	// (<= blockSize/2) into existing gaps or new bins so small files remain unsplit when possible.
	half := blockSize / 2
	var large, small []PackFragmentSize
	sizeMap := make(map[string]int, len(items))
	for _, it := range items {
		sizeMap[it.ID] = it.Size
		if it.Size > half {
			large = append(large, it)
		} else {
			small = append(small, it)
		}
	}
	sort.Slice(large, func(i, j int) bool {
		if large[i].Size != large[j].Size {
			return large[i].Size > large[j].Size
		}
		return large[i].ID < large[j].ID
	})
	sort.Slice(small, func(i, j int) bool {
		if small[i].Size != small[j].Size {
			return small[i].Size > small[j].Size
		}
		return small[i].ID < small[j].ID
	})

	bins := make([]PackBinPlan, 0, len(large)+1)
	for _, it := range large {
		bins = append(bins, PackBinPlan{
			UsedBytes: it.Size,
			Slices: []PackSlice{{
				FragmentID:  it.ID,
				FragmentOff: 0,
				Length:      it.Size,
				BlockOffset: 0,
			}},
		})
	}
	for _, it := range small {
		placed := false
		for bi := range bins {
			if bins[bi].UsedBytes+it.Size <= blockSize {
				bins[bi].Slices = append(bins[bi].Slices, PackSlice{
					FragmentID:  it.ID,
					FragmentOff: 0,
					Length:      it.Size,
					BlockOffset: bins[bi].UsedBytes,
				})
				bins[bi].UsedBytes += it.Size
				placed = true
				break
			}
		}
		if !placed {
			bins = append(bins, PackBinPlan{
				UsedBytes: it.Size,
				Slices: []PackSlice{{
					FragmentID:  it.ID,
					FragmentOff: 0,
					Length:      it.Size,
					BlockOffset: 0,
				}},
			})
		}
	}

	// 2. Consolidate sparse bins (< 75% utilized) across bin boundaries if it strictly reduces bin count.
	minDense := (blockSize * 3) / 4
	if minDense <= 0 {
		minDense = blockSize
	}
	var denseBins []PackBinPlan
	var underIDs []PackFragmentSize
	var underBins int
	var underSum int64
	for _, b := range bins {
		if b.UsedBytes >= minDense {
			denseBins = append(denseBins, b)
		} else {
			underBins++
			underSum += int64(b.UsedBytes)
			for _, sl := range b.Slices {
				underIDs = append(underIDs, PackFragmentSize{ID: sl.FragmentID, Size: sizeMap[sl.FragmentID]})
			}
		}
	}
	neededStreamBins := int((underSum + int64(blockSize) - 1) / int64(blockSize))
	if underBins >= 2 && neededStreamBins < underBins {
		consolidated := packStreamBins(underIDs, blockSize)
		denseBins = append(denseBins, consolidated...)
		return denseBins
	}
	return bins
}

// ResolveBatchKey resolves the effective symmetric block key from EncryptOptions once for a batch.
func ResolveBatchKey(opts EncryptOptions) (key []byte, generated bool, err error) {
	if _, _, err := normalizeEncryptOptionsMeta(opts); err != nil {
		return nil, false, err
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = "AES"
	}
	if len(opts.Key) > 0 {
		wrapping := len(opts.WrapPassword) > 0 || len(opts.WrapKEMPublicKey) > 0
		if method == "RSA" && (wrapping || opts.EmbedPlainKey) {
			if err := validateRSAWrapOrEmbedKey(opts.Key, wrapping); err != nil {
				return nil, false, err
			}
		}
		cp := make([]byte, len(opts.Key))
		copy(cp, opts.Key)
		return cp, false, nil
	}
	if len(opts.WrapPassword) > 0 || len(opts.WrapKEMPublicKey) > 0 {
		if method == "RSA" {
			return nil, false, errors.New("explicit RSA private key is required when wrapping RSA manifests")
		}
		rnd := make([]byte, 32)
		if _, err := rand.Read(rnd); err != nil {
			return nil, false, fmt.Errorf("generate random key: %w", err)
		}
		return rnd, true, nil
	}
	cp := make([]byte, len(DefaultKey))
	copy(cp, DefaultKey)
	return cp, false, nil
}

// BuildBatchKeyWrap computes the optional manifest Key or KeyWrap once for a resolved batch key.
func BuildBatchKeyWrap(key []byte, opts EncryptOptions) (embedKey string, kw *KeyWrap, err error) {
	method, _, err := normalizeEncryptOptionsMeta(opts)
	if err != nil {
		return "", nil, err
	}
	wrapping := len(opts.WrapPassword) > 0 || len(opts.WrapKEMPublicKey) > 0
	if method == "RSA" && (wrapping || opts.EmbedPlainKey) {
		if err := validateRSAWrapOrEmbedKey(key, wrapping); err != nil {
			return "", nil, err
		}
	}
	if len(opts.WrapKEMPublicKey) > 0 {
		kw, err := WrapKeyMLKEM(key, opts.WrapKEMPublicKey, opts.WrapKEM)
		if err != nil {
			return "", nil, fmt.Errorf("wrap key (ml-kem): %w", err)
		}
		return "", kw, nil
	}
	if len(opts.WrapPassword) > 0 {
		kw, err := WrapKey(key, opts.WrapPassword)
		if err != nil {
			return "", nil, fmt.Errorf("wrap key: %w", err)
		}
		return "", kw, nil
	}
	if opts.EmbedPlainKey {
		if !utf8.Valid(key) {
			return "", nil, errors.New("EmbedPlainKey requires a valid UTF-8 key")
		}
		return string(key), nil, nil
	}
	return "", nil, nil
}

func normalizeEncryptOptionsMeta(opts EncryptOptions) (method string, blockSize int, err error) {
	embedModes := 0
	if len(opts.WrapKEMPublicKey) > 0 {
		embedModes++
	}
	if len(opts.WrapPassword) > 0 {
		embedModes++
	}
	if opts.EmbedPlainKey {
		embedModes++
	}
	if embedModes > 1 {
		return "", 0, errors.New("EmbedPlainKey, WrapPassword, and WrapKEMPublicKey are mutually exclusive")
	}
	method = strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = "AES"
	}
	blockSize = opts.BlockSize
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	if blockSize > MaxBlockBytes {
		return "", 0, fmt.Errorf("block_size %d exceeds maximum %d", blockSize, MaxBlockBytes)
	}
	if err := ValidateMethodBlockSize(method, blockSize); err != nil {
		return "", 0, err
	}
	return method, blockSize, nil
}

// EncryptFullBlocks reads plaintext from src, encrypts and uploads every complete blockSize chunk,
// and returns the full-block entries plus the remaining final tail bytes (< blockSize).
func EncryptFullBlocks(ctx context.Context, src io.Reader, opts EncryptOptions, uploader BlockUploader) (fullEntries []BlockEntry, tail []byte, totalSize int64, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method, blockSize, err := normalizeEncryptOptionsMeta(opts)
	if err != nil {
		return nil, nil, 0, err
	}
	key := opts.Key
	if len(key) == 0 {
		key = DefaultKey
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 4
	} else if conc > 16 {
		conc = 16
	}
	batchCap := (32 << 20) / blockSize
	if batchCap > conc*2 {
		batchCap = conc * 2
	}
	if batchCap < 1 {
		batchCap = 1
	}

	buf := make([]byte, blockSize)
	seenUploaded := make(map[string]bool)
	eof := false

	for !eof {
		batch := make([]pendingBlock, 0, batchCap)
		for len(batch) < batchCap {
			if err := ctx.Err(); err != nil {
				return nil, nil, 0, err
			}
			n, rErr := io.ReadFull(src, buf)
			if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
				return nil, nil, 0, fmt.Errorf("read input: %w", rErr)
			}
			if n == 0 {
				eof = true
				break
			}
			if n < blockSize {
				tail = make([]byte, n)
				copy(tail, buf[:n])
				totalSize += int64(n)
				eof = true
				break
			}
			if len(fullEntries)+len(batch) >= MaxEntries {
				return nil, nil, 0, fmt.Errorf("block count exceeds maximum (%d)", MaxEntries)
			}
			chunk := make([]byte, blockSize)
			copy(chunk, buf)
			ct, hash, encErr := EncryptBlock(chunk, method, key, blockSize)
			if encErr != nil {
				return nil, nil, 0, fmt.Errorf("encrypt full block %d: %w", len(fullEntries)+len(batch), encErr)
			}
			batch = append(batch, pendingBlock{
				hash:     strings.ToUpper(hash),
				dataSize: blockSize,
				ct:       ct,
			})
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				eof = true
				break
			}
		}
		if len(batch) > 0 {
			if uploader != nil {
				if err := uploadBatch(ctx, uploader, batch, seenUploaded, conc); err != nil {
					return nil, nil, 0, err
				}
			}
			for _, b := range batch {
				fullEntries = append(fullEntries, BlockEntry{
					Hash:     b.hash,
					DataSize: b.dataSize,
					Offset:   0,
				})
				totalSize += int64(b.dataSize)
			}
		}
	}
	return fullEntries, tail, totalSize, nil
}

// PackFragments packs plaintext fragments into shared blockSize ciphertext blocks, deduplicates/uploads
// missing blocks concurrently, and returns the ordered BlockEntry placements per fragment ID.
func PackFragments(ctx context.Context, fragments []PackFragment, opts EncryptOptions, strategy string, uploader BlockUploader) (*PackBlocksResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method, blockSize, err := normalizeEncryptOptionsMeta(opts)
	if err != nil {
		return nil, err
	}
	key := opts.Key
	if len(key) == 0 {
		key = DefaultKey
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 4
	} else if conc > 16 {
		conc = 16
	}

	sizes := make([]PackFragmentSize, len(fragments))
	dataByID := make(map[string][]byte, len(fragments))
	for i, frag := range fragments {
		sizes[i] = PackFragmentSize{ID: frag.ID, Size: len(frag.Data)}
		dataByID[frag.ID] = frag.Data
	}

	plan, err := PlanFragmentPacking(sizes, blockSize, strategy)
	if err != nil {
		return nil, err
	}

	placements := make(map[string][]BlockEntry, len(fragments))
	if len(plan.Bins) == 0 {
		for _, frag := range fragments {
			placements[frag.ID] = nil
		}
		return &PackBlocksResult{
			Plan:       plan,
			Placements: placements,
		}, nil
	}

	binHashes := make([]string, len(plan.Bins))
	batchCap := (32 << 20) / blockSize
	if batchCap > conc*2 {
		batchCap = conc * 2
	}
	if batchCap < 1 {
		batchCap = 1
	}
	seenUploaded := make(map[string]bool)

	for startBin := 0; startBin < len(plan.Bins); startBin += batchCap {
		endBin := startBin + batchCap
		if endBin > len(plan.Bins) {
			endBin = len(plan.Bins)
		}
		batch := make([]pendingBlock, 0, endBin-startBin)
		for bi := startBin; bi < endBin; bi++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			bin := plan.Bins[bi]
			plainBuf := make([]byte, bin.UsedBytes)
			for _, sl := range bin.Slices {
				src := dataByID[sl.FragmentID]
				copy(plainBuf[sl.BlockOffset:sl.BlockOffset+sl.Length], src[sl.FragmentOff:sl.FragmentOff+sl.Length])
			}
			ct, hash, encErr := EncryptBlock(plainBuf, method, key, blockSize)
			if encErr != nil {
				return nil, fmt.Errorf("encrypt packed bin %d: %w", bi, encErr)
			}
			normHash := strings.ToUpper(hash)
			binHashes[bi] = normHash
			batch = append(batch, pendingBlock{
				hash:     normHash,
				dataSize: bin.UsedBytes,
				ct:       ct,
			})
		}
		if uploader != nil {
			if err := uploadBatch(ctx, uploader, batch, seenUploaded, conc); err != nil {
				return nil, err
			}
		}
	}

	for id, sls := range plan.ByFragment {
		if len(sls) == 0 {
			placements[id] = nil
			continue
		}
		entries := make([]BlockEntry, len(sls))
		for i, sl := range sls {
			entries[i] = BlockEntry{
				Hash:     binHashes[sl.BinIndex],
				DataSize: sl.Length,
				Offset:   sl.BlockOffset,
			}
		}
		placements[id] = entries
	}

	return &PackBlocksResult{
		Plan:            plan,
		Placements:      placements,
		PackBlockHashes: binHashes,
		PackBlocks:      len(binHashes),
		TotalData:       plan.TotalData,
		WastedBytes:     plan.WastedBytes,
	}, nil
}

// EncryptZeroSentinel creates or reuses a zero-byte sentinel entry. If reusableHash is non-empty,
// it produces ["<HASH>,0"] without uploading a new block; otherwise it creates/uploads a 0-byte sentinel block.
func EncryptZeroSentinel(ctx context.Context, opts EncryptOptions, reusableHash string, uploader BlockUploader) (BlockEntry, error) {
	if strings.TrimSpace(reusableHash) != "" {
		norm := strings.ToUpper(strings.TrimSpace(reusableHash))
		if err := ValidateHash(norm); err != nil {
			return BlockEntry{}, err
		}
		return BlockEntry{Hash: norm, DataSize: 0, Offset: 0}, nil
	}
	method, blockSize, err := normalizeEncryptOptionsMeta(opts)
	if err != nil {
		return BlockEntry{}, err
	}
	key := opts.Key
	if len(key) == 0 {
		key = DefaultKey
	}
	zeroPad := make([]byte, 1)
	if _, err := rand.Read(zeroPad); err != nil {
		return BlockEntry{}, fmt.Errorf("generate zero-byte sentinel: %w", err)
	}
	ct, hash, err := EncryptBlock(zeroPad, method, key, blockSize)
	if err != nil {
		return BlockEntry{}, err
	}
	hash = strings.ToUpper(hash)
	if uploader != nil {
		exists := false
		if owned, chkErr := uploader.CheckBlocks(ctx, []string{hash}); chkErr == nil && owned[hash] {
			exists = true
		}
		if !exists {
			gotHash, err := uploader.UploadBlock(ctx, ct)
			if err != nil {
				return BlockEntry{}, fmt.Errorf("upload zero-byte sentinel: %w", err)
			}
			if gotHash != "" && !strings.EqualFold(gotHash, hash) {
				return BlockEntry{}, fmt.Errorf("uploader returned mismatched hash %s != %s", gotHash, hash)
			}
		}
	}
	return BlockEntry{Hash: hash, DataSize: 0, Offset: 0}, nil
}

// BuildManifest validates, constructs, and marshals a Manifest from assembled entries.
func BuildManifest(entries []BlockEntry, blockSize int, method string, totalSize int64, embedKey string, kw *KeyWrap) (*Manifest, []byte, error) {
	if method == "" {
		method = "AES"
	}
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	m := &Manifest{
		BlockList: append([]BlockEntry(nil), entries...),
		BlockSize: blockSize,
		Method:    strings.ToUpper(strings.TrimSpace(method)),
		Size:      totalSize,
		Key:       embedKey,
		KeyWrap:   kw,
	}
	raw, err := m.Marshal()
	if err != nil {
		return nil, nil, err
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		return nil, nil, err
	}
	return parsed, raw, nil
}
