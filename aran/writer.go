package aran

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode/utf8"
)

// BlockUploader uploads encrypted ciphertext blocks to a backing BlockServer / pool.
type BlockUploader interface {
	CheckBlocks(ctx context.Context, hashes []string) (owned map[string]bool, err error)
	UploadBlock(ctx context.Context, ciphertext []byte) (hash string, err error)
}

// EncryptOptions controls how EncryptStream creates a .Aran manifest and blocks.
type EncryptOptions struct {
	Method           string
	BlockSize        int
	Key              []byte
	EmbedPlainKey    bool
	WrapPassword     []byte // if non-empty, wraps Key in manifest.key_wrap (PBKDF2-SHA256)
	WrapKEMPublicKey []byte // if non-empty, wraps Key in manifest.key_wrap (FIPS 203 ML-KEM)
	WrapKEM          string // "ml-kem-768" (default) or "ml-kem-1024"
	Concurrency      int    // concurrent block uploads per batch (default 4, max 16)
}

type pendingBlock struct {
	hash     string
	dataSize int
	ct       []byte
}

// EncryptStream reads plaintext from src, splits into block_size chunks, encrypts each chunk,
// deduplicates against uploader in batches (if provided), uploads missing blocks concurrently,
// and returns the Manifest + canonical JSON.
func EncryptStream(ctx context.Context, src io.Reader, opts EncryptOptions, uploader BlockUploader) (*Manifest, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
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
		return nil, nil, errors.New("EmbedPlainKey, WrapPassword, and WrapKEMPublicKey are mutually exclusive")
	}

	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = "AES"
	}
	blockSize := opts.BlockSize
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	if blockSize > MaxBlockBytes {
		return nil, nil, fmt.Errorf("block_size %d exceeds maximum %d", blockSize, MaxBlockBytes)
	}
	key := opts.Key
	if len(key) == 0 {
		if len(opts.WrapPassword) > 0 || len(opts.WrapKEMPublicKey) > 0 {
			if method == "RSA" {
				return nil, nil, errors.New("explicit RSA private key is required when wrapping RSA manifests")
			}
			rnd := make([]byte, 32)
			if _, err := rand.Read(rnd); err != nil {
				return nil, nil, fmt.Errorf("generate random key: %w", err)
			}
			key = rnd
		} else {
			key = DefaultKey
		}
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	} else if concurrency > 16 {
		concurrency = 16
	}
	batchCap := (32 << 20) / blockSize
	if batchCap > concurrency*2 {
		batchCap = concurrency * 2
	}
	if batchCap < 1 {
		batchCap = 1
	}

	buf := make([]byte, blockSize)
	var entries []BlockEntry
	var totalSize int64
	seenUploaded := make(map[string]bool)
	eof := false

	for !eof {
		batch := make([]pendingBlock, 0, batchCap)
		for len(batch) < batchCap {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			n, err := io.ReadFull(src, buf)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, nil, fmt.Errorf("read input: %w", err)
			}
			if n == 0 {
				eof = true
				break
			}
			if len(entries)+len(batch) >= MaxEntries {
				return nil, nil, fmt.Errorf("block count exceeds maximum (%d)", MaxEntries)
			}
			srcChunk := buf[:n]
			if method == "NONE" && n == blockSize {
				// EncryptBlock("NONE") returns the full-block slice directly without copying;
				// clone it so subsequent io.ReadFull calls cannot overwrite batch/uploader slices.
				srcChunk = make([]byte, n)
				copy(srcChunk, buf[:n])
			}

			ct, hash, encErr := EncryptBlock(srcChunk, method, key, blockSize)
			if encErr != nil {
				return nil, nil, fmt.Errorf("encrypt block %d: %w", len(entries)+len(batch), encErr)
			}
			batch = append(batch, pendingBlock{
				hash:     strings.ToUpper(hash),
				dataSize: n,
				ct:       ct,
			})
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				eof = true
				break
			}
		}

		if len(batch) == 0 {
			break
		}

		if uploader != nil {
			if err := uploadBatch(ctx, uploader, batch, seenUploaded, concurrency); err != nil {
				return nil, nil, err
			}
		}

		for _, b := range batch {
			entries = append(entries, BlockEntry{
				Hash:     b.hash,
				DataSize: b.dataSize,
			})
			totalSize += int64(b.dataSize)
		}
	}

	if len(entries) == 0 {
		// ARAN-FORMAT.md §6: empty block_list is invalid for readers;
		// for 0-byte files created via WebDAV, store a single 0-dataSize padded block so WebDAV touch/create works cleanly.
		zeroPad := make([]byte, 1)
		if _, err := rand.Read(zeroPad); err != nil {
			return nil, nil, fmt.Errorf("generate zero-byte sentinel: %w", err)
		}
		ct, hash, err := EncryptBlock(zeroPad, method, key, blockSize)
		if err != nil {
			return nil, nil, err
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
					return nil, nil, fmt.Errorf("upload empty sentinel block: %w", err)
				}
				if gotHash != "" && !strings.EqualFold(gotHash, hash) {
					return nil, nil, fmt.Errorf("uploader returned mismatched hash %s != %s", gotHash, hash)
				}
			}
		}
		entries = append(entries, BlockEntry{Hash: hash, DataSize: 0})
		totalSize = 0
	}

	m := &Manifest{
		BlockList: entries,
		BlockSize: blockSize,
		Method:    method,
		Size:      totalSize,
	}
	if len(opts.WrapKEMPublicKey) > 0 {
		kw, err := WrapKeyMLKEM(key, opts.WrapKEMPublicKey, opts.WrapKEM)
		if err != nil {
			return nil, nil, fmt.Errorf("wrap key (ml-kem): %w", err)
		}
		m.KeyWrap = kw
	} else if len(opts.WrapPassword) > 0 {
		kw, err := WrapKey(key, opts.WrapPassword)
		if err != nil {
			return nil, nil, fmt.Errorf("wrap key: %w", err)
		}
		m.KeyWrap = kw
	} else if opts.EmbedPlainKey {
		if !utf8.Valid(key) {
			return nil, nil, errors.New("EmbedPlainKey requires a valid UTF-8 key")
		}
		m.Key = string(key)
	}

	raw, err := m.Marshal()
	if err != nil {
		return nil, nil, err
	}
	return m, raw, nil
}

func uploadBatch(ctx context.Context, uploader BlockUploader, batch []pendingBlock, seenUploaded map[string]bool, concurrency int) error {
	toCheck := make([]string, 0, len(batch))
	uniqueCT := make(map[string][]byte, len(batch))
	for _, b := range batch {
		if seenUploaded[b.hash] {
			continue
		}
		if _, dup := uniqueCT[b.hash]; !dup {
			uniqueCT[b.hash] = b.ct
			toCheck = append(toCheck, b.hash)
		}
	}
	if len(toCheck) == 0 {
		return nil
	}

	var owned map[string]bool
	if checked, err := uploader.CheckBlocks(ctx, toCheck); err == nil {
		owned = checked
	}

	var missing []pendingBlock
	for _, h := range toCheck {
		if owned != nil && (owned[h] || owned[strings.ToLower(h)]) {
			seenUploaded[h] = true
			continue
		}
		missing = append(missing, pendingBlock{hash: h, ct: uniqueCT[h]})
	}
	if len(missing) == 0 {
		return nil
	}

	workers := concurrency
	if workers > len(missing) {
		workers = len(missing)
	}
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error

	for _, item := range missing {
		select {
		case <-subCtx.Done():
			errMu.Lock()
			if firstErr == nil {
				firstErr = subCtx.Err()
			}
			errMu.Unlock()
			goto waitDone
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(b pendingBlock) {
			defer wg.Done()
			defer func() { <-sem }()

			if err := subCtx.Err(); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			gotHash, upErr := uploader.UploadBlock(subCtx, b.ct)
			if upErr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("upload block %s: %w", b.hash, upErr)
					cancel()
				}
				errMu.Unlock()
				return
			}
			if gotHash != "" && !strings.EqualFold(gotHash, b.hash) {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("uploader returned mismatched hash %s != %s", gotHash, b.hash)
					cancel()
				}
				errMu.Unlock()
				return
			}
		}(item)
	}

waitDone:
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	for _, item := range missing {
		seenUploaded[item.hash] = true
	}
	return nil
}
