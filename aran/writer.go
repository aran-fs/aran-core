package aran

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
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
}

// EncryptStream reads plaintext from src, splits into block_size chunks, encrypts each chunk,
// deduplicates against uploader (if provided), uploads missing blocks, and returns the Manifest + canonical JSON.
func EncryptStream(ctx context.Context, src io.Reader, opts EncryptOptions, uploader BlockUploader) (*Manifest, []byte, error) {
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
			rnd := make([]byte, 32)
			if _, err := rand.Read(rnd); err != nil {
				return nil, nil, fmt.Errorf("generate random key: %w", err)
			}
			key = rnd
		} else {
			key = DefaultKey
		}
	}

	buf := make([]byte, blockSize)
	var entries []BlockEntry
	var totalSize int64

	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		n, err := io.ReadFull(src, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, nil, fmt.Errorf("read input: %w", err)
		}
		if n == 0 {
			break
		}
		chunk := make([]byte, n)
		copy(chunk, buf[:n])

		ct, hash, encErr := EncryptBlock(chunk, method, key, blockSize)
		if encErr != nil {
			return nil, nil, fmt.Errorf("encrypt block %d: %w", len(entries), encErr)
		}

		if uploader != nil {
			exists := false
			if owned, chkErr := uploader.CheckBlocks(ctx, []string{hash}); chkErr == nil && owned[hash] {
				exists = true
			}
			if !exists {
				gotHash, upErr := uploader.UploadBlock(ctx, ct)
				if upErr != nil {
					return nil, nil, fmt.Errorf("upload block %s: %w", hash, upErr)
				}
				if gotHash != "" && !strings.EqualFold(gotHash, hash) {
					return nil, nil, fmt.Errorf("uploader returned mismatched hash %s != %s", gotHash, hash)
				}
			}
		}

		entries = append(entries, BlockEntry{
			Hash:     hash,
			DataSize: n,
		})
		totalSize += int64(n)

		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
	}

	if len(entries) == 0 {
		// ARAN-FORMAT.md §6: empty block_list is invalid for readers;
		// for 0-byte files created via WebDAV, store a single 0-dataSize padded block so WebDAV touch/create works cleanly.
		zeroPad := make([]byte, 1)
		ct, hash, err := EncryptBlock(zeroPad, method, key, blockSize)
		if err != nil {
			return nil, nil, err
		}
		if uploader != nil {
			if _, err := uploader.UploadBlock(ctx, ct); err != nil {
				return nil, nil, fmt.Errorf("upload empty sentinel block: %w", err)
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
		m.Key = string(key)
	}

	raw, err := m.Marshal()
	if err != nil {
		return nil, nil, err
	}
	return m, raw, nil
}
