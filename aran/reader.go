package aran

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// BlockFetcher retrieves raw ciphertext blocks by uppercase SHA-1 hash.
type BlockFetcher interface {
	FetchBlock(ctx context.Context, hash string) ([]byte, error)
}

// Reader provides random-access, HTTP Range-friendly decrypted streaming over a Manifest.
// Implements io.Reader, io.Seeker, io.ReaderAt, and io.Closer.
type Reader struct {
	ctx           context.Context
	manifest      *Manifest
	key           []byte
	fetcher       BlockFetcher
	prefetchAhead int

	posMu sync.Mutex
	pos   int64

	mu       sync.Mutex
	cache    map[string][]byte
	order    []string
	maxItems int
	inflight map[string]*inflightBlock
}

type inflightBlock struct {
	done chan struct{}
	data []byte
	err  error
}

// NewReader creates a streaming decrypted reader over manifest using an already-resolved key.
// Callers working with manifests that embed keys or key_wrap should resolve the key first
// with ResolveKey (or use NewReaderWithPassword). If key is empty, DefaultKey is used.
func NewReader(ctx context.Context, manifest *Manifest, key []byte, fetcher BlockFetcher, prefetchAhead int) *Reader {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(key) == 0 {
		key = DefaultKey
	}
	if prefetchAhead < 0 {
		prefetchAhead = 0
	}
	maxItems := 8
	if want := 2*prefetchAhead + 2; want > maxItems {
		maxItems = want
	}
	return &Reader{
		ctx:           ctx,
		manifest:      manifest,
		key:           key,
		fetcher:       fetcher,
		prefetchAhead: prefetchAhead,
		cache:         make(map[string][]byte),
		maxItems:      maxItems,
		inflight:      make(map[string]*inflightBlock),
	}
}

// NewReaderWithPassword resolves the decryption key via ResolveKey and returns a Reader.
func NewReaderWithPassword(ctx context.Context, manifest *Manifest, explicitKey, password []byte, fetcher BlockFetcher, prefetchAhead int) (*Reader, error) {
	key, err := ResolveKey(explicitKey, manifest, password)
	if err != nil {
		return nil, err
	}
	return NewReader(ctx, manifest, key, fetcher, prefetchAhead), nil
}

func (r *Reader) Size() int64 { return r.manifest.Size }

func (r *Reader) Close() error {
	r.mu.Lock()
	r.cache = nil
	r.order = nil
	r.mu.Unlock()
	return nil
}

func (r *Reader) Seek(offset int64, whence int) (int64, error) {
	r.posMu.Lock()
	defer r.posMu.Unlock()
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = r.pos + offset
	case io.SeekEnd:
		target = r.manifest.Size + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if target < 0 {
		return 0, errors.New("negative seek position")
	}
	r.pos = target
	return r.pos, nil
}

func (r *Reader) Read(p []byte) (int, error) {
	r.posMu.Lock()
	off := r.pos
	r.posMu.Unlock()

	n, err := r.ReadAt(p, off)

	r.posMu.Lock()
	r.pos += int64(n)
	r.posMu.Unlock()
	return n, err
}

func (r *Reader) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, errors.New("negative offset")
	}
	if offset >= r.manifest.Size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	remaining := int64(len(p))
	if offset+remaining > r.manifest.Size {
		remaining = r.manifest.Size - offset
	}

	startBlock, _ := r.manifest.LocateOffset(offset)

	written := 0
	for i := startBlock; i < len(r.manifest.BlockList) && int64(written) < remaining; i++ {
		entry := r.manifest.BlockList[i]
		plain, err := r.getDecryptedBlock(r.ctx, i, entry)
		if err != nil {
			if written > 0 {
				return written, err
			}
			return 0, fmt.Errorf("block %d (%s): %w", i, entry.Hash, err)
		}

		// Trigger async prefetch of next blocks for smooth streaming
		if r.prefetchAhead > 0 {
			r.schedulePrefetch(i)
		}

		entryOff := int64(entry.Offset)
		entryLen := int64(entry.DataSize)
		if entryOff < 0 || entryLen < 0 || entryOff+entryLen > int64(len(plain)) {
			err := fmt.Errorf("block %d (%s): decrypted frame length %d smaller than extent %d@%d", i, entry.Hash, len(plain), entry.DataSize, entry.Offset)
			if written > 0 {
				return written, err
			}
			return 0, err
		}

		blockStart := r.manifest.BlockStart(i)
		segStart := offset + int64(written) - blockStart
		if segStart < 0 {
			segStart = 0
		}
		if segStart >= entryLen {
			continue
		}
		need := remaining - int64(written)
		segEnd := segStart + need
		if segEnd > entryLen {
			segEnd = entryLen
		}
		n := copy(p[written:], plain[entryOff+segStart:entryOff+segEnd])
		written += n
	}

	if int64(written) < remaining {
		return written, io.ErrUnexpectedEOF
	}
	if written < len(p) && offset+int64(written) >= r.manifest.Size {
		return written, io.EOF
	}
	return written, nil
}

func (r *Reader) schedulePrefetch(currentIdx int) {
	for step := 1; step <= r.prefetchAhead; step++ {
		nextIdx := currentIdx + step
		if nextIdx >= len(r.manifest.BlockList) {
			break
		}
		entry := r.manifest.BlockList[nextIdx]
		hash := strings.ToUpper(entry.Hash)
		r.mu.Lock()
		_, cached := r.cache[hash]
		_, flying := r.inflight[hash]
		r.mu.Unlock()
		if cached || flying {
			continue
		}
		go func(idx int, e BlockEntry) {
			_, _ = r.getDecryptedBlock(r.ctx, idx, e)
		}(nextIdx, entry)
	}
}

func (r *Reader) getDecryptedBlock(ctx context.Context, _ int, entry BlockEntry) ([]byte, error) {
	hash := strings.ToUpper(entry.Hash)
	if err := ValidateHash(hash); err != nil {
		return nil, err
	}

	r.mu.Lock()
	if r.cache != nil {
		if data, ok := r.cache[hash]; ok {
			r.promoteLocked(hash)
			r.mu.Unlock()
			return data, nil
		}
	}
	if call, ok := r.inflight[hash]; ok {
		r.mu.Unlock()
		select {
		case <-call.done:
			return call.data, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &inflightBlock{done: make(chan struct{})}
	r.inflight[hash] = call
	r.mu.Unlock()

	ciphertext, err := r.fetcher.FetchBlock(ctx, hash)
	var plain []byte
	if err == nil {
		if BlockHash(ciphertext) != hash {
			err = fmt.Errorf("%s: %w", hash, ErrBlockIntegrity)
		} else {
			// Cache the full decrypted block frame (fileBlockSize=0) so deduplicated manifests
			// reusing the same ciphertext hash with different data_size values never read a truncated cache entry.
			plain, err = DecryptBlockWithBlockSize(ciphertext, r.manifest.Method, r.key, r.manifest.BlockSize, 0)
		}
	}

	r.mu.Lock()
	if err == nil && r.cache != nil {
		r.cache[hash] = plain
		r.promoteLocked(hash)
		for len(r.order) > r.maxItems {
			evict := r.order[len(r.order)-1]
			r.order = r.order[:len(r.order)-1]
			delete(r.cache, evict)
		}
	}
	call.data, call.err = plain, err
	delete(r.inflight, hash)
	close(call.done)
	r.mu.Unlock()

	return plain, err
}

func (r *Reader) promoteLocked(hash string) {
	for i, h := range r.order {
		if h == hash {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	r.order = append([]string{hash}, r.order...)
}
