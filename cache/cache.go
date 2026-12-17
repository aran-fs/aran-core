package cache

import (
	"bytes"
	"container/list"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aran-fs/aran-core/aran"
)

// CacheStats reports live memory & disk LRU block cache telemetry.
type CacheStats struct {
	MemBytes              int64   `json:"mem_bytes"`
	MemMaxBytes           int64   `json:"mem_max_bytes"`
	MemItems              int     `json:"mem_items"`
	MemHits               int64   `json:"mem_hits"`
	MemMisses             int64   `json:"mem_misses"`
	DiskDir               string  `json:"disk_dir"`
	DiskBytes             int64   `json:"disk_bytes"`
	DiskMaxBytes          int64   `json:"disk_max_bytes"`
	DiskMaxPercent        float64 `json:"disk_max_percent,omitempty"`
	DiskVolumeTotalBytes  int64   `json:"disk_volume_total_bytes,omitempty"`
	DiskVolumeUsedBytes   int64   `json:"disk_volume_used_bytes,omitempty"`
	DiskVolumeUsedPercent float64 `json:"disk_volume_used_percent,omitempty"`
	DiskHits              int64   `json:"disk_hits"`
	DiskMisses            int64   `json:"disk_misses"`
	HitRate               float64 `json:"hit_rate"`
}

type memEntry struct {
	hash string
	data []byte
}

// TieredCache is a thread-safe Memory LRU + optional Disk LRU cache for immutable
// content-addressed SHA-1 ciphertext blocks.
type TieredCache struct {
	mu           sync.Mutex
	memMaxBytes  int64
	memCurBytes  int64
	memItems     map[string]*list.Element
	memLRU       *list.List

	diskDir        string
	diskMaxBytes   int64
	diskMaxPercent float64
	diskMu         sync.Mutex
	evictAccum     int64
	evictRunning   atomic.Bool
	volumeUsageFn  func(string) (VolumeUsage, error)

	memHits    atomic.Int64
	memMisses  atomic.Int64
	diskHits   atomic.Int64
	diskMisses atomic.Int64
}

func NewTieredCache(memMaxBytes int64, diskDir string, diskMaxBytes int64) *TieredCache {
	if diskDir != "" {
		_ = os.MkdirAll(diskDir, 0o755)
	}
	return &TieredCache{
		memMaxBytes:   memMaxBytes,
		memItems:      make(map[string]*list.Element),
		memLRU:        list.New(),
		diskDir:       diskDir,
		diskMaxBytes:  diskMaxBytes,
		volumeUsageFn: DiskVolumeUsage,
	}
}

func (c *TieredCache) Get(hash string) ([]byte, bool) {
	hash = strings.ToUpper(strings.TrimSpace(hash))
	if aran.ValidateHash(hash) != nil {
		return nil, false
	}

	// 1. Memory LRU
	if c.getMemMax() > 0 {
		c.mu.Lock()
		var src []byte
		if el, ok := c.memItems[hash]; ok {
			c.memLRU.MoveToFront(el)
			src = el.Value.(*memEntry).data
		}
		c.mu.Unlock()
		if src != nil {
			data := make([]byte, len(src))
			copy(data, src)
			c.memHits.Add(1)
			return data, true
		}
		c.memMisses.Add(1)
	}

	// 2. Disk LRU
	if c.isDiskEnabled() {
		p := filepath.Join(c.diskDir, hash)
		if raw, err := os.ReadFile(p); err == nil {
			if aran.BlockHash(raw) == hash {
				now := time.Now()
				_ = os.Chtimes(p, now, now)
				c.diskHits.Add(1)
				c.putMem(hash, raw)
				return raw, true
			}
			// ARAN-FORMAT.md §3: treat local mismatch as a miss; never unlink based on stale
			// read results because a concurrent writer may already have repaired the path.
		}
		c.diskMisses.Add(1)
	}
	return nil, false
}

func (c *TieredCache) Put(hash string, data []byte) {
	hash = strings.ToUpper(strings.TrimSpace(hash))
	if aran.ValidateHash(hash) != nil {
		return
	}
	if aran.BlockHash(data) != hash {
		return
	}
	c.putMem(hash, data)
	c.putDisk(hash, data)
}

func (c *TieredCache) putMem(hash string, data []byte) {
	c.mu.Lock()
	if c.memMaxBytes <= 0 || int64(len(data)) > c.memMaxBytes {
		c.mu.Unlock()
		return
	}
	if el, ok := c.memItems[hash]; ok {
		c.memLRU.MoveToFront(el)
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	cp := make([]byte, len(data))
	copy(cp, data)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.memMaxBytes <= 0 || int64(len(cp)) > c.memMaxBytes {
		return
	}
	if el, ok := c.memItems[hash]; ok {
		c.memLRU.MoveToFront(el)
		return
	}
	el := c.memLRU.PushFront(&memEntry{hash: hash, data: cp})
	c.memItems[hash] = el
	c.memCurBytes += int64(len(cp))
	c.evictMemLocked()
}

func (c *TieredCache) evictMemLocked() {
	for c.memCurBytes > c.memMaxBytes && c.memLRU.Len() > 0 {
		back := c.memLRU.Back()
		ent := back.Value.(*memEntry)
		c.memLRU.Remove(back)
		delete(c.memItems, ent.hash)
		c.memCurBytes -= int64(len(ent.data))
	}
}

func (c *TieredCache) putDisk(hash string, data []byte) {
	if !c.isDiskEnabled() {
		return
	}
	dest := filepath.Join(c.diskDir, hash)
	if fi, err := os.Stat(dest); err == nil && fi.Mode().IsRegular() && fi.Size() == int64(len(data)) {
		if existing, rerr := os.ReadFile(dest); rerr == nil && bytes.Equal(existing, data) {
			return
		}
	}

	c.diskMu.Lock()
	pct := c.diskMaxPercent
	limit := c.diskMaxBytes
	c.diskMu.Unlock()

	nearWatermark := false
	if pct > 0 {
		if usage, err := c.getVolumeUsage(); err == nil && usage.TotalBytes > 0 {
			targetUsed := int64(float64(usage.TotalBytes) * pct / 100.0)
			if usage.UsedBytes+int64(len(data)) > targetUsed {
				nearWatermark = true
				// If the disk is already over watermark and has no cached blocks left to evict
				// (meaning other files own the disk), skip writing to avoid filling the volume.
				if usage.UsedBytes >= targetUsed && !c.hasAnyDiskBlock() {
					return
				}
			}
		}
	}

	tmp, err := os.CreateTemp(c.diskDir, hash+".*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmpPath, dest)
	}
	if werr != nil {
		_ = os.Remove(tmpPath)
		return
	}

	c.diskMu.Lock()
	c.evictAccum += int64(len(data))
	var shouldEvict bool
	if pct > 0 {
		if nearWatermark || c.evictAccum >= 16<<20 {
			c.evictAccum = 0
			shouldEvict = true
		}
	} else {
		threshold := limit / 8
		if threshold < 1<<20 {
			threshold = 1 << 20
		}
		if limit > 0 && c.evictAccum >= threshold {
			c.evictAccum = 0
			shouldEvict = true
		}
	}
	c.diskMu.Unlock()

	if shouldEvict {
		go c.EnforceDiskLimits()
	}
}

func (c *TieredCache) getVolumeUsage() (VolumeUsage, error) {
	fn := c.volumeUsageFn
	if fn == nil {
		fn = DiskVolumeUsage
	}
	return fn(c.diskDir)
}

func (c *TieredCache) isDiskEnabled() bool {
	if c.diskDir == "" {
		return false
	}
	c.diskMu.Lock()
	ok := c.diskMaxBytes > 0 || c.diskMaxPercent > 0
	c.diskMu.Unlock()
	return ok
}

func (c *TieredCache) hasAnyDiskBlock() bool {
	entries, err := os.ReadDir(c.diskDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Type().IsRegular() && aran.ValidateHash(e.Name()) == nil {
			return true
		}
	}
	return false
}

// EnforceDiskLimits enforces either the dynamic volume percentage watermark or
// the fixed byte cap using LRU (oldest ModTime first). Safe for periodic calls.
func (c *TieredCache) EnforceDiskLimits() {
	if c.diskDir == "" {
		return
	}
	if !c.evictRunning.CompareAndSwap(false, true) {
		return
	}
	defer c.evictRunning.Store(false)

	c.diskMu.Lock()
	pct := c.diskMaxPercent
	maxBytes := c.diskMaxBytes
	c.diskMu.Unlock()

	if pct > 0 {
		c.evictDiskByPercent(pct)
		return
	}
	if maxBytes > 0 {
		c.evictDisk(maxBytes)
	}
}

func (c *TieredCache) evictDiskByPercent(maxPercent float64) {
	if c.diskDir == "" || maxPercent <= 0 {
		return
	}
	usage, err := c.getVolumeUsage()
	if err != nil || usage.TotalBytes <= 0 {
		return
	}
	targetUsed := int64(float64(usage.TotalBytes) * maxPercent / 100.0)
	if usage.UsedBytes <= targetUsed {
		return
	}
	toFree := usage.UsedBytes - targetUsed
	entries, err := os.ReadDir(c.diskDir)
	if err != nil {
		return
	}
	type diskFile struct {
		name string
		size int64
		mod  time.Time
	}
	var files []diskFile
	for _, e := range entries {
		if !e.Type().IsRegular() || aran.ValidateHash(e.Name()) != nil {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, diskFile{name: e.Name(), size: fi.Size(), mod: fi.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
	var freed int64
	for _, f := range files {
		if freed >= toFree {
			break
		}
		if err := os.Remove(filepath.Join(c.diskDir, f.name)); err == nil {
			freed += f.size
		}
	}
}

func (c *TieredCache) evictDisk(maxBytes int64) {
	if c.diskDir == "" || maxBytes <= 0 {
		return
	}
	entries, err := os.ReadDir(c.diskDir)
	if err != nil {
		return
	}
	type diskFile struct {
		name string
		size int64
		mod  time.Time
	}
	var total int64
	var files []diskFile
	for _, e := range entries {
		if !e.Type().IsRegular() || aran.ValidateHash(e.Name()) != nil {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		total += fi.Size()
		files = append(files, diskFile{name: e.Name(), size: fi.Size(), mod: fi.ModTime()})
	}
	if total <= maxBytes {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.Before(files[j].mod) })
	for _, f := range files {
		if total <= maxBytes {
			break
		}
		if err := os.Remove(filepath.Join(c.diskDir, f.name)); err == nil {
			total -= f.size
		}
	}
}

func (c *TieredCache) getMemMax() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.memMaxBytes
}

func (c *TieredCache) getDiskMax() int64 {
	c.diskMu.Lock()
	defer c.diskMu.Unlock()
	return c.diskMaxBytes
}

// SetLimits hot-updates memory and/or fixed disk LRU limits (negative values keep current limit).
func (c *TieredCache) SetLimits(memMaxBytes, diskMaxBytes int64) {
	if memMaxBytes >= 0 {
		c.mu.Lock()
		c.memMaxBytes = memMaxBytes
		c.evictMemLocked()
		c.mu.Unlock()
	}
	if diskMaxBytes >= 0 {
		c.diskMu.Lock()
		c.diskMaxBytes = diskMaxBytes
		c.diskMaxPercent = 0
		c.diskMu.Unlock()
		if c.diskDir != "" && diskMaxBytes > 0 {
			go c.EnforceDiskLimits()
		}
	}
}

// SetDiskLimit hot-updates the disk cache policy to either a dynamic volume
// percentage watermark (when maxPercent > 0) or a fixed byte cap (when maxPercent == 0).
func (c *TieredCache) SetDiskLimit(maxBytes int64, maxPercent float64) {
	c.diskMu.Lock()
	if maxPercent > 0 {
		c.diskMaxPercent = maxPercent
		c.diskMaxBytes = 0
	} else {
		c.diskMaxPercent = 0
		if maxBytes >= 0 {
			c.diskMaxBytes = maxBytes
		}
	}
	c.diskMu.Unlock()
	if c.isDiskEnabled() {
		go c.EnforceDiskLimits()
	}
}

// Purge clears "mem", "disk", or "all".
func (c *TieredCache) Purge(target string) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" || t == "all" || t == "mem" {
		c.mu.Lock()
		c.memItems = make(map[string]*list.Element)
		c.memLRU.Init()
		c.memCurBytes = 0
		c.mu.Unlock()
	}
	if (t == "" || t == "all" || t == "disk") && c.diskDir != "" {
		if entries, err := os.ReadDir(c.diskDir); err == nil {
			for _, e := range entries {
				if e.Type().IsRegular() && aran.ValidateHash(e.Name()) == nil {
					_ = os.Remove(filepath.Join(c.diskDir, e.Name()))
				}
			}
		}
	}
}

func (c *TieredCache) Stats() CacheStats {
	c.mu.Lock()
	memCur := c.memCurBytes
	memMax := c.memMaxBytes
	memCount := len(c.memItems)
	c.mu.Unlock()

	c.diskMu.Lock()
	diskMax := c.diskMaxBytes
	diskMaxPct := c.diskMaxPercent
	c.diskMu.Unlock()

	var diskBytes int64
	var volTotal, volUsed int64
	var volUsedPct float64
	if c.diskDir != "" {
		if entries, err := os.ReadDir(c.diskDir); err == nil {
			for _, e := range entries {
				if e.Type().IsRegular() && aran.ValidateHash(e.Name()) == nil {
					if fi, err := e.Info(); err == nil {
						diskBytes += fi.Size()
					}
				}
			}
		}
		if usage, err := c.getVolumeUsage(); err == nil && usage.TotalBytes > 0 {
			volTotal = usage.TotalBytes
			volUsed = usage.UsedBytes
			volUsedPct = usage.UsedPercent
			if diskMaxPct > 0 {
				targetUsed := int64(float64(usage.TotalBytes) * diskMaxPct / 100.0)
				effective := diskBytes + (targetUsed - usage.UsedBytes)
				if effective < 0 {
					effective = 0
				}
				diskMax = effective
			}
		}
	}

	mh := c.memHits.Load()
	mm := c.memMisses.Load()
	dh := c.diskHits.Load()
	dm := c.diskMisses.Load()
	totalReq := mh + mm
	var hitRate float64
	if totalReq > 0 {
		hitRate = float64(mh+dh) / float64(totalReq)
		if hitRate > 1 {
			hitRate = 1
		}
	}

	return CacheStats{
		MemBytes:              memCur,
		MemMaxBytes:           memMax,
		MemItems:              memCount,
		MemHits:               mh,
		MemMisses:             mm,
		DiskDir:               c.diskDir,
		DiskBytes:             diskBytes,
		DiskMaxBytes:          diskMax,
		DiskMaxPercent:        diskMaxPct,
		DiskVolumeTotalBytes:  volTotal,
		DiskVolumeUsedBytes:   volUsed,
		DiskVolumeUsedPercent: volUsedPct,
		DiskHits:              dh,
		DiskMisses:            dm,
		HitRate:               hitRate,
	}
}
