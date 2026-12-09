//go:build !windows

package cache

import (
	"fmt"
	"syscall"
)

// VolumeUsage describes space utilization of the filesystem containing a path.
type VolumeUsage struct {
	TotalBytes  int64
	UsedBytes   int64
	AvailBytes  int64
	UsedPercent float64
}

// DiskVolumeUsage queries the OS filesystem capacity and usage for dir.
func DiskVolumeUsage(dir string) (VolumeUsage, error) {
	if dir == "" {
		return VolumeUsage{}, fmt.Errorf("cache: empty directory")
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return VolumeUsage{}, err
	}
	bsize := uint64(st.Bsize)
	total := uint64(st.Blocks) * bsize
	avail := uint64(st.Bavail) * bsize
	if total == 0 {
		return VolumeUsage{}, fmt.Errorf("cache: zero total volume size")
	}
	var used uint64
	if total > avail {
		used = total - avail
	}
	pct := float64(used) * 100.0 / float64(total)
	return VolumeUsage{
		TotalBytes:  int64(total),
		UsedBytes:   int64(used),
		AvailBytes:  int64(avail),
		UsedPercent: pct,
	}, nil
}
