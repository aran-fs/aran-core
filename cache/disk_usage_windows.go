//go:build windows

package cache

import (
	"fmt"
	"syscall"
	"unsafe"
)

// VolumeUsage describes space utilization of the filesystem containing a path.
type VolumeUsage struct {
	TotalBytes  int64
	UsedBytes   int64
	AvailBytes  int64
	UsedPercent float64
}

var (
	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeExW  = kernel32DLL.NewProc("GetDiskFreeSpaceExW")
)

// DiskVolumeUsage queries the OS filesystem capacity and usage for dir.
func DiskVolumeUsage(dir string) (VolumeUsage, error) {
	if dir == "" {
		return VolumeUsage{}, fmt.Errorf("cache: empty directory")
	}
	ptr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return VolumeUsage{}, err
	}
	var freeAvail, totalBytes, totalFree uint64
	r1, _, callErr := procGetDiskFreeExW.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r1 == 0 {
		return VolumeUsage{}, callErr
	}
	if totalBytes == 0 {
		return VolumeUsage{}, fmt.Errorf("cache: zero total volume size")
	}
	var used uint64
	if totalBytes > freeAvail {
		used = totalBytes - freeAvail
	}
	pct := float64(used) * 100.0 / float64(totalBytes)
	return VolumeUsage{
		TotalBytes:  int64(totalBytes),
		UsedBytes:   int64(used),
		AvailBytes:  int64(freeAvail),
		UsedPercent: pct,
	}, nil
}
