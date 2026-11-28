//go:build windows

package lib

import "golang.org/x/sys/windows"

// diskUsage returns the bytes available to the server and the bytes in use on
// the volume that holds the given path.
func diskUsage(name string) (available, used uint64, ok bool) {
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, 0, false
	}

	var freeAvailable, total, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeAvailable, &total, &totalFree); err != nil {
		return 0, 0, false
	}

	return freeAvailable, total - totalFree, true
}
