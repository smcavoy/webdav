//go:build !linux && !darwin && !freebsd && !windows

package lib

// diskUsage is not supported on this platform, so no quota is reported.
func diskUsage(name string) (available, used uint64, ok bool) {
	return 0, 0, false
}
