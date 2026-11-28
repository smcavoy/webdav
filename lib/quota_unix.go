//go:build linux || darwin || freebsd

package lib

import "golang.org/x/sys/unix"

// diskUsage returns the bytes available to the server and the bytes in use on
// the file system that holds the given path.
func diskUsage(name string) (available, used uint64, ok bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(name, &st); err != nil {
		return 0, 0, false
	}

	bsize := uint64(st.Bsize)
	return uint64(st.Bavail) * bsize, (uint64(st.Blocks) - uint64(st.Bfree)) * bsize, true
}
