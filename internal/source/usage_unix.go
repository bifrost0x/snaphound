//go:build unix

package source

import "golang.org/x/sys/unix"

// DiskUsage reads how full the file system is that a directory is on. Both are 0
// if that cannot be told.
func DiskUsage(dir string) (used, total int64) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil || st.Blocks == 0 {
		return 0, 0
	}
	size := int64(st.Bsize) //nolint:unconvert // the type differs between platforms
	total = int64(st.Blocks) * size
	// What an ordinary user can still write counts as free.
	return total - int64(st.Bavail)*size, total
}
