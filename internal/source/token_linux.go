package source

import (
	"io/fs"
	"strconv"
	"syscall"
)

// changeToken returns the change time, which programs cannot set. Snapshot
// trees built from hard links touch it on every run; there the inode shows
// whether a snapshot still shares the file with the one before.
func changeToken(info fs.FileInfo) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	if st.Nlink > 1 {
		return "i" + strconv.FormatUint(st.Ino, 36)
	}
	return strconv.FormatInt(st.Ctim.Nano(), 36)
}
