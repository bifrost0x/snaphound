package disk

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// confine gives up everything the parsers do not need. They only talk to
// the parent over the two pipes they already have.
func confine() error {
	// Anonymous memory. An image that makes a parser allocate more ends the
	// child, not the service.
	limit := &unix.Rlimit{Cur: 1 << 30, Max: 1 << 30}
	if !raceEnabled { // the race detector alone needs more than that
		if err := unix.Setrlimit(unix.RLIMIT_DATA, limit); err != nil {
			return err
		}
	}
	none := &unix.Rlimit{}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, none); err != nil {
		return err
	}
	// The settings below belong to a thread, so every thread needs them. Go
	// can do that only in programs without cgo. Releases and the image are
	// built like that; the race detector is not, and only there the child runs
	// without them.
	_, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0)
	if e == syscall.ENOTSUP {
		if raceEnabled {
			return nil
		}
		return errors.New("the process reading disks cannot be confined: build with CGO_ENABLED=0")
	}
	if e != 0 {
		return e
	}
	return landlock()
}

// landlock denies files and TCP connections. Kernels without it, or with it
// turned off, leave the child with the rights of the service user.
func landlock() error {
	version := landlockVersion()
	if version == 0 {
		return nil
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SYM}
	size := unsafe.Sizeof(attr.Handled_access_fs)
	if version >= 3 { // Linux 6.2
		attr.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if version >= 4 {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		size += unsafe.Sizeof(attr.Handled_access_net)
	}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0) //nolint:gosec // the call takes a pointer
	if e != 0 {
		return e
	}
	defer unix.Close(int(fd))
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return e
	}
	return nil
}

func landlockVersion() int {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0
	}
	return int(v)
}
