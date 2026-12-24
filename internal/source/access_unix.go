//go:build unix

package source

import "golang.org/x/sys/unix"

func writable(dir string) (ok, known bool) {
	return unix.Access(dir, unix.W_OK) == nil, true
}
