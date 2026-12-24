//go:build !unix

package source

func writable(string) (ok, known bool) { return false, false }
