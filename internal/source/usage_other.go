//go:build !unix

package source

func DiskUsage(string) (used, total int64) { return 0, 0 }
