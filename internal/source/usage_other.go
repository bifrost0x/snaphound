//go:build !unix

package source

func diskUsage(string) (used, total int64) { return 0, 0 }
