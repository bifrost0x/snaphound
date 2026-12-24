//go:build !linux

package source

import "io/fs"

func changeToken(fs.FileInfo) string { return "" }
