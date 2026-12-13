//go:build !unix

package doctor

import "io/fs"

func sameOwnerAndDevice(_, _ fs.FileInfo) bool {
	return true
}

func isWorldWritable(_ fs.FileInfo) bool {
	return false
}
