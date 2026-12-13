//go:build unix

package doctor

import (
	"io/fs"
	"syscall"
)

func sameOwnerAndDevice(a, b fs.FileInfo) bool {
	sa, okA := a.Sys().(*syscall.Stat_t)
	sb, okB := b.Sys().(*syscall.Stat_t)
	if !okA || !okB {
		return false
	}
	return sa.Dev == sb.Dev && sa.Uid == sb.Uid
}

func isWorldWritable(info fs.FileInfo) bool {
	return info.Mode().Perm()&0o002 != 0
}
