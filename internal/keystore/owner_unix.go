//go:build unix

package keystore

import (
	"errors"
	"os"
	"syscall"
)

// openNoFollow opens path without following a final symlink and without
// blocking on a FIFO, so the checks Load makes apply to the file it reads.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func isSymlinkErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}

func ownedByCurrentUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
