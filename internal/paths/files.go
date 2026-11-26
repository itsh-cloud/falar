package paths

import (
	"os"
	"path/filepath"
)

// Spool holds the ciphertext of files the daemon has yet to send.
func (d Dirs) Spool() string { return filepath.Join(d.Data, "spool") }

// Inbox holds received files, in one directory per receiving session.
func (d Dirs) Inbox() string { return filepath.Join(d.Data, "inbox") }

// EnsureDir creates dir with mode 0700 when it is missing and refuses it
// unless it is a real directory of the current user, closed to group and
// others.
func EnsureDir(dir string) error { return ensureDir(dir, os.Getuid()) }
