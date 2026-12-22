package proctab

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Read returns process pid, or ErrGone when there is none.
func Read(pid int) (Proc, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return Proc{}, ErrGone
	}
	if err != nil {
		return Proc{}, err
	}
	p, err := parseStat(pid, b)
	if err == nil && HarnessName(p.Name) == "" {
		if path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
			p.Name = cmp.Or(installName(path), p.Name)
		}
	}
	return p, err
}

// parseStat reads the content of /proc/<pid>/stat. The name sits in
// parentheses and may hold any character, so it ends at the last closing
// one.
func parseStat(pid int, b []byte) (Proc, error) {
	malformed := errors.New("proctab: malformed process status")
	open, closing := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 0 || closing < open {
		return Proc{}, malformed
	}
	f := strings.Fields(string(b[closing+1:]))
	if len(f) < 20 {
		return Proc{}, malformed
	}
	ppid, err1 := strconv.Atoi(f[1])
	tty, err2 := strconv.ParseInt(f[4], 10, 64)
	start, err3 := strconv.ParseInt(f[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return Proc{}, malformed
	}
	return Proc{PID: pid, PPID: ppid, Name: string(b[open+1 : closing]), Start: start, TTY: tty}, nil
}

// Executable names the file process pid runs, by its device and inode: two
// processes have equal names only when they run the same file, also after
// it was replaced or deleted.
func Executable(pid int) (string, error) {
	fi, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) {
		return "", ErrGone
	}
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("proctab: no inode for the executable")
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
}
