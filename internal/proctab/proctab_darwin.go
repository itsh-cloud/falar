package proctab

import (
	"bytes"
	"cmp"
	"errors"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Read returns process pid, or ErrGone when there is none.
func Read(pid int) (Proc, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	// The kernel answers a missing process with an empty result, which
	// x/sys reports as EIO.
	if errors.Is(err, unix.EIO) || errors.Is(err, unix.ESRCH) {
		return Proc{}, ErrGone
	}
	if err != nil {
		return Proc{}, err
	}
	p := Proc{PID: pid, PPID: int(k.Eproc.Ppid), Name: unix.ByteSliceToString(k.Proc.P_comm[:]),
		Start: k.Proc.P_starttime.Sec*1e6 + int64(k.Proc.P_starttime.Usec)}
	if k.Eproc.Tdev != -1 {
		p.TTY = int64(k.Eproc.Tdev)
	}
	// P_comm is the executable's file name, which for Claude Code can be
	// its version number; the name it goes by is argv[0].
	if HarnessName(p.Name) == "" {
		if b, err := unix.SysctlRaw("kern.procargs2", pid); err == nil {
			if a := argv0(b); a != "" {
				p.Name = filepath.Base(a)
			}
		}
	}
	if HarnessName(p.Name) == "" {
		if path, err := Executable(pid); err == nil {
			p.Name = cmp.Or(installName(path), p.Name)
		}
	}
	return p, nil
}

// argv0 reads argv[0] from a kern.procargs2 answer: the argument count in 4
// bytes, the executable's path, NUL padding, then the arguments.
func argv0(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	_, rest, _ := bytes.Cut(b[4:], []byte{0})
	rest = bytes.TrimLeft(rest, "\x00")
	arg, _, _ := bytes.Cut(rest, []byte{0})
	return string(arg)
}

// The proc_info call behind libproc's proc_pidinfo and proc_pidpath, from
// sys/proc_info.h.
const (
	procInfoCallPIDInfo = 2
	procPIDPathInfo     = 11
	procPIDPathMax      = 4 * unix.PathMax
)

// procInfo fills buf with what the kernel has on process pid under flavor
// and returns the size of the answer.
func procInfo(pid int, flavor uintptr, buf []byte) (int, error) {
	n, _, errno := syscall.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), flavor, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno == unix.ESRCH {
		return 0, ErrGone
	}
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// Executable names the file process pid runs by the path the kernel has
// for it. kern.procargs2 has a path too, but in memory the process itself
// can write.
func Executable(pid int) (string, error) {
	buf := make([]byte, procPIDPathMax)
	if _, err := procInfo(pid, procPIDPathInfo, buf); err != nil {
		return "", err
	}
	path := unix.ByteSliceToString(buf)
	if path == "" {
		return "", errors.New("proctab: no path for the executable")
	}
	return path, nil
}
