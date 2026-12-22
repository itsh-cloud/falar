package proctab

import (
	"bytes"
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Args returns the command line of process pid.
func Args(pid int) ([]string, error) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, err
	}
	args, ok := parseArgs(b)
	if !ok {
		return nil, errors.New("proctab: malformed command line")
	}
	return args, nil
}

// parseArgs reads the arguments from a kern.procargs2 answer, whose
// environment follows them.
func parseArgs(b []byte) ([]string, bool) {
	if len(b) < 4 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(b))
	_, rest, _ := bytes.Cut(b[4:], []byte{0})
	rest = bytes.TrimLeft(rest, "\x00")
	var args []string
	for len(args) < n {
		arg, after, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return nil, false
		}
		args, rest = append(args, string(arg)), after
	}
	return args, n > 0
}

// struct proc_vnodepathinfo of sys/proc_info.h: for the working and the
// root directory each, a vnode_info and a path.
const (
	procPIDVnodePathInfo = 9
	vnodeInfoSize        = 152
	vnodePathSize        = vnodeInfoSize + unix.PathMax
)

// Dir returns the working directory of process pid.
func Dir(pid int) (string, error) {
	buf := make([]byte, 2*vnodePathSize)
	n, _, errno := syscall.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDVnodePathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", errno
	}
	if int(n) != len(buf) {
		return "", errors.New("proctab: unexpected size of the working directory's answer")
	}
	dir := unix.ByteSliceToString(buf[vnodeInfoSize:vnodePathSize])
	if dir == "" {
		return "", errors.New("proctab: no working directory")
	}
	return dir, nil
}
