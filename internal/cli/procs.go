package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// maxAncestors bounds the walk up the process tree; a harness runs a hook
// through a shell or two, never deeper.
const maxAncestors = 8

// harnessAncestor returns the nearest process, from start upwards, whose
// name contains match, checking at most maxAncestors processes. parent
// returns a process's parent and its name.
func harnessAncestor(start int, match string, parent func(int) (int, string, error)) (int, bool) {
	pid := start
	for range maxAncestors {
		if pid <= 1 {
			return 0, false
		}
		ppid, name, err := parent(pid)
		if err != nil {
			return 0, false
		}
		if strings.Contains(strings.ToLower(name), match) {
			return pid, true
		}
		pid = ppid
	}
	return 0, false
}

// procParent returns the parent and the command name of process pid.
func procParent(pid int) (int, string, error) {
	switch runtime.GOOS {
	case "linux":
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return 0, "", err
		}
		// The name sits in parentheses and may hold any character, so it
		// ends at the last closing one.
		open, closing := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
		if open < 0 || closing < open {
			return 0, "", errors.New("cli: malformed process status")
		}
		f := strings.Fields(string(b[closing+1:]))
		if len(f) < 2 {
			return 0, "", errors.New("cli: malformed process status")
		}
		ppid, err := strconv.Atoi(f[1])
		return ppid, string(b[open+1 : closing]), err
	case "darwin":
		out, err := exec.Command("ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid)).Output()
		if err != nil {
			return 0, "", err
		}
		ppid, name, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
		n, err := strconv.Atoi(ppid)
		return n, filepath.Base(strings.TrimSpace(name)), err
	}
	return 0, "", errors.New("cli: process trees are not supported on " + runtime.GOOS)
}
