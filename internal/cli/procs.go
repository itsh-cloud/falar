package cli

import (
	"strings"

	"falar.dev/falar/internal/proctab"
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
	p, err := proctab.Read(pid)
	return p.PPID, p.Name, err
}
