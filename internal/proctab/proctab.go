// Package proctab reads the process table: a process's parent, name, start
// time and controlling terminal.
package proctab

import (
	"errors"
	"os"
	"strings"

	"falar.dev/falar/protocol/api"
)

// ErrGone means the process does not exist.
var ErrGone = os.ErrProcessDone

// Proc is one process. Start is the kernel's start time in its own unit:
// one PID with equal values is the same process. TTY is the device number
// of the controlling terminal, 0 when there is none.
type Proc struct {
	PID, PPID int
	Name      string
	Start     int64
	TTY       int64
}

// Ancestors returns process pid and then its parents, at most limit of
// them, ending after PID 1 or before the first process read fails on.
func Ancestors(read func(int) (Proc, error), pid, limit int) []Proc {
	var out []Proc
	for pid > 0 && len(out) < limit {
		p, err := read(pid)
		if err != nil {
			break
		}
		out = append(out, p)
		if pid == 1 {
			break
		}
		pid = p.PPID
	}
	return out
}

// StartedAt reports whether p started at start; a start of 0 is unknown
// and matches any.
func (p Proc) StartedAt(start int64) bool { return start == 0 || p.Start == start }

// Same reports whether process pid may still be the one that started at
// start: only ErrGone or another start time proves that it ended.
func Same(read func(int) (Proc, error), pid int, start int64) bool {
	p, err := read(pid)
	if err != nil {
		return !errors.Is(err, ErrGone)
	}
	return p.StartedAt(start)
}

// HarnessName is the harness a process of this name is, or "" for none
// that is known.
func HarnessName(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "claude"):
		return api.HarnessClaudeCode
	case strings.Contains(n, "codex"):
		return api.HarnessCodex
	}
	return ""
}
