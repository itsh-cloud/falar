package proctab_test

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
)

func TestReadSelf(t *testing.T) {
	p, err := proctab.Read(os.Getpid())
	if err != nil || p.PID != os.Getpid() || p.PPID != os.Getppid() || p.Start == 0 || p.Name == "" {
		t.Fatalf("Read(self) = %+v, %v", p, err)
	}
	again, _ := proctab.Read(os.Getpid())
	if again.Start != p.Start {
		t.Fatalf("start moved: %d then %d", p.Start, again.Start)
	}
}

func TestReadChildAndGone(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	p, err := proctab.Read(pid)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err != nil || p.PPID != os.Getpid() || p.Name != "sleep" {
		t.Fatalf("Read(child) = %+v, %v", p, err)
	}
	if _, err := proctab.Read(pid); !errors.Is(err, proctab.ErrGone) {
		t.Fatalf("Read(ended child) = %v, want ErrGone", err)
	}
}

func TestReadFirstProcess(t *testing.T) {
	if p, err := proctab.Read(1); err != nil || p.PPID != 0 {
		t.Fatalf("Read(1) = %+v, %v", p, err)
	}
}

func TestAncestors(t *testing.T) {
	table := map[int]proctab.Proc{30: {PID: 30, PPID: 20, Name: "sh"}, 20: {PID: 20, PPID: 1, Name: "claude"}, 1: {PID: 1, Name: "init"}}
	read := func(pid int) (proctab.Proc, error) {
		if p, ok := table[pid]; ok {
			return p, nil
		}
		return proctab.Proc{}, errors.New("gone")
	}
	got := proctab.Ancestors(read, 30, 64)
	if len(got) != 3 || got[0].PID != 30 || got[2].PID != 1 {
		t.Fatalf("Ancestors = %+v", got)
	}
	if got := proctab.Ancestors(read, 30, 2); len(got) != 2 {
		t.Fatalf("limit not applied: %+v", got)
	}
	delete(table, 20)
	if got := proctab.Ancestors(read, 30, 64); len(got) != 1 {
		t.Fatalf("walk past an unreadable parent: %+v", got)
	}
}

func TestSame(t *testing.T) {
	read := func(int) (proctab.Proc, error) { return proctab.Proc{PID: 7, Start: 100}, nil }
	if !proctab.Same(read, 7, 100) || !proctab.Same(read, 7, 0) || proctab.Same(read, 7, 101) {
		t.Fatal("Same compares start times only when one is known")
	}
	gone := func(int) (proctab.Proc, error) { return proctab.Proc{}, proctab.ErrGone }
	unreadable := func(int) (proctab.Proc, error) { return proctab.Proc{}, errors.New("too many open files") }
	if proctab.Same(gone, 7, 100) || !proctab.Same(unreadable, 7, 100) {
		t.Fatal("only a missing process has ended, not one that cannot be read")
	}
}

func TestHarnessName(t *testing.T) {
	for name, want := range map[string]string{"claude": api.HarnessClaudeCode, "Claude Code": api.HarnessClaudeCode,
		"codex": api.HarnessCodex, "node": "", "zsh": ""} {
		if got := proctab.HarnessName(name); got != want {
			t.Errorf("HarnessName(%q) = %q, want %q", name, got, want)
		}
	}
}
