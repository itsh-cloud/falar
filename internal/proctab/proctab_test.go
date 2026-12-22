package proctab_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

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

// startChild starts cmd and returns its process ID once it shows its own
// command line. Right after Start a child can still show this test's program.
func startChild(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for range 1000 {
		if args, err := proctab.Args(cmd.Process.Pid); err == nil && slices.Equal(args, cmd.Args) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cmd.Process.Pid
}

func TestReadChildAndGone(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	pid := startChild(t, cmd)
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

const waitHelperEnv = "FALAR_PROCTAB_WAIT_HELPER"

func TestExecutable(t *testing.T) {
	own, err := proctab.Executable(os.Getpid())
	if err != nil || own == "" {
		t.Fatalf("Executable(self) = %q, %v", own, err)
	}
	same := exec.Command(os.Args[0], "-test.run=^TestWaitHelper$")
	same.Env = append(os.Environ(), waitHelperEnv+"=1")
	for _, c := range []struct {
		cmd  *exec.Cmd
		same bool
	}{{same, true}, {exec.Command("sleep", "60"), false}} {
		pid := startChild(t, c.cmd)
		got, err := proctab.Executable(pid)
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
		if err != nil || got == "" || (got == own) != c.same {
			t.Errorf("%s: %q, %v, own %q", c.cmd.Path, got, err, own)
		}
		if got, err := proctab.Executable(pid); err == nil {
			t.Errorf("%s after it ended: %q", c.cmd.Path, got)
		}
	}
}

// TestReadInstalledHarness: a harness started by the path of its version
// goes by its install's name, and any other program by its own.
func TestReadInstalledHarness(t *testing.T) {
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{"claude": api.HarnessClaudeCode, "other": ""} {
		path := filepath.Join(t.TempDir(), dir, "versions", "2.1.353")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, exe, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(path, "-test.run=^TestWaitHelper$")
		cmd.Env = append(os.Environ(), waitHelperEnv+"=1")
		p, err := proctab.Read(startChild(t, cmd))
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if err != nil || proctab.HarnessName(p.Name) != want || want == "" && p.Name != "2.1.353" {
			t.Errorf("%s: %+v, %v", dir, p, err)
		}
	}
}

func TestWaitHelper(t *testing.T) {
	if os.Getenv(waitHelperEnv) != "1" {
		t.Skip("run by the tests of other processes")
	}
	time.Sleep(time.Minute)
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
