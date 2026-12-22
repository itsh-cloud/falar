package proctab_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"falar.dev/falar/internal/proctab"
)

func TestArgsAndDir(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWaitHelper$", "--", "", "two words")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), waitHelperEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	args, argsErr := proctab.Args(pid)
	got, dirErr := proctab.Dir(pid)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if argsErr != nil || !slices.Equal(args, cmd.Args) {
		t.Errorf("Args = %q, %v, want %q", args, argsErr, cmd.Args)
	}
	if dirErr != nil || got != dir {
		t.Errorf("Dir = %q, %v, want %q", got, dirErr, dir)
	}
	if args, err := proctab.Args(pid); err == nil {
		t.Errorf("Args of an ended process = %q", args)
	}
	if dir, err := proctab.Dir(pid); err == nil {
		t.Errorf("Dir of an ended process = %q", dir)
	}
}
