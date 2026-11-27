package daemonclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
	"golang.org/x/sys/unix"
)

func TestShutdownStopsDaemonNotSetUp(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base) // daemon.Run changes the working directory to its data dir
	d := paths.Dirs{Data: filepath.Join(base, "d"), Config: filepath.Join(base, "c"), Runtime: filepath.Join(base, "r")}
	for _, dir := range []string{d.Data, d.Config, d.Runtime} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, d) }()
	deadline := time.Now().Add(10 * time.Second)
	for probe(d.AdminSocket(), time.Now().Add(time.Second)) != nil {
		if time.Now().After(deadline) {
			t.Fatal("the daemon did not come up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := Shutdown(ctx, d); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("the daemon did not exit")
	}
	f, err := os.OpenFile(d.DaemonLock(), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("the daemon lock is still held: %v", err)
	}
	if err := Shutdown(ctx, d); err != nil {
		t.Fatalf("shutdown with no daemon: %v", err)
	}
}
