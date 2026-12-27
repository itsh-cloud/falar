package daemon_test

import (
	"context"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

// TestStopWaitingOverTheRoute goes the way of falar project end, from the
// client to the relay.
func TestStopWaitingOverTheRoute(t *testing.T) {
	ctx := context.Background()
	end := func(m daemon.WaitingMachine, waiting bool) (daemon.ProjectInfo, error) {
		t.Helper()
		c, err := daemonclient.Dial(m.Dirs, true)
		if err != nil {
			t.Fatal(err)
		}
		return c.ProjectEnd(ctx, m.Project, waiting)
	}
	m := daemon.NewWaitingMachine(t)
	if _, err := end(m, false); err == nil || err.Error() != daemon.TextProjectWaiting {
		t.Fatalf("an end while it waits: %v", err)
	}
	if p, err := end(m, true); err != nil || p.State != daemon.ProjectEnded {
		t.Fatalf("%+v %v", p, err)
	}
	for deadline := time.Now().Add(10 * time.Second); m.Joins() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the relay still has the join")
		}
	}

	m = daemon.NewWaitingMachine(t)
	m.LetIn()
	if _, err := end(m, true); err == nil || err.Error() != daemon.TextProjectJoined {
		t.Fatalf("let in meanwhile: %v", err)
	}
	if p, err := end(m, false); err != nil || p.State != daemon.ProjectEnded {
		t.Fatalf("%+v %v", p, err)
	}
}
