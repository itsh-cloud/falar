package daemon

import (
	"strings"
	"sync/atomic"
	"testing"

	"falar.dev/falar/protocol/api"
)

func TestRegisterSamePIDSameSession(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	r := Register{HarnessPID: 4242, Harness: api.HarnessClaudeCode, Workdir: "/home/x/proj"}
	s1, err := a.d.register(bg, r)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := a.d.register(bg, r)
	if err != nil {
		t.Fatal(err)
	}
	if s1 != s2 {
		t.Fatalf("%+v and %+v", s1, s2)
	}
	other, err := a.d.register(bg, Register{HarnessPID: 4243, Harness: api.HarnessClaudeCode, Workdir: "/home/x/proj"})
	if err != nil || other.ID == s1.ID {
		t.Fatalf("another process got %+v %v", other, err)
	}
	rs, ok := tn.relay.session(s1.ID)
	if !ok || rs.DeviceID != a.id || rs.Name != "alpha/proj" || rs.Workdir != "proj" || rs.Harness != api.HarnessClaudeCode || rs.Status != api.StatusActive {
		t.Fatalf("relay record %+v %v", rs, ok)
	}

	// A workdir that is not a valid name gets a fixed label.
	odd, err := a.d.register(bg, Register{HarnessPID: 4244, Harness: "vim", Workdir: "/tmp/a\x01b"})
	if err != nil || odd.Name != "alpha/session" {
		t.Fatalf("odd workdir: %+v %v", odd, err)
	}
	if rs, _ := tn.relay.session(odd.ID); rs.Harness != api.HarnessOther {
		t.Fatalf("unknown harness reported as %q", rs.Harness)
	}

	renamed, err := a.d.rename(bg, RenameReq{Session: s1.ID, Name: "reviewer"})
	if err != nil || renamed.Name != "alpha/reviewer" {
		t.Fatalf("rename: %+v %v", renamed, err)
	}
	if rs, _ := tn.relay.session(s1.ID); rs.Name != "alpha/reviewer" {
		t.Fatalf("relay name %q", rs.Name)
	}
	if _, err := a.d.rename(bg, RenameReq{Session: s1.ID, Name: "bad\x00name"}); err == nil {
		t.Fatal("an invalid name was accepted")
	}
}

func TestSessionGoesOffline(t *testing.T) {
	var alive atomic.Bool
	alive.Store(true)
	tn := newNetWith(t, func(c *config) { c.pidAlive = func(int) bool { return alive.Load() } }, "alpha", "beta")
	a := tn.nodes[0]
	s := a.register("/w")
	a.d.checkSessions(bg)
	if rs, _ := tn.relay.session(s.ID); rs.Status != api.StatusActive {
		t.Fatalf("status %q", rs.Status)
	}
	alive.Store(false)
	a.d.checkSessions(bg)
	if rs, _ := tn.relay.session(s.ID); rs.Status != api.StatusOffline {
		t.Fatalf("status %q, want offline", rs.Status)
	}
	if live, _ := a.d.store.ListSessions(); len(live) != 0 {
		t.Fatalf("live sessions %+v", live)
	}
	alive.Store(true)
	again := a.register("/w")
	if again.ID == s.ID {
		t.Fatal("an ended session was reused")
	}
}

func TestRenameKeepsMachinePrefix(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	s := a.register("/w")
	for label, want := range map[string]string{"reviewer": "alpha/reviewer", "beta/api": "alpha/beta/api"} {
		got, err := a.d.rename(bg, RenameReq{Session: s.ID, Name: label})
		if err != nil || got.Name != want {
			t.Fatalf("label %q: %+v %v, want %q", label, got, err, want)
		}
		if rs, _ := tn.relay.session(s.ID); rs.Name != want {
			t.Fatalf("relay name %q", rs.Name)
		}
	}
	long := strings.Repeat("x", 64-len("alpha/")+1)
	if _, err := a.d.rename(bg, RenameReq{Session: s.ID, Name: long}); err == nil {
		t.Fatal("a label too long for the prefix was accepted")
	}
	if _, err := a.d.rename(bg, RenameReq{Session: s.ID, Name: long[1:]}); err != nil {
		t.Fatalf("a label that just fits: %v", err)
	}
}

func TestNameLookupIgnoresForeignPrefix(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	tn.relay.mu.Lock()
	tn.relay.sessionsHook = func(list []api.Session) []api.Session {
		for i := range list {
			if list[i].ID == sb.ID {
				list[i].Name = "alpha/x"
			}
		}
		return list
	}
	tn.relay.mu.Unlock()
	a.d.dropPeers()
	if err := sendErr(t, a, sa.ID, "alpha/x", "x"); !strings.Contains(err.Error(), "no session") {
		t.Fatalf("a foreign session matched: %v", err)
	}
	ax := a.register("/x")
	if ax.Name != "alpha/x" {
		t.Fatalf("name %q", ax.Name)
	}
	a.d.dropPeers()
	send(t, a, sa.ID, "alpha/x", "to the real one")
	eventually(t, "delivery to a's own session", func() bool { return a.unread(ax.ID) == 1 })
	if b.unread(sb.ID) != 0 {
		t.Fatal("the squatting session got the message")
	}
	send(t, a, sa.ID, sb.ID, "by id still works")
}

func TestNameLookupSkipsOffline(t *testing.T) {
	var alive atomic.Bool
	alive.Store(true)
	tn := newNetWith(t, func(c *config) { c.pidAlive = func(int) bool { return alive.Load() } }, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/api")
	alive.Store(false)
	b.d.checkSessions(bg)
	alive.Store(true)
	a.d.dropPeers()
	if err := sendErr(t, a, sa.ID, "beta/api", "x"); !strings.Contains(err.Error(), "no session") {
		t.Fatalf("an offline session matched by name: %v", err)
	}
	send(t, a, sa.ID, sb.ID, "by id")
}
