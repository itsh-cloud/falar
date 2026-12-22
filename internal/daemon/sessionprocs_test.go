package daemon

import (
	"errors"
	"net/http"
	"os"
	"sync/atomic"
	"testing"

	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
)

// procTable reads processes from ps; any other PID is gone.
func procTable(ps ...proctab.Proc) func(int) (proctab.Proc, error) {
	return func(pid int) (proctab.Proc, error) {
		for _, p := range ps {
			if p.PID == pid {
				return p, nil
			}
		}
		return proctab.Proc{}, proctab.ErrGone
	}
}

// withProcs runs a net's daemons on the process table ps.
func withProcs(ps ...proctab.Proc) func(*config) {
	return func(c *config) { c.procs = procTable(ps...) }
}

func (n *node) registerOver(sock string, r Register) LocalSession {
	n.t.Helper()
	if r.Workdir == "" {
		r.Workdir = "/home/x/proj"
	}
	var ls LocalSession
	if code, msg := call(n.t, sock, http.MethodPost, "/sessions/register", r, &ls); code != 200 {
		n.t.Fatalf("register: %d %s", code, msg)
	}
	return ls
}

func TestPeerCredOverSocket(t *testing.T) {
	sv := newServer(nil)
	ln, err := sv.listen(t.TempDir() + "/s.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan Cred, 1)
	go func() {
		c, err := uidListener{Listener: ln, sv: sv}.Accept()
		if err != nil {
			accepted <- Cred{}
			return
		}
		accepted <- c.(peerConn).peer
		_ = c.Close()
	}()
	resp, err := socketClient(ln.Addr().String()).Get("http://falar/")
	if err == nil {
		_ = resp.Body.Close()
	}
	if got, want := <-accepted, (Cred{UID: os.Getuid(), PID: os.Getpid()}); got != want {
		t.Fatalf("peer %+v, want %+v", got, want)
	}
}

func TestRegisterTakesKernelPIDs(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sock, _ := serveNode(t, n, nil)
	s := n.stored(n.registerOver(sock, Register{HarnessPID: 4242, MCPPID: 4343, Harness: "other"}).ID)
	self, err := proctab.Read(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	parent, err := proctab.Read(os.Getppid())
	if err != nil {
		t.Fatal(err)
	}
	if s.HarnessPID != parent.PID || s.HarnessStart != parent.Start || s.MCPPID != self.PID || s.MCPStart != self.Start || s.HarnessStart == 0 {
		t.Fatalf("stored %+v, want harness %+v and falar mcp %+v", s, parent, self)
	}
}

func TestRegisterSelfBound(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sock, _ := serveNode(t, n, nil)
	s := n.stored(n.registerOver(sock, Register{SelfBound: true, Harness: "other"}).ID)
	if s.HarnessPID != os.Getpid() || s.MCPPID != os.Getpid() || s.HarnessStart == 0 || s.HarnessStart != s.MCPStart {
		t.Fatalf("stored %+v, want both processes to be %d", s, os.Getpid())
	}
}

func TestRegisterRefusesUnreadableProcess(t *testing.T) {
	for name, ps := range map[string][]proctab.Proc{
		"caller": nil,
		"parent": {{PID: os.Getpid(), PPID: 900, Name: "falar", Start: 1}},
	} {
		n := newNetWith(t, withProcs(ps...), "alpha").nodes[0]
		sock, _ := serveNode(t, n, nil)
		r := Register{HarnessPID: 900, Harness: "other", Workdir: "/w"}
		if code, msg := call(t, sock, http.MethodPost, "/sessions/register", r, nil); code != http.StatusBadRequest || msg != "invalid harness process ID" {
			t.Errorf("unreadable %s: %d %s", name, code, msg)
		}
	}
}

func TestHookTakesKernelHarness(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: os.Getpid(), PPID: 900, Name: "sh"}, proctab.Proc{PID: 900, PPID: 800, Name: "zsh"},
		proctab.Proc{PID: 800, PPID: 1, Name: "claude", Start: 5}), "alpha").nodes[0]
	sock, _ := serveNode(t, n, nil)
	e := claudeStart(4242, "c-k", "startup")
	e.Workdir = "/home/x/proj"
	if code, msg := call(t, sock, http.MethodPost, PathHookEvent, e, nil); code != 200 {
		t.Fatalf("hook: %d %s", code, msg)
	}
	s, ok, err := n.d.store.SessionByPID(800)
	if err != nil || !ok || s.HarnessStart != 5 || n.livePID(4242) != 0 {
		t.Fatalf("session of 800: %+v %v %v", s, ok, err)
	}
}

func TestHookWithoutHarnessTakesParent(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: os.Getpid(), PPID: 900, Name: "sh"}, proctab.Proc{PID: 900, PPID: 800, Name: "zsh", Start: 4},
		proctab.Proc{PID: 800, PPID: 1, Name: "node", Start: 5}), "alpha").nodes[0]
	if pid, start := n.d.hookHarness(os.Getpid()); pid != 900 || start != 4 {
		t.Fatalf("harness %d started %d, want the parent 900 started 4", pid, start)
	}
	if pid, _ := n.d.hookHarness(77); pid != 0 {
		t.Fatalf("an unreadable hook process gave harness %d", pid)
	}
}

func TestSessionEndsWhenStartDiffers(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: 77, Start: 200}), "alpha").nodes[0]
	reused := n.mustRegister(Register{HarnessPID: 77, HarnessStart: 100, Harness: "other"})
	n.d.checkSessions(bg)
	if s := n.stored(reused.ID); s.EndedAt.IsZero() || s.Status != api.StatusOffline {
		t.Fatalf("a session whose PID was reused is live: %+v", s)
	}
	same := n.mustRegister(Register{HarnessPID: 77, HarnessStart: 200, Harness: "other"})
	n.d.checkSessions(bg)
	if s := n.stored(same.ID); !s.EndedAt.IsZero() {
		t.Fatalf("a session with the right start time ended: %+v", s)
	}
}

// A session that ended on a failed read would drop out of the refusal
// while its harness still runs.
func TestUnreadableHarnessStaysLive(t *testing.T) {
	n := newNetWith(t, func(c *config) {
		c.procs = func(int) (proctab.Proc, error) { return proctab.Proc{}, errors.New("too many open files") }
	}, "alpha").nodes[0]
	ls := n.mustRegister(Register{HarnessPID: 77, HarnessStart: 200, Harness: "other"})
	n.d.checkSessions(bg)
	if s := n.stored(ls.ID); !s.EndedAt.IsZero() {
		t.Fatalf("a session whose harness cannot be read ended: %+v", s)
	}
	procs, err := n.d.sessionProcs()
	if err != nil || len(procs) == 0 || procs[0].PID != 77 {
		t.Fatalf("processes of the live sessions: %+v %v, want the harness", procs, err)
	}
}

func TestAliveWithoutStart(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: 77, Start: 200}), "alpha").nodes[0]
	ls := n.mustRegister(Register{HarnessPID: 77, Harness: "other"})
	n.d.checkSessions(bg)
	if s := n.stored(ls.ID); s.HarnessStart != 0 || !s.EndedAt.IsZero() {
		t.Fatalf("a session without a start time: %+v, want it live", s)
	}
	// The next register or hook of the process fills the start time in.
	if again := n.mustRegister(Register{HarnessPID: 77, HarnessStart: 200, Harness: "other"}); again.ID != ls.ID || n.stored(ls.ID).HarnessStart != 200 {
		t.Fatalf("registered again as %+v: %+v", again, n.stored(ls.ID))
	}
}

func TestRegisterEndsReusedPID(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	old := n.mustRegister(Register{HarnessPID: 800, HarnessStart: 5, Harness: "other"})
	fresh := n.mustRegister(Register{HarnessPID: 800, HarnessStart: 6, Harness: "other"})
	if fresh.ID == old.ID || n.stored(old.ID).EndedAt.IsZero() || n.stored(fresh.ID).HarnessStart != 6 {
		t.Fatalf("old %+v, new %+v", n.stored(old.ID), n.stored(fresh.ID))
	}
	eventually(t, "the end reaching the relay", func() bool {
		list, err := n.d.relay.Sessions(bg)
		for _, s := range list {
			if s.ID == old.ID {
				return s.Status == api.StatusOffline
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		return false
	})
}

func TestHookEndsReusedPID(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	first := claudeStart(800, "c-1", "startup")
	first.HarnessStart = 5
	old := n.hook(first)
	second := claudeStart(800, "c-2", "startup")
	second.HarnessStart = 6
	fresh := n.hook(second)
	if fresh.ID == old.ID || n.stored(old.ID).EndedAt.IsZero() || n.stored(fresh.ID).HarnessStart != 6 {
		t.Fatalf("old %+v, new %+v", n.stored(old.ID), n.stored(fresh.ID))
	}
}

func TestCodexLivenessOverSocket(t *testing.T) {
	var start atomic.Int64
	start.Store(9)
	n := newNetWith(t, func(c *config) {
		c.procs = func(pid int) (proctab.Proc, error) {
			return procTable(proctab.Proc{PID: os.Getpid(), PPID: 900, Name: "falar", Start: start.Load()},
				proctab.Proc{PID: 900, PPID: 1, Name: "codex", Start: 3})(pid)
		}
	}, "alpha").nodes[0]
	sock, _ := serveNode(t, n, nil)
	ls := n.registerOver(sock, Register{HarnessPID: 1, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 2})
	s := n.stored(ls.ID)
	if s.HarnessPID != os.Getpid() || s.HarnessStart != 9 || s.MCPPID != os.Getpid() || s.MCPStart != 9 {
		t.Fatalf("stored %+v, want both processes to be %d started 9", s, os.Getpid())
	}
	n.d.checkSessions(bg)
	if s := n.stored(ls.ID); !s.EndedAt.IsZero() {
		t.Fatalf("ended while its falar mcp lives: %+v", s)
	}
	start.Store(10)
	n.d.checkSessions(bg)
	if s := n.stored(ls.ID); s.EndedAt.IsZero() {
		t.Fatalf("live after its falar mcp's PID was reused: %+v", s)
	}
}

func TestEndSession(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sock, admin := serveNode(t, n, nil)
	ls := n.mustRegister(Register{HarnessPID: 5001, Harness: "other"})
	path := "/sessions/" + ls.ID + "/end"
	if code, _ := call(t, sock, http.MethodPost, path, nil, nil); code != http.StatusNotFound || !n.stored(ls.ID).EndedAt.IsZero() {
		t.Fatalf("on daemon.sock: %d", code)
	}
	var ended LocalSession
	if code, msg := call(t, admin, http.MethodPost, path, nil, &ended); code != 200 || ended != ls {
		t.Fatalf("end: %d %s %+v", code, msg, ended)
	}
	if s := n.stored(ls.ID); s.EndedAt.IsZero() || s.Status != api.StatusOffline || len(n.d.status().Sessions) != 0 {
		t.Fatalf("after the end: %+v, status %+v", s, n.d.status().Sessions)
	}
	if code, msg := call(t, admin, http.MethodPost, path, nil, nil); code != http.StatusGone || msg != errUserEnded.Error() {
		t.Fatalf("ended twice: %d %s", code, msg)
	}
}

// TestUserEndLasts: the harness still runs after the user ended its
// session, and neither its hooks nor its falar mcp get a session again.
func TestUserEndLasts(t *testing.T) {
	const pid, start = 7100, 40
	claude := func(pid int, start int64, event, source string) HookEvent {
		return HookEvent{Event: event, Source: source, Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessStart: start,
			HarnessSessionID: "c1", PermissionMode: "default"}
	}
	for _, tc := range []struct {
		name            string
		first           Register
		hooks           []HookEvent
		again, restarts Register
		revived         bool // restarts gets the ended session back
	}{
		{"claude code", Register{Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessStart: start, HarnessSessionID: "c1", MCPPID: 1, MCPStart: 1},
			[]HookEvent{claude(pid, start, HookUserPromptSubmit, ""), claude(pid, start, HookPostToolUse, ""), claude(pid, start, HookSessionStart, "clear"),
				claude(pid, start, HookSessionStart, "resume")},
			Register{Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessStart: start, HarnessSessionID: "c1", MCPPID: 2, MCPStart: 2},
			Register{Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessStart: start + 1, HarnessSessionID: "c1", MCPPID: 3, MCPStart: 3}, true},
		{"codex", Register{Harness: api.HarnessCodex, HarnessPID: pid, HarnessStart: start, HarnessSessionID: thread1, MCPPID: 1, MCPStart: 1},
			[]HookEvent{codexEvent(HookPostToolUse, thread1), codexEvent(HookUserPromptSubmit, thread1), codexEvent(HookSessionStart, thread1)},
			Register{Harness: api.HarnessCodex, HarnessPID: pid, HarnessStart: start, HarnessSessionID: thread1, MCPPID: 2, MCPStart: 2},
			Register{Harness: api.HarnessCodex, HarnessPID: pid, HarnessStart: start, HarnessSessionID: thread2, MCPPID: 3, MCPStart: 3}, false},
		{"other", Register{Harness: "other", HarnessPID: pid, HarnessStart: start, MCPPID: 1, MCPStart: 1}, nil,
			Register{Harness: "other", HarnessPID: pid, HarnessStart: start, MCPPID: 2, MCPStart: 2},
			Register{Harness: "other", HarnessPID: pid, HarnessStart: start + 1, MCPPID: 3, MCPStart: 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNet(t, "alpha").nodes[0]
			ls := n.mustRegister(tc.first)
			if _, err := n.d.endSession(bg, ls.ID); err != nil {
				t.Fatal(err)
			}
			for _, e := range tc.hooks {
				if a := n.answer(e); a != (HookAnswer{}) {
					t.Fatalf("hook %s answered %+v", e.Event, a)
				}
			}
			if _, err := n.d.register(bg, tc.again); !errors.Is(err, errUserEnded) {
				t.Fatalf("register of the same agent: %v", err)
			}
			if live := n.d.status().Sessions; len(live) != 0 {
				t.Fatalf("live again: %+v", live)
			}
			_, read := n.d.read(bg, ReadReq{Session: ls.ID})
			_, wait := n.d.wait(bg, WaitReq{Session: ls.ID, Seconds: 1})
			_, sent := n.d.send(bg, SendReq{FromSession: ls.ID, To: ls.ID, Text: "x"})
			for call, err := range map[string]error{"read": read, "wait": wait, "send": sent} {
				if !errors.Is(err, errUserEnded) {
					t.Errorf("%s: %v", call, err)
				}
			}
			if got := n.mustRegister(tc.restarts); (got.ID == ls.ID) != tc.revived || !n.stored(got.ID).EndedAt.IsZero() || n.stored(got.ID).UserEnded {
				t.Fatalf("after a restart: %+v, ended %s", n.stored(got.ID), ls.ID)
			}
		})
	}
}

// A session stored before start times were kept takes its process's at the
// end, so that a later process with the PID is not refused.
func TestUserEndKeepsStart(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: 77, Start: 200}), "alpha").nodes[0]
	ls := n.mustRegister(Register{HarnessPID: 77, Harness: "other"})
	if _, err := n.d.endSession(bg, ls.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := n.d.register(bg, Register{HarnessPID: 77, HarnessStart: 200, Harness: "other"}); !errors.Is(err, errUserEnded) {
		t.Fatalf("the same process: %v", err)
	}
	n.mustRegister(Register{HarnessPID: 77, HarnessStart: 201, Harness: "other"})
}

// TestStatusDirsOnRequest: an earlier falar mcp refuses fields it does not
// know, so the directory comes only when asked for.
func TestStatusDirsOnRequest(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	sock, _ := serveNode(t, n, nil)
	dir := t.TempDir()
	n.mustRegister(Register{HarnessPID: 5001, Harness: "other", Workdir: dir})
	for path, want := range map[string]bool{"/status": false, "/status?dirs=1": true} {
		var st struct {
			Sessions []map[string]any `json:"sessions"`
		}
		call(t, sock, http.MethodGet, path, nil, &st)
		if len(st.Sessions) != 1 {
			t.Fatalf("%s: %+v", path, st)
		}
		if got, ok := st.Sessions[0]["dir"]; ok != want || want && got != resolveDir(dir) {
			t.Errorf("%s: dir %v", path, got)
		}
	}
}

// TestHookLeavesOtherHarness: an agent whose harness has no hooks cannot
// end its own session with one.
func TestHookLeavesOtherHarness(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: os.Getpid(), PPID: 800, Name: "curl"}, proctab.Proc{PID: 800, PPID: 1, Name: "node", Start: 5}), "alpha").nodes[0]
	sock, _ := serveNode(t, n, nil)
	ls := n.mustRegister(Register{HarnessPID: 800, HarnessStart: 5, Harness: "other"})
	for _, e := range []HookEvent{claudeEnd(800, "c-x", "other"), claudeStart(800, "c-x", "startup")} {
		e.Workdir = "/home/x/proj"
		if code, msg := call(t, sock, http.MethodPost, PathHookEvent, e, nil); code != 200 {
			t.Fatalf("%s: %d %s", e.Event, code, msg)
		}
		if s := n.stored(ls.ID); !s.EndedAt.IsZero() || s.HarnessSessionID != "" || n.livePID(800) != 1 {
			t.Fatalf("after %s: %+v, %d live sessions of the harness", e.Event, s, n.livePID(800))
		}
	}
}

// An orphaned falar mcp records a shared parent as its harness, so the end
// of its session says nothing about the next one below that parent.
func TestUserEndBelowSharedParent(t *testing.T) {
	n := newNetWith(t, withProcs(proctab.Proc{PID: 77, PPID: 1, Name: "systemd", Start: 200}), "alpha").nodes[0]
	ls := n.mustRegister(Register{HarnessPID: 77, HarnessStart: 200, Harness: "other"})
	if _, err := n.d.endSession(bg, ls.ID); err != nil {
		t.Fatal(err)
	}
	if next := n.mustRegister(Register{HarnessPID: 77, HarnessStart: 200, Harness: "other"}); next.ID == ls.ID {
		t.Fatal("the ended session came back")
	}
}
