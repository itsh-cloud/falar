package daemon

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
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

func TestNameLookupIgnoresLongerDevicePrefix(t *testing.T) {
	tn := newNet(t, "laptop", "laptop/work")
	l, w := tn.nodes[0], tn.nodes[1]
	sl, sw := l.register("/w"), w.register("/w")
	// laptop/work equals the longer device's name; laptop/other is laptop's own.
	le, lo := l.register("/work"), l.register("/other")
	if got, err := l.d.rename(bg, RenameReq{Session: sl.ID, Name: "work/s1"}); err != nil || got.Name != "laptop/work/s1" {
		t.Fatalf("rename: %+v %v", got, err)
	}
	w.d.dropPeers()
	list, err := w.d.activePeers(bg)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{sl.ID: "laptop/" + sl.ID[:8], le.ID: "laptop/" + le.ID[:8], lo.ID: "laptop/other"} {
		if i := slices.IndexFunc(list, func(p Peer) bool { return p.ID == id }); i < 0 || list[i].Name != want {
			t.Fatalf("laptop's session %s not listed as %q: %+v", id, want, list)
		}
	}
	if err := sendErr(t, w, sw.ID, "laptop/work", "x"); !strings.Contains(err.Error(), "no session") {
		t.Fatalf("laptop's laptop/work session matched: %v", err)
	}
	if err := sendErr(t, w, sw.ID, "laptop/work/s1", "x"); !strings.Contains(err.Error(), "no session") {
		t.Fatalf("laptop's session matched: %v", err)
	}
	ws := w.register("/s1")
	if ws.Name != "laptop/work/s1" {
		t.Fatalf("name %q", ws.Name)
	}
	w.d.dropPeers()
	send(t, w, sw.ID, "laptop/work/s1", "to the real one")
	eventually(t, "delivery to laptop/work's session", func() bool { return w.unread(ws.ID) == 1 })
	if l.unread(sl.ID) != 0 {
		t.Fatal("laptop's session got the message")
	}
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

// hook passes e to n's daemon as a hook event and returns its session.
func (n *node) hook(e HookEvent) store.Session {
	n.t.Helper()
	if e.Workdir == "" {
		e.Workdir = "/home/x/proj"
	}
	s, err := n.d.hookSession(bg, e)
	if err != nil {
		n.t.Fatalf("hook %+v: %v", e, err)
	}
	return s
}

func (n *node) stored(id string) store.Session {
	n.t.Helper()
	s, ok, err := n.d.store.Session(id)
	if err != nil || !ok {
		n.t.Fatalf("session %s: %v %v", id, ok, err)
	}
	return s
}

func (n *node) mustRegister(r Register) LocalSession {
	n.t.Helper()
	if r.Workdir == "" {
		r.Workdir = "/home/x/proj"
	}
	ls, err := n.d.register(bg, r)
	if err != nil {
		n.t.Fatalf("register %+v: %v", r, err)
	}
	return ls
}

// livePID counts the live sessions whose harness process is pid.
func (n *node) livePID(pid int) int {
	n.t.Helper()
	live, err := n.d.store.ListSessions()
	if err != nil {
		n.t.Fatal(err)
	}
	c := 0
	for _, s := range live {
		if s.HarnessPID == pid {
			c++
		}
	}
	return c
}

func claudeStart(pid int, id, source string) HookEvent {
	return HookEvent{Event: HookSessionStart, Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessSessionID: id, Source: source}
}

func claudeEnd(pid int, id, reason string) HookEvent {
	return HookEvent{Event: HookSessionEnd, Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessSessionID: id, Reason: reason}
}

func codexEvent(event, thread string) HookEvent {
	return HookEvent{Event: event, Harness: api.HarnessCodex, HarnessPID: 6000, HarnessSessionID: thread, PermissionMode: "default"}
}

const (
	thread1 = "019a0000-0000-7000-8000-000000000001"
	thread2 = "019a0000-0000-7000-8000-000000000002"
)

func TestClaudeRegisterBySessionID(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	s1 := a.mustRegister(Register{HarnessPID: 5001, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-1"})
	if got := a.stored(s1.ID).HarnessSessionID; got != "c-1" {
		t.Fatalf("harness session ID %q", got)
	}
	s2 := a.mustRegister(Register{HarnessPID: 5001, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-2"})
	if s2 != s1 {
		t.Fatalf("%+v and %+v", s1, s2)
	}
	if got := a.stored(s1.ID).HarnessSessionID; got != "c-1" {
		t.Fatalf("register replaced the stored harness session ID with %q", got)
	}
	if _, err := a.d.register(bg, Register{HarnessPID: 5002, Harness: api.HarnessClaudeCode, Workdir: "/w", HarnessSessionID: "bad\x01id"}); err == nil {
		t.Fatal("an invalid harness session ID was accepted")
	}
}

func TestClaudeClearKeepsID(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	s := a.hook(claudeStart(5101, "c-old", "startup"))
	a.hook(claudeEnd(5101, "c-old", "clear"))
	cleared := a.hook(claudeStart(5101, "c-new", "clear"))
	if cleared.ID != s.ID || cleared.HarnessSessionID != "c-new" {
		t.Fatalf("after /clear: %+v, want ID %s with c-new", cleared, s.ID)
	}
	// falar mcp keeps the ID it was spawned with.
	if ls := a.mustRegister(Register{HarnessPID: 5101, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-old"}); ls.ID != s.ID {
		t.Fatalf("register gave %s, want %s", ls.ID, s.ID)
	}
	if got := a.stored(s.ID); got.HarnessSessionID != "c-new" || !got.EndedAt.IsZero() {
		t.Fatalf("stored %+v", got)
	}
	if n := a.livePID(5101); n != 1 {
		t.Fatalf("%d live sessions for the process", n)
	}
}

func TestClaudeResumeRevives(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	s := a.hook(claudeStart(5201, "c-r", "startup"))
	a.hook(HookEvent{Event: HookUserPromptSubmit, Harness: api.HarnessClaudeCode, HarnessPID: 5201, HarnessSessionID: "c-r", PermissionMode: "default"})
	a.hook(claudeEnd(5201, "c-r", "prompt_input_exit"))
	if a.stored(s.ID).EndedAt.IsZero() {
		t.Fatal("the session did not end")
	}
	r := a.hook(claudeStart(5202, "c-r", "resume"))
	if r.ID != s.ID || r.HarnessPID != 5202 || !r.EndedAt.IsZero() || r.PermissionMode != modeUnknown {
		t.Fatalf("resumed %+v, want %s live at 5202 with an unknown mode", r, s.ID)
	}
	if ls := a.mustRegister(Register{HarnessPID: 5202, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-spawn"}); ls.ID != s.ID {
		t.Fatalf("register gave %s, want %s", ls.ID, s.ID)
	}
	// A register alone revives too, without a hook seen.
	a.hook(claudeEnd(5202, "c-r", "other"))
	ls := a.mustRegister(Register{HarnessPID: 5203, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-r"})
	if got := a.stored(ls.ID); ls.ID != s.ID || !got.HookSeenAt.IsZero() || got.HarnessPID != 5203 {
		t.Fatalf("revived by register: %+v", got)
	}
}

func TestClaudeInProcessResumeKeepsID(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	e := a.hook(claudeStart(5301, "c-e", "startup"))
	a.hook(claudeEnd(5301, "c-e", "other"))
	l := a.hook(claudeStart(5302, "c-l", "startup"))
	a.hook(claudeEnd(5302, "c-l", "resume"))
	got := a.hook(claudeStart(5302, "c-e", "resume"))
	if got.ID != l.ID || got.HarnessSessionID != "c-e" {
		t.Fatalf("after /resume: %+v, want %s with c-e", got, l.ID)
	}
	if n := a.livePID(5302); n != 1 {
		t.Fatalf("%d live sessions for the process", n)
	}
	if a.stored(e.ID).EndedAt.IsZero() {
		t.Fatal("the ended session was revived")
	}
}

func TestHookFieldSets(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	cc := func(event, mode string) HookEvent {
		return HookEvent{Event: event, Harness: api.HarnessClaudeCode, HarnessPID: 5401, HarnessSessionID: "c-f", PermissionMode: mode}
	}
	for i, step := range []struct {
		e    HookEvent
		want string
	}{
		{claudeStart(5401, "c-f", "startup"), modeUnknown},
		{cc(HookUserPromptSubmit, "default"), "default"},
		{cc(HookPostToolUse, "acceptEdits"), "acceptEdits"},
		{cc(HookStop, "acceptEdits"), "acceptEdits"},
		{cc(HookStopFailure, ""), "acceptEdits"},
		{cc(HookInterrupt, "plan"), "plan"},
		{cc(HookUserPromptSubmit, "someNewMode"), modeUnknown},
		{cc(HookPostToolUse, "bypassPermissions"), "bypassPermissions"},
		{claudeEnd(5401, "c-f", "clear"), "bypassPermissions"},
		{claudeStart(5401, "c-g", "clear"), modeUnknown},
	} {
		if got := a.hook(step.e); got.PermissionMode != step.want {
			t.Fatalf("step %d %s: mode %q, want %q", i, step.e.Event, got.PermissionMode, step.want)
		}
	}

	home := t.TempDir()
	start := codexEvent(HookSessionStart, thread1)
	start.Source, start.CodexHome = "startup", home
	s := a.hook(start)
	if s.PermissionMode != "default" || s.CodexHome != home || s.HookSeenAt.IsZero() || s.HarnessPID != 0 {
		t.Fatalf("codex start: %+v", s)
	}
	prompt := codexEvent(HookUserPromptSubmit, thread1)
	prompt.PermissionMode, prompt.CodexHome = "plan", home
	if got := a.hook(prompt); got.ID != s.ID || got.PermissionMode != "plan" {
		t.Fatalf("codex prompt: %+v", got)
	}
	end := HookEvent{Event: HookSessionEnd, Harness: api.HarnessCodex, HarnessPID: 6000, HarnessSessionID: thread1, Reason: "other", CodexHome: home}
	if got := a.hook(end); got.PermissionMode != "plan" || got.EndedAt.IsZero() {
		t.Fatalf("codex end: %+v", got)
	}

	for _, bad := range []HookEvent{
		{Event: "pre_tool_use", Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: "x", Workdir: "/w"},
		{Event: HookStop, Harness: "vim", HarnessPID: 1, HarnessSessionID: "x", Workdir: "/w"},
		{Event: HookStop, Harness: api.HarnessClaudeCode, HarnessSessionID: "x", Workdir: "/w"},
		{Event: HookStop, Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: "", Workdir: "/w"},
		{Event: HookStop, Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: strings.Repeat("x", 129), Workdir: "/w"},
		{Event: HookStop, Harness: api.HarnessCodex, HarnessPID: 1, HarnessSessionID: strings.ToUpper(thread1), Workdir: "/w"},
		{Event: HookStop, Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: "x", Workdir: "w"},
		{Event: HookSessionStart, Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: "x", Workdir: "/w", Source: "boot"},
		{Event: HookSessionEnd, Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: "x", Workdir: "/w", Reason: "crash"},
		{Event: HookStop, Harness: api.HarnessClaudeCode, HarnessPID: 1, HarnessSessionID: "x", Workdir: "/w", AgentID: "a\nb"},
		{Event: HookStop, Harness: api.HarnessCodex, HarnessPID: 1, HarnessSessionID: thread1, Workdir: "/w", CodexHome: "rel"},
	} {
		if _, err := a.d.hookSession(bg, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSessionEndOffline(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	for i, reason := range []string{"logout", "prompt_input_exit", "other", "clear", "resume"} {
		pid := 5500 + i
		s := a.hook(claudeStart(pid, "c-end", "startup"))
		a.hook(claudeEnd(pid, "c-end", reason))
		ended := !a.stored(s.ID).EndedAt.IsZero()
		if want := reason != "clear" && reason != "resume"; ended != want {
			t.Fatalf("reason %s: ended %v, want %v", reason, ended, want)
		}
		if ended {
			eventually(t, "the relay to show the session offline", func() bool {
				rs, _ := tn.relay.session(s.ID)
				return rs.Status == api.StatusOffline
			})
		}
	}
}

func TestCodexThreadsShareHost(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	s1 := a.hook(codexEvent(HookSessionStart, thread1))
	s2 := a.hook(codexEvent(HookSessionStart, thread2))
	if s1.ID == s2.ID {
		t.Fatal("two threads of one host process share a session")
	}
	if got := a.hook(codexEvent(HookPostToolUse, thread2)); got.ID != s2.ID {
		t.Fatalf("thread 2's hook went to %s", got.ID)
	}
}

func TestCodexHookThenBind(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	s := a.hook(codexEvent(HookSessionStart, thread1))
	ls := a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7001})
	if ls.ID != s.ID {
		t.Fatalf("register gave %s, want %s", ls.ID, s.ID)
	}
	if got := a.stored(s.ID); got.HarnessPID != 7001 || got.HookSeenAt.IsZero() || got.PermissionMode != "default" {
		t.Fatalf("bound %+v", got)
	}
}

func TestCodexSubagentJoinsRoot(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	root := a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7101})
	sub := a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7102})
	if sub != root {
		t.Fatalf("subagent got %+v, want %+v", sub, root)
	}
	if got := a.stored(root.ID).HarnessPID; got != 7101 {
		t.Fatalf("liveness PID %d, want the first bound 7101", got)
	}
	e := codexEvent(HookPostToolUse, thread1)
	e.AgentID = "agent-1"
	if got := a.hook(e); got.ID != root.ID {
		t.Fatalf("the subagent's hook went to %s", got.ID)
	}
}

func TestCodexBindWithoutHook(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	ls := a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7201})
	got := a.stored(ls.ID)
	if got.HarnessSessionID != thread1 || got.HarnessPID != 7201 || got.Harness != api.HarnessCodex || !got.HookSeenAt.IsZero() {
		t.Fatalf("created %+v", got)
	}
	if again := a.mustRegister(Register{HarnessPID: 6001, Harness: api.HarnessCodex, HarnessSessionID: thread2, MCPPID: 7202}); again.ID == ls.ID {
		t.Fatal("another thread got the same session")
	}
}

func TestCodexUnboundStale(t *testing.T) {
	clk := &testClock{}
	clk.pin()
	tn := newNetWith(t, withClock(clk), "alpha")
	a := tn.nodes[0]
	s := a.hook(codexEvent(HookSessionStart, thread1))
	clk.add(codexUnboundAge - time.Minute)
	a.d.checkSessions(bg)
	if !a.stored(s.ID).EndedAt.IsZero() {
		t.Fatal("ended before 24 hours without a hook")
	}
	clk.add(time.Minute)
	a.d.checkSessions(bg)
	if a.stored(s.ID).EndedAt.IsZero() {
		t.Fatal("an unbound Codex session without hooks for 24 hours is still live")
	}
}

func TestStatusVersionAndSessions(t *testing.T) {
	old := Version
	Version = "v1.2.3"
	t.Cleanup(func() { Version = old })
	a := newNet(t, "alpha").nodes[0]
	hooked := a.hook(claudeStart(5601, "c-s", "startup"))
	plain := a.register("/w")
	st := a.d.status()
	if st.Version != "v1.2.3" || len(st.Sessions) != 2 {
		t.Fatalf("status %+v", st)
	}
	for _, ls := range st.Sessions {
		want := LocalSessionInfo{ID: plain.ID, Name: plain.Name, Harness: api.HarnessCodex, Status: api.StatusActive, Wake: WakeNone}
		if ls.ID == hooked.ID {
			want = LocalSessionInfo{ID: hooked.ID, Name: hooked.Name, Harness: api.HarnessClaudeCode, Status: api.StatusActive,
				HookSeen: hooked.HookSeenAt, Wake: WakeBypass} // its mode is not known yet
		}
		if ls != want || (ls.ID == hooked.ID && ls.HookSeen.IsZero()) {
			t.Fatalf("session %+v, want %+v", ls, want)
		}
	}
}

func TestCodexLivenessFollowsLiveMCP(t *testing.T) {
	var mu sync.Mutex
	alive := map[int]bool{7401: true, 7402: true}
	tn := newNetWith(t, func(c *config) {
		c.pidAlive = func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alive[pid]
		}
	}, "alpha")
	a := tn.nodes[0]
	sub := a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7401})
	a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7402})
	mu.Lock()
	alive[7401] = false
	mu.Unlock()
	a.d.checkSessions(bg)
	if got := a.stored(sub.ID); !got.EndedAt.IsZero() || got.HarnessPID != 7402 {
		t.Fatalf("after the first falar mcp exited: %+v", got)
	}
	a.hook(HookEvent{Event: HookSessionEnd, Harness: api.HarnessCodex, HarnessPID: 6000, HarnessSessionID: thread1, Reason: "other"})
	// The ended session's falar mcp processes are forgotten: their PIDs may
	// be reused, so the revival waits for the next bind.
	if got := a.hook(codexEvent(HookPostToolUse, thread1)); got.ID != sub.ID || got.HarnessPID != 0 {
		t.Fatalf("revived %+v, want %s unbound", got, sub.ID)
	}
}

func TestCodexHomeChecked(t *testing.T) {
	a := newNet(t, "alpha").nodes[0]
	owned, group, open := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.Chmod(group, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(owned, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{owned: owned, group: group, open: "", file: "", filepath.Join(owned, "missing"): ""}
	if os.Getuid() != 0 {
		cases["/"] = "" // another owner
	}
	for home, want := range cases {
		e := codexEvent(HookPostToolUse, thread1)
		e.CodexHome = home
		if got := a.hook(e).CodexHome; got != want {
			t.Errorf("CODEX_HOME %s kept as %q, want %q", home, got, want)
		}
	}
}

// putTestLink stores an active link of n on the session name name made
// from dir, and returns its ID.
func putTestLink(t *testing.T, n *node, label, name, dir string, wake bool) string {
	t.Helper()
	id := randomHex(16)
	now := time.Now().UTC().Truncate(time.Second)
	l := store.Link{ID: id, Role: store.LinkInviter, State: store.LinkActive, Label: label, SessionName: name, Workdir: dir,
		Wake: wake, OwnKeySince: now, CreatedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour)}
	// The relay lists it, so a link sync keeps it. A sync that read the
	// relay's list before the link was added would end it as missing, so
	// the link is added under the lock a sync holds, as a daemon adds one.
	n.d.linkMu.Lock()
	defer n.d.linkMu.Unlock()
	xl := n.net.relay.linkSet()
	xl.mu.Lock()
	xl.links[id] = &fakeLink{st: api.LinkState{ID: id, State: api.LinkActive, ExpiresAt: l.ExpiresAt}, inviter: n.id, invRelay: n.net.relay}
	xl.mu.Unlock()
	if err := n.d.store.PutLink(l, devicekey.KeyID{1}); err != nil {
		t.Fatal(err)
	}
	return id
}

// linkIn stores a message over link and checks the holder for a wake, as
// a delivery does, and returns its ID.
func linkIn(t *testing.T, n *node, link string, counter uint64, text string) string {
	t.Helper()
	id := randomHex(16)
	v, _, err := n.d.store.AcceptLinkEnvelope(store.LinkIncoming{Link: link, ID: id, Lane: store.LaneText, Counter: counter,
		SentAt: sentAt, ReceivedAt: n.d.nowSecond(), Text: text})
	if err != nil || v != store.LinkStored {
		t.Fatalf("store a link message: %v %v", v, err)
	}
	n.d.notifyArrival()
	if l, ok, _ := n.d.store.Link(link); ok {
		if h, ok := n.d.linkHolder(l); ok {
			n.d.checkWake(h.ID)
		}
	}
	return id
}

func mkdir(t *testing.T, parts ...string) string {
	t.Helper()
	dir := filepath.Join(append([]string{t.TempDir()}, parts...)...)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLinkNameReserved(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	dir := mkdir(t, "proj")
	s1 := a.register(dir)
	if s1.Name != "alpha/proj" {
		t.Fatalf("first session %q", s1.Name)
	}
	putTestLink(t, a, "to beta", s1.Name, resolveDir(dir), false)
	if s2 := a.register(dir); s2.Name != "alpha/proj-2" {
		t.Fatalf("second session %q", s2.Name)
	}
	s3 := a.register(dir)
	if s3.Name != "alpha/proj-3" {
		t.Fatalf("third session %q", s3.Name)
	}
	if _, err := a.d.rename(bg, RenameReq{Session: s3.ID, Name: "proj"}); userText(err) != "another live session on this device is named alpha/proj" {
		t.Fatalf("rename onto a linked name its holder holds: %v", err)
	}
	other := a.register(mkdir(t, "other"))
	if _, err := a.d.rename(bg, RenameReq{Session: other.ID, Name: "proj"}); userText(err) != "the name alpha/proj belongs to a falar link" {
		t.Fatalf("rename onto a linked name from another directory: %v", err)
	}
}

// A link made from a numbered name stays reachable: after its holder ends,
// a new session in the link's directory takes that name, and a session
// there can be renamed onto it.
func TestLinkedNumberedNameTaken(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	dir := mkdir(t, "proj")
	s1, s2 := a.register(dir), a.register(dir)
	if s1.Name != "alpha/proj" || s2.Name != "alpha/proj-2" {
		t.Fatalf("names %q %q", s1.Name, s2.Name)
	}
	link := putTestLink(t, a, "to beta", s2.Name, resolveDir(dir), false)
	if err := a.d.store.EndSession(s2.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := a.d.store.EndSession(s1.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	linkIn(t, a, link, 1, "waited")
	s3 := a.register(dir)
	if s3.Name != "alpha/proj-2" {
		t.Fatalf("next session from the link's directory: %q", s3.Name)
	}
	if ms := readLink(t, a, s3); len(ms) != 1 || ms[0].Text != "waited" {
		t.Fatalf("holder read: %+v", ms)
	}
	if s4 := a.register(dir); s4.Name != "alpha/proj" {
		t.Fatalf("the session after it: %q", s4.Name)
	}

	s5 := a.register(dir)
	if err := a.d.store.EndSession(s3.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	other := a.register(mkdir(t, "other", "proj"))
	if _, err := a.d.rename(bg, RenameReq{Session: other.ID, Name: "proj-2"}); userText(err) != "the name alpha/proj-2 belongs to a falar link" {
		t.Fatalf("rename from another directory: %v", err)
	}
	if got, err := a.d.rename(bg, RenameReq{Session: s5.ID, Name: "proj-2"}); err != nil || got.Name != "alpha/proj-2" {
		t.Fatalf("rename in the link's directory: %+v %v", got, err)
	}
}

// sameName gives the live session id a name another live session holds,
// as sessions started before names were numbered can have.
func sameName(t *testing.T, n *node, id, name string) {
	t.Helper()
	s, _, err := n.d.store.Session(id)
	if err != nil {
		t.Fatal(err)
	}
	s.Name = name
	if err := n.d.store.UpsertSession(s); err != nil {
		t.Fatal(err)
	}
	_ = n.d.push(bg, s)
}

func TestDuplicateNamesNumbered(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	dir := mkdir(t, "proj")
	s1, s2, s3 := a.register(dir), a.register(dir), a.register(dir)
	if s1.Name != "alpha/proj" || s2.Name != "alpha/proj-2" || s3.Name != "alpha/proj-3" {
		t.Fatalf("names %q %q %q", s1.Name, s2.Name, s3.Name)
	}
	if rs, _ := tn.relay.session(s2.ID); rs.Name != "alpha/proj-2" {
		t.Fatalf("relay name %q", rs.Name)
	}
	if o := a.register(mkdir(t, "other", "proj")); o.Name != "alpha/proj-4" {
		t.Fatalf("same base name, other directory: %q", o.Name)
	}
	if err := a.d.store.EndSession(s1.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if s := a.register(dir); s.Name != "alpha/proj" {
		t.Fatalf("after the holder ended: %q", s.Name)
	}

	if _, err := a.d.rename(bg, RenameReq{Session: s3.ID, Name: "proj-2"}); userText(err) != "another live session on this device is named alpha/proj-2" {
		t.Fatalf("rename onto a held name: %v", err)
	}
	if got, err := a.d.rename(bg, RenameReq{Session: s3.ID, Name: "proj-3"}); err != nil || got.Name != "alpha/proj-3" {
		t.Fatalf("rename onto its own name: %+v %v", got, err)
	}
	if _, err := a.d.rename(bg, RenameReq{Session: s2.ID, Name: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	if got, err := a.d.rename(bg, RenameReq{Session: s3.ID, Name: "proj-2"}); err != nil || got.Name != "alpha/proj-2" {
		t.Fatalf("rename onto a freed name: %+v %v", got, err)
	}

	// A revived session whose name another live session took meanwhile.
	rev := mkdir(t, "rev")
	hid := randomHex(8)
	pid := int(30000 + nextHookPID.Add(1))
	start := claudeStart(pid, hid, "startup")
	start.Workdir = rev
	old := a.hook(start)
	end := claudeEnd(pid, hid, "other")
	end.Workdir = rev
	a.hook(end)
	if taker := a.register(rev); taker.Name != old.Name {
		t.Fatalf("taker %q", taker.Name)
	}
	resume := claudeStart(pid+1, hid, "resume")
	resume.Workdir = rev
	if got := a.hook(resume); got.ID != old.ID || got.Name != old.Name+"-2" {
		t.Fatalf("revived: %+v", got)
	}
}

func TestLinkNameReservedDuringInvite(t *testing.T) {
	p := newLinkPair(t, nil)
	s, _, _ := p.na.d.store.Session(p.sa.ID)
	var during atomic.Value
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == linkStepCreate {
			during.Store(p.na.register(s.Dir).Name)
		}
		return nil
	})
	p.invite("to beta")
	if got, _ := during.Load().(string); got != s.Name+"-2" {
		t.Fatalf("a session started during the invite is named %q", got)
	}
}

func TestLinkNameOtherDirNumbered(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	acme, globex := mkdir(t, "acme", "api"), mkdir(t, "globex", "api")
	link := putTestLink(t, a, "acme", "alpha/api", resolveDir(acme), false)
	linkIn(t, a, link, 1, "for acme")
	s := a.register(globex)
	if s.Name != "alpha/api-2" {
		t.Fatalf("session from another directory: %q", s.Name)
	}
	if n := a.unread(s.ID); n != 0 {
		t.Fatal("a session from another directory reads the link")
	}
	putTestLink(t, a, "second", "alpha/api-2", resolveDir(acme), false)
	if s2 := a.register(mkdir(t, "initech", "api")); s2.Name != "alpha/api-3" {
		t.Fatalf("past a linked numbered name: %q", s2.Name)
	}
	// A revived session from the other directory is numbered too.
	hid := randomHex(8)
	pid := int(30000 + nextHookPID.Add(1))
	start := claudeStart(pid, hid, "startup")
	start.Workdir = globex
	rs := a.hook(start)
	if rs.Name != "alpha/api-4" {
		t.Fatalf("hook session: %q", rs.Name)
	}
	if err := a.d.store.EndSession(rs.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	rs.Name = "alpha/api"
	rs.EndedAt = time.Now()
	if err := a.d.store.UpsertSession(rs); err != nil {
		t.Fatal(err)
	}
	resume := claudeStart(pid+1, hid, "resume")
	resume.Workdir = globex
	if got := a.hook(resume); got.ID != rs.ID || got.Name == "alpha/api" {
		t.Fatalf("revived from another directory: %+v", got)
	}
}

func TestLinkHolderTakeover(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	dir := mkdir(t, "proj")
	s1 := a.register(dir)
	link := putTestLink(t, a, "to beta", s1.Name, resolveDir(dir), false)
	if err := a.d.store.EndSession(s1.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	linkIn(t, a, link, 1, "waited")
	s2 := a.register(dir)
	if s2.Name != "alpha/proj" {
		t.Fatalf("next session from the link's directory: %q", s2.Name)
	}
	ms := readLink(t, a, s2)
	if len(ms) != 1 || ms[0].Text != "waited" || ms[0].Link != "to beta" {
		t.Fatalf("takeover read: %+v", ms)
	}
	linkIn(t, a, link, 2, "later")
	if _, err := a.d.rename(bg, RenameReq{Session: s2.ID, Name: "elsewhere"}); err != nil {
		t.Fatal(err)
	}
	if n := a.unread(s2.ID); n != 0 {
		t.Fatal("a session renamed away still holds the link")
	}
}

func TestRevivedElsewhereNumbered(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	acme, globex := mkdir(t, "acme", "api"), mkdir(t, "globex", "api")
	hid := randomHex(8)
	pid := int(30000 + nextHookPID.Add(1))
	start := claudeStart(pid, hid, "startup")
	start.Workdir = acme
	old := a.hook(start)
	putTestLink(t, a, "acme", old.Name, resolveDir(acme), false)
	end := claudeEnd(pid, hid, "other")
	end.Workdir = acme
	a.hook(end)
	resume := claudeStart(pid+1, hid, "resume")
	resume.Workdir = globex
	got := a.hook(resume)
	if got.ID != old.ID || got.Name == old.Name || got.Dir != resolveDir(globex) {
		t.Fatalf("revived in another directory: %+v", got)
	}
}

func TestRevivedSessionNumbered(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	dir := mkdir(t, "proj")
	hid := randomHex(8)
	pid := int(30000 + nextHookPID.Add(1))
	start := claudeStart(pid, hid, "startup")
	start.Workdir = dir
	old := a.hook(start)
	end := claudeEnd(pid, hid, "other")
	end.Workdir = dir
	a.hook(end)
	holder := a.register(dir)
	if holder.Name != old.Name {
		t.Fatalf("holder %q", holder.Name)
	}
	putTestLink(t, a, "to beta", holder.Name, resolveDir(dir), false)
	resume := claudeStart(pid+1, hid, "resume")
	resume.Workdir = dir
	if got := a.hook(resume); got.ID != old.ID || got.Name != old.Name+"-2" {
		t.Fatalf("revived: %+v", got)
	}
}

func TestSessionDirFilled(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	dir := mkdir(t, "proj")
	s := a.register(dir)
	if got := a.stored(s.ID).Dir; got != resolveDir(dir) || got == "" {
		t.Fatalf("new session dir %q", got)
	}
	// A session from before directories were kept.
	pid := int(30000 + nextHookPID.Add(1))
	hid := randomHex(8)
	start := claudeStart(pid, hid, "startup")
	start.Workdir = dir
	old := a.hook(start)
	old.Dir = ""
	if err := a.d.store.UpsertSession(old); err != nil {
		t.Fatal(err)
	}
	_, err := a.d.inviteLink(bg, LinkInviteReq{Session: old.ID, Dir: sessDir(a, old.ID), Label: "early"})
	if !strings.Contains(userText(err), "has not reported its directory yet; try again after its next turn") {
		t.Fatalf("invite before the directory is known: %v", err)
	}
	other := HookEvent{Event: HookUserPromptSubmit, Harness: api.HarnessClaudeCode, HarnessPID: pid, HarnessSessionID: hid, Workdir: mkdir(t, "elsewhere")}
	a.hook(other)
	if got := a.stored(old.ID).Dir; got != "" {
		t.Fatalf("dir from a hook in another directory: %q", got)
	}
	same := other
	same.Workdir = dir
	a.hook(same)
	if got := a.stored(old.ID).Dir; got != resolveDir(dir) {
		t.Fatalf("dir from the next hook: %q", got)
	}
	if _, err := a.d.register(bg, Register{HarnessPID: 4242, Harness: api.HarnessClaudeCode, Workdir: "relative/proj"}); userText(err) != "invalid working directory" {
		t.Fatalf("relative register: %v", err)
	}
	if _, err := a.d.hookSession(bg, HookEvent{Event: HookUserPromptSubmit, Harness: api.HarnessClaudeCode, HarnessPID: pid,
		HarnessSessionID: hid, Workdir: "relative"}); err == nil {
		t.Fatal("a hook with a relative directory was taken")
	}
	if ls, err := a.d.register(bg, Register{HarnessPID: 4243, Harness: api.HarnessClaudeCode}); err != nil || a.stored(ls.ID).Dir != "" {
		t.Fatalf("empty working directory: %+v %v", ls, err)
	}
}

func TestSessionDirResolved(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	projA, projB := mkdir(t, "a", "proj"), mkdir(t, "b", "proj")
	cur := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(projA, cur); err != nil {
		t.Fatal(err)
	}
	via, direct := a.register(cur), a.register(projA)
	if a.stored(via.ID).Dir != a.stored(direct.ID).Dir {
		t.Fatalf("dirs %q and %q", a.stored(via.ID).Dir, a.stored(direct.ID).Dir)
	}
	putTestLink(t, a, "to beta", via.Name, a.stored(via.ID).Dir, false)
	if err := a.d.store.EndSession(via.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := a.d.store.EndSession(direct.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cur); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(projB, cur); err != nil {
		t.Fatal(err)
	}
	if s := a.register(cur); s.Name == via.Name {
		t.Fatalf("a session in the re-pointed directory took the linked name %q", s.Name)
	}
}

func TestNumberedNameTooLong(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	label := strings.Repeat("p", 64-len("alpha/"))
	dir := mkdir(t, label)
	s1 := a.register(dir)
	if s1.Name != "alpha/"+label {
		t.Fatalf("first %q", s1.Name)
	}
	putTestLink(t, a, "to beta", s1.Name, resolveDir(dir), false)
	s2 := a.register(dir)
	if s2.Name != "alpha/"+s2.ID[:8] {
		t.Fatalf("numbered past the name limit: %q", s2.Name)
	}
}

// TestUserEndOutlivesARequest: a request of the session that read it
// before the user ended it does not bring it back.
func TestUserEndOutlivesARequest(t *testing.T) {
	tn := newNet(t, "alpha")
	n := tn.nodes[0]
	id := n.register("/w").ID
	before := n.stored(id)
	if _, err := n.d.endSession(bg, id); err != nil {
		t.Fatal(err)
	}
	n.d.touch(before)
	if s := n.stored(id); !s.UserEnded || s.EndedAt.IsZero() {
		t.Errorf("the session the user ended is live again: user ended %v, ended at %v", s.UserEnded, s.EndedAt)
	}
}

// TestTouchKeepsARename: neither does it take back what else changed since.
func TestTouchKeepsARename(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	id := n.register("/w").ID
	before := n.stored(id)
	if _, err := n.d.rename(bg, RenameReq{Session: id, Name: "other"}); err != nil {
		t.Fatal(err)
	}
	before.Status = api.StatusIdle
	n.d.touch(before)
	if s := n.stored(id); s.Name != "alpha/other" || s.Status != api.StatusActive {
		t.Errorf("after a touch: %+v", s)
	}
}

// idle marks the session id idle here and at the relay.
func idle(t *testing.T, tn *testNet, n *node, id string) {
	t.Helper()
	s := n.stored(id)
	s.Status, s.LastActive = api.StatusIdle, s.LastActive.Add(-activeWindow)
	if err := n.d.store.UpsertSession(s); err != nil {
		t.Fatal(err)
	}
	if err := n.d.push(bg, s); err != nil {
		t.Fatal(err)
	}
	// The report a node makes after its start may still arrive with the old status.
	eventually(t, "the idle session at the relay", func() bool { rs, _ := tn.relay.session(id); return rs.Status == api.StatusIdle })
}

// holdReports keeps the relay from answering that session id is active until
// the returned function is called; held closes with the first such report.
// Other reports pass, since every node reports its sessions again after its start.
func holdReports(t *testing.T, tn *testNet, id string) (held <-chan struct{}, goOn func()) {
	t.Helper()
	ch, open := make(chan struct{}), make(chan struct{})
	first := sync.OnceFunc(func() { close(ch) })
	tn.relay.setPutHook(func(s api.Session) {
		if s.ID == id && s.Status == api.StatusActive {
			first()
			<-open
		}
	})
	goOn = sync.OnceFunc(func() { close(open) })
	t.Cleanup(goOn)
	return ch, goOn
}

// A send, a send of files, a send over a link and a read do not wait until
// the relay answers the report that the session is active again.
func TestSendDoesNotWaitForSessionReport(t *testing.T) {
	check := func(t *testing.T, tn *testNet, n *node, id string, call func()) {
		t.Helper()
		idle(t, tn, n, id)
		held, goOn := holdReports(t, tn, id)
		done := make(chan struct{})
		go func() { defer close(done); call() }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			goOn()
			<-done
			t.Fatal("the call waits for the report")
		}
		select {
		case <-held:
		case <-time.After(15 * time.Second):
			t.Fatal("no report that the session is active")
		}
		if rs, _ := tn.relay.session(id); rs.Status != api.StatusIdle {
			t.Fatalf("relay status %q before it answered", rs.Status)
		}
		goOn()
		eventually(t, "the report", func() bool { rs, _ := tn.relay.session(id); return rs.Status == api.StatusActive })
	}
	t.Run("message", func(t *testing.T) {
		t.Parallel()
		tn, a, sa, b, sb := newPair(t, nil)
		check(t, tn, a, sa.ID, func() {
			res, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: "hi"})
			if err != nil {
				t.Error(err)
				return
			}
			if _, ok, err := a.d.store.SignedByID(res.ID); err != nil || !ok {
				t.Errorf("the message is not stored: %v", err)
			}
		})
		eventually(t, "the message", func() bool { return b.unread(sb.ID) == 1 })
	})
	t.Run("files", func(t *testing.T) {
		t.Parallel()
		tn, a, sa, b, sb := newPair(t, nil)
		file := writeFile(t, t.TempDir(), "f.txt", []byte("f"))
		check(t, tn, a, sa.ID, func() {
			if _, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Files: []string{file}}); err != nil {
				t.Error(err)
			}
		})
		eventually(t, "the file", func() bool { return b.unread(sb.ID) == 1 })
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		p := newLinkPair(t, nil)
		id := p.active(false, false)
		check(t, p.a, p.na, p.sa.ID, func() {
			if _, err := p.send(p.na, p.sa, id, "hi"); err != nil {
				t.Error(err)
			}
		})
		eventually(t, "the message", func() bool { return p.nb.unread(p.sb.ID) == 1 })
	})
	t.Run("read", func(t *testing.T) {
		t.Parallel()
		tn, a, sa, _, _ := newPair(t, nil)
		check(t, tn, a, sa.ID, func() {
			if _, err := a.d.read(bg, ReadReq{Session: sa.ID}); err != nil {
				t.Error(err)
			}
		})
	})
}

// A rename or an end while an older report is under way stands at the
// relay, whichever arrives last.
func TestOlderReportDoesNotUndo(t *testing.T) {
	older := map[string]func(*node, string){
		"touch":       func(n *node, id string) { n.d.touch(n.stored(id)) },
		"maintenance": func(n *node, id string) { s := n.stored(id); go func() { _ = n.d.push(bg, s) }() },
	}
	for name, change := range map[string]func(*node, string) error{
		"rename": func(n *node, id string) error {
			_, err := n.d.rename(bg, RenameReq{Session: id, Name: "other"})
			return err
		},
		"end": func(n *node, id string) error { _, err := n.d.endSession(bg, id); return err },
	} {
		for from, report := range older {
			t.Run(name+" after "+from, func(t *testing.T) {
				t.Parallel()
				tn := newNet(t, "alpha")
				n := tn.nodes[0]
				id := n.register("/w").ID
				idle(t, tn, n, id)
				var first atomic.Bool
				held, open := make(chan struct{}), make(chan struct{})
				tn.relay.setPutHook(func(api.Session) {
					if first.CompareAndSwap(false, true) {
						close(held)
						<-open
					}
				})
				report(n, id)
				<-held
				if err := change(n, id); err != nil {
					t.Fatal(err)
				}
				close(open)
				time.Sleep(200 * time.Millisecond) // the older report lands
				want := n.stored(id)
				eventually(t, "the change at the relay", func() bool {
					rs, _ := tn.relay.session(id)
					return rs.Name == want.Name && rs.Status == want.Status
				})
			})
		}
	}
}

// The relay takes messages only from sessions it knows. One it does not
// know is reported before the message counts as refused.
func TestUnknownSessionReportedBeforeRefusal(t *testing.T) {
	forget := func(tn *testNet, id string) {
		tn.relay.mu.Lock()
		defer tn.relay.mu.Unlock()
		delete(tn.relay.sessions, id)
	}
	setup := func(t *testing.T) (*testNet, *node, LocalSession, *node, LocalSession) {
		tn, a, sa, b, sb := newPair(t, func(c *config) { c.releaseSpread = time.Millisecond })
		a.knows(sb.ID)
		tn.relay.setSendHook(func(_ devicekey.ID, e envelope.Envelope) *sendAnswer {
			if _, ok := tn.relay.session(headerOf(t, e).FromSession); !ok {
				return &sendAnswer{code: api.CodeBadRequest}
			}
			return nil
		})
		forget(tn, sa.ID)
		return tn, a, sa, b, sb
	}
	t.Run("reported", func(t *testing.T) {
		t.Parallel()
		_, a, sa, b, sb := setup(t)
		if res := send(t, a, sa.ID, sb.ID, "hi"); res.Status != SendSent {
			t.Fatalf("send: %+v", res)
		}
		eventually(t, "the message", func() bool { return b.unread(sb.ID) == 1 })
	})
	t.Run("the report gets no answer", func(t *testing.T) {
		t.Parallel()
		tn, a, sa, b, sb := setup(t)
		tn.relay.setPutHook(func(api.Session) { panic(http.ErrAbortHandler) })
		forget(tn, sa.ID) // a report of the start may have come in before the hook
		if res := send(t, a, sa.ID, sb.ID, "hi"); res.Status != SendQueued {
			t.Fatalf("send: %+v, want it queued", res)
		}
		tn.relay.setPutHook(nil)
		eventually(t, "the message", func() bool { return b.unread(sb.ID) == 1 })
	})
	t.Run("all within the time the row is held", func(t *testing.T) {
		t.Parallel()
		tn, a, sa, _, sb := setup(t)
		tn.relay.setSendHook(func(devicekey.ID, envelope.Envelope) *sendAnswer {
			time.Sleep(8 * time.Second)
			return &sendAnswer{code: api.CodeBadRequest}
		})
		holdReports(t, tn, sa.ID)
		began := time.Now()
		if res := send(t, a, sa.ID, sb.ID, "hi"); res.Status != SendQueued {
			t.Fatalf("send: %+v, want it queued", res)
		}
		if took := time.Since(began); took >= inlineHold-time.Second {
			t.Fatalf("took %v, the sender loop may post the row after %v", took, inlineHold)
		}
	})
}

// A list whose connection is lost is read once more, so the send works.
func TestSendRepeatsLostSessionList(t *testing.T) {
	for _, lost := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d lost", lost), func(t *testing.T) {
			t.Parallel()
			tn, a, sa, _, sb := newPair(t, nil)
			a.knows(sb.ID)
			a.d.dropPeers()
			var reads atomic.Int64
			tn.relay.mu.Lock()
			tn.relay.sessionsCut = lost
			tn.relay.sessionsHook = func(l []api.Session) []api.Session { reads.Add(1); return l }
			tn.relay.mu.Unlock()
			_, err := a.d.send(bg, SendReq{FromSession: sa.ID, To: sb.ID, Text: "hi"})
			if (err == nil) != (lost == 1) {
				t.Fatalf("send: %v", err)
			}
			if got := reads.Load(); got != 2 {
				t.Fatalf("%d reads, want 2", got)
			}
		})
	}
}

// A report that got no answer is made again on the reconnect.
func TestReportRepeatedOnReconnect(t *testing.T) {
	t.Parallel()
	tn := newNetWith(t, func(c *config) { c.releaseSpread = time.Millisecond }, "alpha")
	n := tn.nodes[0]
	id := n.register("/w").ID
	eventually(t, "the stream", func() bool { return n.d.status().Connected })
	idle(t, tn, n, id)
	tn.relay.setPutHook(func(api.Session) { panic(http.ErrAbortHandler) })
	n.d.touch(n.stored(id))
	eventually(t, "the failed report", func() bool { return n.d.releases.reports.len() == 1 })
	tn.relay.setPutHook(nil)
	reconnect(t, tn, n)
	eventually(t, "the report", func() bool { rs, _ := tn.relay.session(id); return rs.Status == api.StatusActive })
}
