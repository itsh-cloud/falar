package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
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
