package daemon

import (
	"context"
	"errors"
	"fmt"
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
	"falar.dev/falar/protocol/filecrypt"
)

// wakeRig records what the wakes of a test net do: the Codex runs and the
// gap timers, which the test fires.
type wakeRig struct {
	clk   *testClock
	calls string // what the fake codex records

	mu     sync.Mutex
	runs   []codexRun
	runErr error
	timers []gapTimer
}

type codexRun struct{ bin, codexHome, thread, notice string }

type gapTimer struct {
	d time.Duration
	f func()
}

// fakeCodex puts a codex that only records its arguments, working
// directory and environment into a file first on PATH, and returns that
// file's path.
func fakeCodex(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "calls")
	script := "#!/bin/sh\n{ for a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done; printf 'pwd=%s\\n' \"$(pwd -P)\"; " +
		"printf 'home=%s\\n' \"$CODEX_HOME\"; printf 'token=%s\\n' \"$CLAUDE_CODE_MESSAGING_TOKEN\"; } >> '" + out + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "codex"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return out
}

// wakeNet is a net on a pinned test clock whose first node records its
// Codex runs and gap timers in the returned rig, unless real is set.
func wakeNet(t *testing.T, real bool, tweak func(*config), names ...string) (*testNet, *wakeRig) {
	t.Helper()
	rig := &wakeRig{clk: &testClock{}, calls: fakeCodex(t)}
	rig.clk.pin()
	tn := newNetWith(t, func(c *config) {
		c.now = rig.clk.now
		c.afterFunc = func(d time.Duration, f func()) {
			rig.mu.Lock()
			rig.timers = append(rig.timers, gapTimer{d, f})
			rig.mu.Unlock()
		}
		c.codexQueue = nil
		if !real {
			c.codexQueue = func(_ context.Context, bin, codexHome, thread, notice string) error {
				rig.mu.Lock()
				defer rig.mu.Unlock()
				rig.runs = append(rig.runs, codexRun{bin, codexHome, thread, notice})
				return rig.runErr
			}
		}
		if tweak != nil {
			tweak(c)
		}
	}, names...)
	return tn, rig
}

func (r *wakeRig) runCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.runs)
}

// fire runs the gap timers set so far.
func (r *wakeRig) fire() []time.Duration {
	r.mu.Lock()
	ts := r.timers
	r.timers = nil
	r.mu.Unlock()
	var ds []time.Duration
	for _, t := range ts {
		ds = append(ds, t.d)
		t.f()
	}
	return ds
}

// waiter is a falar mcp waiting in /sessions/wake.
type waiter struct {
	ch   chan WakeAnswer
	done atomic.Bool
}

func (h *testSession) waitWake() *waiter {
	h.n.t.Helper()
	ctx, cancel := context.WithCancel(bg)
	h.n.t.Cleanup(cancel)
	w := &waiter{ch: make(chan WakeAnswer, 1)}
	d := h.n.d
	go func() {
		a, _ := d.wakeWait(ctx, WakeWait{Session: h.falar})
		w.done.Store(true)
		w.ch <- a
	}()
	eventually(h.n.t, "the wake wait", func() bool {
		d.turnMu.Lock()
		defer d.turnMu.Unlock()
		return len(d.wakeWaiters[h.falar]) > 0 || w.done.Load()
	})
	return w
}

func (w *waiter) woken(t *testing.T) WakeAnswer {
	t.Helper()
	select {
	case a := <-w.ch:
		if !a.Wake {
			t.Fatalf("the wait ended without a wake: %+v", a)
		}
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("no wake")
	}
	return WakeAnswer{}
}

// notWoken checks that no wake came. A wake reaches the waiter from its
// own goroutine, so the check gives it a moment.
func (w *waiter) notWoken(t *testing.T) {
	t.Helper()
	select {
	case a := <-w.ch:
		t.Fatalf("woken: %+v", a)
	case <-time.After(200 * time.Millisecond):
	}
}

// woke reports whether a wake of the session was decided. checkWake
// decides it before the Codex run starts in its own goroutine.
func (h *testSession) woke() bool { return h.turn().streak > 0 }

// idle ends the session's turn.
func (h *testSession) idle() { h.send(HookStop) }

// noticeTurn is the turn a wake notice starts.
func (h *testSession) noticeTurn() {
	h.sendWith(HookUserPromptSubmit, func(e *HookEvent) { e.NoticeTurn = true })
}

func (h *testSession) wakeMode() string {
	h.n.t.Helper()
	for _, s := range h.n.d.status().Sessions {
		if s.ID == h.falar {
			return s.Wake
		}
	}
	h.n.t.Fatalf("session %s not in the status", h.falar)
	return ""
}

func TestWakeIdleClaude(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	w := h.waitWake()
	if m := h.wakeMode(); m != WakeInbox {
		t.Fatalf("wake mode %q", m)
	}
	sb := b.register("/w")
	send(t, b, sb.ID, h.falar, "wake up")
	if got := w.woken(t); got.Unread != 1 {
		t.Fatalf("answer %+v", got)
	}
}

func TestWakeAfterStopWithUnread(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "during the turn")
	w.notWoken(t)
	h.idle()
	w.woken(t)
}

func TestWakeAfterFileLands(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	w := h.waitWake()
	release := tn.relay.blobs.holdDownloads(nil)
	sb := b.register("/w")
	sendFiles(t, b, sb.ID, h.falar, "a file", writeFile(t, t.TempDir(), "f.txt", []byte("data")))
	eventually(t, "the file message to arrive", func() bool {
		ps, err := a.d.store.PendingFiles(time.Now().Add(1000 * time.Hour))
		return err == nil && len(ps) == 1
	})
	w.notWoken(t)
	if n := a.unread(h.falar); n != 0 {
		t.Fatalf("unread %d before the file landed", n)
	}
	release()
	if got := w.woken(t); got.Unread != 1 {
		t.Fatalf("answer %+v", got)
	}
}

func TestWakeFileLandsAfterOtherSender(t *testing.T) {
	tn, rig := wakeNet(t, false, noFetch, "alpha", "beta", "gamma")
	a, b, c := tn.nodes[0], tn.nodes[1], tn.nodes[2]
	x := newCodex(a, thread1)
	x.send(HookUserPromptSubmit)
	x.idle()
	a.deliverIn(x.falar, "s-a", b.id, "file", filecrypt.Ref{Name: "f.txt", Size: 3, BlobID: "blob1"})
	if x.woke() {
		t.Fatal("woken for a message whose file is pending")
	}
	a.deliverIn(x.falar, "s-c", c.id, "text")
	eventually(t, "the first wake", func() bool { return rig.runCount() == 1 })
	x.noticeTurn()
	if res, err := a.d.read(bg, ReadReq{Session: x.falar}); err != nil || len(res.Messages) != 1 || res.Messages[0].Text != "text" {
		t.Fatalf("read %+v %v", res, err)
	}
	x.idle()
	rig.clk.add(firstWakeGap)
	a.landAll(x.falar)
	eventually(t, "the wake for the landed file", func() bool { return rig.runCount() == 2 })
	x.noticeTurn()
	if got := x.send(HookStop); !got.Block {
		t.Fatalf("the stop did not block for the landed file: %+v", got)
	}
	if got := x.send(HookStop); got.Block {
		t.Fatalf("a second stop blocked: %+v", got)
	}
}

func TestWakeRevivedMode(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	a.hook(claudeStart(5701, "c-rv", "startup"))
	a.hook(HookEvent{Event: HookUserPromptSubmit, Harness: api.HarnessClaudeCode, HarnessPID: 5701, HarnessSessionID: "c-rv", PermissionMode: "default"})
	a.hook(claudeEnd(5701, "c-rv", "other"))
	h := &testSession{n: a, harness: api.HarnessClaudeCode, pid: 5702, id: "c-rv"}
	h.falar = a.hook(claudeStart(5702, "c-rv", "resume")).ID
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "one")
	w.notWoken(t)
	h.send(HookUserPromptSubmit)
	h.idle()
	w.woken(t)
	h.sendWith(HookUserPromptSubmit, func(e *HookEvent) { e.PermissionMode = modeBypass })
	if m := h.wakeMode(); m != WakeBypass {
		t.Fatalf("wake mode %q, want bypass", m)
	}

	// Revived by a register alone, it waits for a hook.
	a.hook(claudeEnd(5702, "c-rv", "other"))
	ls := a.mustRegister(Register{HarnessPID: 5703, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-rv"})
	r := &testSession{n: a, harness: api.HarnessClaudeCode, pid: 5703, id: "c-rv", falar: ls.ID}
	w = r.waitWake()
	a.deliverIn(r.falar, "s-b", b.id, "two")
	w.notWoken(t)
	if m := r.wakeMode(); m != WakeNone {
		t.Fatalf("wake mode %q, want none", m)
	}
}

func TestWakeNotInTurn(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h, x := newClaude(a), newCodex(a, thread1)
	h.send(HookUserPromptSubmit)
	x.send(HookUserPromptSubmit)
	w := h.waitWake()
	for _, s := range []*testSession{h, x} {
		a.deliverIn(s.falar, "s-b", b.id, "x")
		s.send(HookPostToolUse)
		a.deliverIn(s.falar, "s-b", b.id, "y")
	}
	w.notWoken(t)
	if x.woke() {
		t.Fatal("a Codex session was woken during a turn")
	}
}

func TestWakeOutstanding(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "one")
	w.woken(t)
	w = h.waitWake()
	rig.clk.add(2 * firstWakeGap)
	a.deliverIn(h.falar, "s-b", b.id, "two")
	w.notWoken(t)
	h.noticeTurn()
	h.idle()
	w.woken(t)
}

func TestWakeDeferredPastGap(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "one")
	w.woken(t)
	h.noticeTurn()
	h.idle()
	w = h.waitWake()
	rig.clk.add(firstWakeGap / 2)
	a.deliverIn(h.falar, "s-b", b.id, "two")
	w.notWoken(t)
	rig.clk.add(firstWakeGap / 2)
	if ds := rig.fire(); !slices.Equal(ds, []time.Duration{firstWakeGap / 2}) {
		t.Fatalf("gap timers %v", ds)
	}
	w.woken(t)
}

func TestWakeBudget(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	for i, gap := range []time.Duration{60, 120, 240, 480, 960} {
		w := h.waitWake()
		a.deliverIn(h.falar, "s-b", b.id, fmt.Sprintf("m%d", i))
		w.woken(t)
		if got := h.turn().nextAllowed.Sub(rig.clk.now()); got.Round(time.Second) != gap*time.Second {
			t.Fatalf("gap after wake %d: %v, want %vs", i+1, got, gap)
		}
		h.noticeTurn()
		h.idle()
		rig.clk.add(gap * time.Second)
	}
	if m := h.wakeMode(); m != WakePaused {
		t.Fatalf("wake mode %q after 5 wakes", m)
	}
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "sixth")
	w.notWoken(t)
	h.noticeTurn()
	h.idle()
	w.notWoken(t)
	h.send(HookUserPromptSubmit)
	h.idle()
	w.woken(t)
	if m := h.wakeMode(); m == WakePaused {
		t.Fatal("still paused after a user prompt")
	}
}

func TestWakeNoHooks(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	ls := a.mustRegister(Register{HarnessPID: 5801, Harness: api.HarnessClaudeCode, HarnessSessionID: "c-nh"})
	h := &testSession{n: a, harness: api.HarnessClaudeCode, pid: 5801, id: "c-nh", falar: ls.ID}
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "x")
	w.notWoken(t)
	cx := a.mustRegister(Register{HarnessPID: 6000, Harness: api.HarnessCodex, HarnessSessionID: thread1, MCPPID: 7301})
	a.deliverIn(cx.ID, "s-b", b.id, "x")
	if (&testSession{n: a, falar: cx.ID}).woke() {
		t.Fatal("a Codex session without hooks was woken")
	}
}

func TestWakeAfterRestart(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	a.restart()
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "after the restart")
	w.woken(t)
}

func TestWakeOnWaitArrival(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	a.deliverIn(h.falar, "s-b", b.id, "nobody waits")
	if m := h.wakeMode(); m != WakeNone {
		t.Fatalf("wake mode %q without a wait", m)
	}
	h.waitWake().woken(t)
}

func TestWakeBypass(t *testing.T) {
	for _, allow := range []bool{false, true} {
		tn, _ := wakeNet(t, false, func(c *config) { c.wakeBypass = allow }, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		bp, unknown := newClaude(a), newClaude(a)
		bp.sendWith(HookUserPromptSubmit, func(e *HookEvent) { e.PermissionMode = modeBypass })
		bp.sendWith(HookStop, func(e *HookEvent) { e.PermissionMode = modeBypass })
		unknown.sendWith(HookStop, func(e *HookEvent) { e.PermissionMode = "" })
		wb, wu := bp.waitWake(), unknown.waitWake()
		a.deliverIn(bp.falar, "s-b", b.id, "x")
		a.deliverIn(unknown.falar, "s-b", b.id, "x")
		wu.notWoken(t)
		if m := unknown.wakeMode(); m != WakeBypass {
			t.Fatalf("unknown mode: wake mode %q", m)
		}
		if !allow {
			wb.notWoken(t)
			if m := bp.wakeMode(); m != WakeBypass {
				t.Fatalf("bypass mode: wake mode %q", m)
			}
			continue
		}
		wb.woken(t)
	}
}

func TestWakeCodexQueue(t *testing.T) {
	t.Setenv("CLAUDE_CODE_MESSAGING_TOKEN", "secret-token")
	tn, rig := wakeNet(t, true, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	home := t.TempDir()
	x := newCodex(a, thread1)
	x.sendWith(HookUserPromptSubmit, func(e *HookEvent) { e.CodexHome = home })
	x.sendWith(HookStop, func(e *HookEvent) { e.CodexHome = home })
	a.deliverIn(x.falar, "s-b", b.id, "x")
	var got string
	eventually(t, "codex queue to run", func() bool {
		b, err := os.ReadFile(rig.calls)
		got = string(b)
		return err == nil && strings.Contains(got, "token=")
	})
	data, err := filepath.EvalSymlinks(a.dirs.Data)
	if err != nil {
		t.Fatal(err)
	}
	want := "arg=queue\narg=--thread=" + thread1 + "\narg=--message\narg=" + WakeNotice(1) +
		"\npwd=" + data + "\nhome=" + home + "\ntoken=\n"
	if got != want {
		t.Fatalf("codex ran with\n%s\nwant\n%s", got, want)
	}
}

func TestWakeCodexQueueFails(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	rig.runErr = errors.New("queue refused")
	x := newCodex(a, thread1)
	x.send(HookUserPromptSubmit)
	x.idle()
	a.deliverIn(x.falar, "s-b", b.id, "x")
	eventually(t, "the failed run to be logged", func() bool { return strings.Contains(a.log.String(), "cannot wake a Codex session") })
	rig.clk.add(maxWakeGap)
	x.idle()
	a.d.checkWake(x.falar)
	if n := rig.runCount(); n != 1 {
		t.Fatalf("%d runs, want 1: a failed wake was retried", n)
	}
	rig.mu.Lock()
	run := rig.runs[0]
	rig.mu.Unlock()
	if run.thread != thread1 || run.notice != WakeNotice(1) || run.codexHome != "" || filepath.Base(run.bin) != "codex" {
		t.Fatalf("run %+v", run)
	}
}

func TestWakeTwoThreads(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	x1, x2 := newCodex(a, thread1), newCodex(a, thread2)
	for _, x := range []*testSession{x1, x2} {
		x.send(HookUserPromptSubmit)
		x.idle()
	}
	a.deliverIn(x1.falar, "s-b", b.id, "to one")
	a.deliverIn(x2.falar, "s-b", b.id, "to two")
	a.deliverIn(x2.falar, "s-b", b.id, "to two again")
	eventually(t, "both wakes", func() bool { return rig.runCount() == 2 })
	time.Sleep(100 * time.Millisecond)
	rig.mu.Lock()
	defer rig.mu.Unlock()
	threads := []string{rig.runs[0].thread, rig.runs[1].thread}
	slices.Sort(threads)
	if len(rig.runs) != 2 || !slices.Equal(threads, []string{thread1, thread2}) {
		t.Fatalf("runs %+v", rig.runs)
	}
}

func TestWakeWaitTimeout(t *testing.T) {
	tn, _ := wakeNet(t, false, func(c *config) {
		c.waitTimer = func(time.Duration) <-chan time.Time { return time.After(50 * time.Millisecond) }
	}, "alpha")
	a := tn.nodes[0]
	h := newClaude(a)
	got, err := a.d.wakeWait(bg, WakeWait{Session: h.falar})
	if err != nil || got != (WakeAnswer{}) {
		t.Fatalf("timeout: %+v %v", got, err)
	}
	if _, err := a.d.wakeWait(bg, WakeWait{Session: "nonexistent"}); err == nil {
		t.Fatal("a wait for an unknown session was accepted")
	}
}

func TestWakeInStop(t *testing.T) {
	tn, _ := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h, x := newClaude(a), newCodex(a, thread1)
	for _, s := range []*testSession{h, x} {
		s.send(HookUserPromptSubmit)
		s.idle()
	}
	w := h.waitWake()
	setStop(t, a, true)
	a.deliverIn(h.falar, "s-b", b.id, "x")
	a.deliverIn(x.falar, "s-b", b.id, "x")
	w.notWoken(t)
	if x.woke() {
		t.Fatal("a Codex session was woken in a stop")
	}
}

// TestWakeAfterReadInTurn: a message is read in the turn its wake started,
// and the next one arrives before the check at the end of that turn reads
// the unread rows. It has its own wake.
func TestWakeAfterReadInTurn(t *testing.T) {
	var arrive atomic.Pointer[func()]
	tn, rig := wakeNet(t, false, func(c *config) {
		c.beforeWakeRows = func(string) {
			if f := arrive.Swap(nil); f != nil {
				(*f)()
			}
		}
	}, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	x := newCodex(a, thread1)
	x.send(HookUserPromptSubmit)
	x.idle()
	a.deliverIn(x.falar, "s-b", b.id, "one")
	eventually(t, "the first wake", func() bool { return rig.runCount() == 1 })
	x.noticeTurn()
	if res, err := a.d.read(asking, ReadReq{Session: x.falar}); err != nil || len(res.Messages) != 1 {
		t.Fatalf("read: %+v %v", res, err)
	}
	rig.clk.add(maxWakeGap)
	next := func() {
		in := store.Incoming{ID: randomHex(16), ToSession: x.falar, FromSession: "s-b", FromDevice: b.id,
			SentAt: sentAt, ReceivedAt: a.d.nowSecond(), Text: "two"}
		if ok, err := a.d.store.StoreIn(in); err != nil || !ok {
			t.Errorf("store a message: %v %v", ok, err)
		}
	}
	arrive.Store(&next)
	x.idle()
	eventually(t, "the second wake", func() bool { return rig.runCount() == 2 })
}

// TestWakeStopDuringCheck raises a stop between checkWake's first stop
// check and its read of the unread rows, and a message arrives after the
// stop: the session is not woken.
func TestWakeStopDuringCheck(t *testing.T) {
	for _, codex := range []bool{false, true} {
		name := "claude code"
		if codex {
			name = "codex"
		}
		t.Run(name, func(t *testing.T) {
			var seam stopBeforeRows
			var checks atomic.Int32
			tn, rig := wakeNet(t, false, func(c *config) {
				c.beforeWakeRows = func(session string) {
					checks.Add(1)
					seam.run(session)
				}
			}, "alpha", "beta")
			a := tn.nodes[0]
			seam.n, seam.from = a, tn.nodes[1].id
			if !codex {
				h := newClaude(a)
				h.send(HookUserPromptSubmit)
				h.idle()
				seam.target.Store(&h.falar)
				w := h.waitWake() // its check runs the hook
				w.notWoken(t)
			} else {
				x := newCodex(a, thread1)
				x.send(HookUserPromptSubmit)
				before := checks.Load()
				x.idle()
				// The check the turn's end queues must pass the hook first, so
				// the stop is raised in the check below.
				eventually(t, "the check after the turn", func() bool { return checks.Load() > before })
				seam.target.Store(&x.falar)
				a.d.checkWake(x.falar)
				if x.woke() || rig.runCount() != 0 {
					t.Fatal("a Codex session was woken in a stop")
				}
			}
			if !seam.fired.Load() {
				t.Fatal("the stop was not raised during the check")
			}
		})
	}
}

func TestWakeGapRearms(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	h := newClaude(a)
	h.send(HookUserPromptSubmit)
	h.idle()
	for i := range 2 {
		w := h.waitWake()
		a.deliverIn(h.falar, "s-b", b.id, fmt.Sprintf("m%d", i))
		w.woken(t)
		h.noticeTurn()
		h.idle()
		if i == 0 {
			rig.clk.add(firstWakeGap)
		}
	}
	// A 120 s gap timer is pending when a user prompt resets the budget.
	w := h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "deferred")
	w.notWoken(t)
	h.send(HookUserPromptSubmit)
	h.idle()
	w.woken(t)
	h.noticeTurn()
	h.idle()
	w = h.waitWake()
	a.deliverIn(h.falar, "s-b", b.id, "inside the new gap")
	w.notWoken(t)
	rig.clk.add(firstWakeGap)
	if ds := rig.fire(); !slices.Contains(ds, firstWakeGap) {
		t.Fatalf("gap timers %v, want one at %v", ds, firstWakeGap)
	}
	w.woken(t)
}

func TestCodexQueueOrphanedOutput(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	bin := filepath.Join(t.TempDir(), "codex")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 15 &\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err := codexQueue(t.TempDir())(bg, bin, "", thread1, WakeNotice(1))
	if took := time.Since(start); took > 8*time.Second || err != nil {
		t.Fatalf("a run that exited 0 with a grandchild holding the output: %v after %v", err, took)
	}
}

func TestLinkNoWakeByDefault(t *testing.T) {
	tn, rig := wakeNet(t, false, nil, "alpha")
	a := tn.nodes[0]
	c := newClaude(a)
	cLink := holdLink(t, c, "quiet claude", false)
	c.send(HookUserPromptSubmit)
	c.idle()
	w := c.waitWake()
	linkIn(t, a, cLink, 1, "no wake")
	w.notWoken(t)

	x := newCodex(a, thread1)
	xLink := holdLink(t, x, "quiet codex", false)
	x.send(HookUserPromptSubmit)
	linkIn(t, a, xLink, 1, "no wake")
	if got := x.send(HookStop); got.Block {
		t.Fatalf("a Codex stop blocked for a quiet link: %+v", got)
	}
	if rig.runCount() != 0 {
		t.Fatal("a quiet link woke Codex")
	}
	if got := x.send(HookUserPromptSubmit).Context; !strings.Contains(got, linkHeaderIntro) {
		t.Fatalf("no header for the quiet link: %q", got)
	}

	loud := newCodex(a, thread2)
	lLink := holdLink(t, loud, "loud", true)
	loud.send(HookUserPromptSubmit)
	linkIn(t, a, lLink, 1, "wake")
	if got := loud.send(HookStop); !got.Block || got.Reason != stopReason(1) {
		t.Fatalf("a loud link did not block the stop: %+v", got)
	}
	if got := loud.send(HookStop); got.Block {
		t.Fatal("the stop blocked twice")
	}
	// The stop that ends the turn checks for a wake, and no wake has run
	// yet for the message the first stop blocked for.
	eventually(t, "a wake", func() bool { return rig.runCount() == 1 })
	rig.mu.Lock()
	notice := rig.runs[0].notice
	rig.mu.Unlock()
	if notice != WakeNotice(1) {
		t.Fatalf("notice %q", notice)
	}
}
