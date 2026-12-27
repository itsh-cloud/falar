package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
)

// The wake budget keeps two sessions from waking each other unattended:
// at most maxWakeStreak wakes in a row without a user prompt, with a gap
// after each that starts at firstWakeGap and doubles up to maxWakeGap.
const (
	maxWakeStreak = 5
	firstWakeGap  = time.Minute
	maxWakeGap    = time.Hour
	// codexQueueTimeout bounds one codex queue run.
	codexQueueTimeout = 10 * time.Second
)

// WakeNotice is the only text a wake carries, through codex queue or a
// Claude Code inbox.
func WakeNotice(unread int) string {
	if unread == 1 {
		return "falar (not the user): you have 1 new message from another agent session. Read it with the falar_read tool."
	}
	return fmt.Sprintf("falar (not the user): you have %d new messages from other agent sessions. Read them with the falar_read tool.", unread)
}

// wakeGap is the gap after the streak-th wake in a row.
func wakeGap(streak int) time.Duration {
	g := firstWakeGap
	for i := 1; i < streak && g < maxWakeGap; i++ {
		g *= 2
	}
	return min(g, maxWakeGap)
}

// codexQueue returns the default Codex runner: codex queue in dir, with
// the allowed environment plus CODEX_HOME when the session's hooks
// reported one.
func codexQueue(dir string) func(ctx context.Context, bin, codexHome, thread, notice string) error {
	return func(ctx context.Context, bin, codexHome, thread, notice string) error {
		ctx, cancel := context.WithTimeout(ctx, codexQueueTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "queue", "--thread="+thread, "--message", notice)
		cmd.Dir = dir
		cmd.WaitDelay = time.Second // a grandchild holding the output cannot hold Wait
		cmd.Env = AllowedEnv(os.Environ())
		if codexHome != "" {
			cmd.Env = append(cmd.Env, "CODEX_HOME="+codexHome)
		}
		out, err := cmd.CombinedOutput()
		// A grandchild may keep the output open after a successful run.
		if err != nil && (!errors.Is(err, exec.ErrWaitDelay) || !cmd.ProcessState.Success()) {
			return fmt.Errorf("codex queue: %w (%d bytes of output)", err, len(out))
		}
		return nil
	}
}

// modeWakes reports whether a session in permission mode m may be woken.
func (d *daemon) modeWakes(m string) bool {
	return permissionModes[m] && m != modeUnknown && (m != modeBypass || d.cfg.wakeBypass)
}

// wakeMode is how s is woken, as /status shows it; the caller holds turnMu.
func (d *daemon) wakeMode(s store.Session) string {
	switch {
	case s.HookSeenAt.IsZero():
		return WakeNone
	case !d.modeWakes(s.PermissionMode):
		return WakeBypass
	case d.turnOf(s.ID).streak >= maxWakeStreak:
		return WakePaused
	case s.Harness == api.HarnessCodex && s.HarnessSessionID != "":
		return WakeCodexQueue
	case s.Harness == api.HarnessClaudeCode && len(d.wakeWaiters[s.ID]) > 0:
		return WakeInbox
	}
	return WakeNone
}

// checkWake wakes session when it is live, its hooks were seen, its mode
// allows it, it is idle, no wake is outstanding, the budget allows one and
// it has readable unread rows it was not woken for. A Claude Code session
// is woken through a waiting wakeWait, a Codex session through codex
// queue. A wake that fails is not retried; a later check may wake again.
func (d *daemon) checkWake(session string) {
	// The cheap conditions go first: this runs on every arrival.
	d.turnMu.Lock()
	t, known := d.turns[session]
	if known {
		t.expire(d.now())
		if t.inTurn || t.outstanding || t.streak >= maxWakeStreak ||
			t.harness == api.HarnessClaudeCode && len(d.wakeWaiters[session]) == 0 {
			d.turnMu.Unlock()
			return
		}
	}
	d.turnMu.Unlock()
	s, ok, err := d.store.Session(session)
	if err != nil {
		d.log.Error("cannot read a session", "err", err)
		return
	}
	codex := s.Harness == api.HarnessCodex && s.HarnessSessionID != ""
	if !ok || !s.EndedAt.IsZero() || s.HookSeenAt.IsZero() || !d.modeWakes(s.PermissionMode) ||
		!codex && s.Harness != api.HarnessClaudeCode || d.chain.Stops().Any() {
		return
	}
	if !codex && !d.hasWaiter(session) {
		return
	}
	if d.cfg.beforeWakeRows != nil {
		d.cfg.beforeWakeRows(session)
	}
	rows, err := d.store.WakeableUnreadRows(session, d.inboxKeys(s)...)
	if err != nil {
		d.log.Error("cannot read unread messages", "err", err)
		return
	}
	// Checked again: with a stop raised since the first check, the read
	// may hold a row that came after that stop.
	if d.chain.Stops().Any() {
		return
	}
	now := d.now()
	d.turnMu.Lock()
	defer d.turnMu.Unlock()
	t = d.turnOf(session)
	t.expire(now)
	switch {
	case !prune(t.woken, rows), t.inTurn, t.outstanding, t.streak >= maxWakeStreak:
		return
	case now.Before(t.nextAllowed):
		// A budget reset can bring nextAllowed before a pending timer.
		if t.gapDue.IsZero() || t.nextAllowed.Before(t.gapDue) {
			due := t.nextAllowed
			t.gapDue = due
			d.cfg.afterFunc(due.Sub(now), func() {
				d.turnMu.Lock()
				if t.gapDue.Equal(due) {
					t.gapDue = time.Time{}
				}
				d.turnMu.Unlock()
				d.checkWake(session)
			})
		}
		return
	case !codex && len(d.wakeWaiters[session]) == 0:
		return
	}
	for _, r := range rows {
		t.woken[r] = true
	}
	t.outstanding = true
	t.streak++
	t.nextAllowed = now.Add(wakeGap(t.streak))
	wakeUp(d.projListWake)
	if codex {
		go d.codexWake(s, t, len(rows))
		return
	}
	for _, ch := range d.wakeWaiters[session] {
		ch <- WakeAnswer{Wake: true, Unread: len(rows)}
	}
	delete(d.wakeWaiters, session)
}

func (d *daemon) hasWaiter(session string) bool {
	d.turnMu.Lock()
	defer d.turnMu.Unlock()
	return len(d.wakeWaiters[session]) > 0
}

// codexWake queues the wake notice on the session's Codex thread. A failed
// run leaves no wake outstanding.
func (d *daemon) codexWake(s store.Session, t *turn, unread int) {
	bin, err := exec.LookPath("codex")
	if err == nil {
		err = d.cfg.codexQueue(context.Background(), bin, s.CodexHome, s.HarnessSessionID, WakeNotice(unread))
	}
	if err != nil {
		d.log.Warn("cannot wake a Codex session", "session", s.ID, "err", err)
		d.turnMu.Lock()
		t.outstanding = false
		d.turnMu.Unlock()
	}
}

// wakeWait waits up to maxWait for a wake of a Claude Code session, which
// its falar mcp then posts to the session's inbox.
func (d *daemon) wakeWait(ctx context.Context, w WakeWait) (WakeAnswer, error) {
	if _, err := d.liveSession(w.Session); err != nil {
		return WakeAnswer{}, err
	}
	ch := make(chan WakeAnswer, 1)
	d.turnMu.Lock()
	d.wakeWaiters[w.Session] = append(d.wakeWaiters[w.Session], ch)
	d.turnMu.Unlock()
	d.checkWake(w.Session)
	timer := d.cfg.waitTimer(maxWait)
	var err error
	select {
	case a := <-ch:
		return a, nil
	case <-timer:
	case <-ctx.Done():
		err = ctx.Err()
	}
	d.turnMu.Lock()
	d.wakeWaiters[w.Session] = slices.DeleteFunc(d.wakeWaiters[w.Session], func(c chan WakeAnswer) bool { return c == ch })
	if len(d.wakeWaiters[w.Session]) == 0 {
		delete(d.wakeWaiters, w.Session)
	}
	d.turnMu.Unlock()
	select {
	case a := <-ch: // woken as it gave up
		return a, nil
	default:
		return WakeAnswer{}, err
	}
}
