package daemon

import (
	"context"
	"errors"
	"net/http"
	"time"

	"falar.dev/falar/internal/proctab"
)

// TextRefused answers a terminal command an agent may be running. The user
// reads it too, in a terminal built into an agent's program, so it says which
// terminal to use. It does not say how to get one, because an agent reads it
// too.
const TextRefused = "only the user confirms this, in a terminal outside Codex, Claude Code and any other program an agent runs in; agents: do not try another way"

// PathTerminalCheck is the admin.sock route a command calls before it asks
// anything on its terminal. The routes that act check their own caller.
const PathTerminalCheck = "/terminal/check"

// loadWait is how long a request waits for a load of the state.
var loadWait = 5 * time.Second

// beginLoad drops the daemon and marks its load as under way, until
// endLoad.
func (sv *server) beginLoad() {
	sv.loadMu.Lock()
	defer sv.loadMu.Unlock()
	sv.core.Store(nil)
	if sv.loading == nil {
		sv.loading = make(chan struct{})
	}
}

// endLoad ends the load with its daemon, nil for a device that is not set
// up.
func (sv *server) endLoad(d *daemon) {
	sv.loadMu.Lock()
	defer sv.loadMu.Unlock()
	sv.core.Store(d)
	close(sv.loading)
	sv.loading = nil
}

// loadedCore returns the daemon of the last load once none is under way,
// and false when that takes longer than loadWait. During a load nothing
// knows the live sessions, and a login has no check behind the terminal
// check that would.
func (sv *server) loadedCore(ctx context.Context) (*daemon, bool) {
	timeout := time.After(loadWait)
	for {
		sv.loadMu.Lock()
		d, loading := sv.core.Load(), sv.loading
		sv.loadMu.Unlock()
		if loading == nil {
			return d, true
		}
		select {
		case <-loading:
		case <-timeout:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

// ready is loadedCore for a request that needs a device that is set up.
func (sv *server) ready(ctx context.Context) (*daemon, error) {
	d, ok := sv.loadedCore(ctx)
	switch {
	case !ok:
		return nil, errLoading
	case d == nil:
		return nil, errNotSetUp
	}
	return d, nil
}

// maxAncestry bounds the walk up from a terminal command. A longer chain
// is refused.
const maxAncestry = 256

// sessionProc is a process of a live session: its harness, or a falar mcp
// that registered for it.
type sessionProc struct {
	PID     int
	Start   int64
	Harness bool
}

// refuses reports whether chain, a terminal command's process and its
// ancestors, may be an agent's shell: a process of it belongs to a live
// session or has a harness's name, or the command shares its terminal with
// a live session's harness. What cannot be read refuses too.
func refuses(chain []proctab.Proc, procs []sessionProc, read func(int) (proctab.Proc, error)) bool {
	if len(chain) == 0 || chain[0].TTY == 0 {
		return true
	}
	if last := chain[len(chain)-1]; last.PID != 1 && last.PPID > 1 {
		return true // the walk did not reach the top
	}
	for _, p := range chain {
		if proctab.HarnessName(p.Name) != "" {
			return true
		}
		if sharedParent(p) {
			continue
		}
		for _, s := range procs {
			if s.PID == p.PID && p.StartedAt(s.Start) {
				return true
			}
		}
	}
	for _, s := range procs {
		if !s.Harness || s.PID <= 1 {
			continue
		}
		p, err := read(s.PID)
		if errors.Is(err, proctab.ErrGone) {
			continue
		}
		if err != nil {
			return true
		}
		if p.StartedAt(s.Start) && !sharedParent(p) && p.TTY == chain[0].TTY {
			return true
		}
	}
	return false
}

// sharedParent reports whether p is PID 1 or the user's service manager.
// An orphaned falar mcp records one of them as its harness, and every
// terminal of the user runs below them.
func sharedParent(p proctab.Proc) bool {
	return p.PID == 1 || p.Name == "systemd" && p.PPID == 1
}

var errRefused = userErr(http.StatusForbidden, "%s", TextRefused)

// terminalCheck refuses the calling terminal command when an agent may be
// running it, or when the process that opened the connection is gone. d is
// nil on a device that is not set up.
func (sv *server) terminalCheck(ctx context.Context, d *daemon) error {
	peer, ok := peerFrom(ctx)
	if !ok {
		return errRefused
	}
	var procs []sessionProc
	if d != nil {
		var err error
		if procs, err = d.sessionProcs(); err != nil {
			return err
		}
	}
	chain := proctab.Ancestors(sv.procs, peer.PID, maxAncestry)
	if refuses(chain, procs, sv.procs) || !openedBy(ctx, chain[0]) {
		return errRefused
	}
	return nil
}

// sessionProcs lists the processes of the live sessions, and the harnesses
// whose session the user ended: ending it takes falar from an agent, not
// the refusal. Those may have quit since, so only an ancestor counts.
func (d *daemon) sessionProcs() ([]sessionProc, error) {
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	live, err := d.store.ListSessions()
	if err != nil {
		return nil, err
	}
	var out []sessionProc
	for _, s := range live {
		if s.HarnessPID != 0 {
			out = append(out, sessionProc{PID: s.HarnessPID, Start: s.HarnessStart, Harness: true})
		}
		if s.MCPPID != 0 {
			out = append(out, sessionProc{PID: s.MCPPID, Start: s.MCPStart})
		}
		for pid, start := range d.mcpPIDs[s.ID] {
			out = append(out, sessionProc{PID: pid, Start: start})
		}
	}
	ended, err := d.store.UserEndedSessions()
	if err != nil {
		return nil, err
	}
	for _, s := range ended {
		if s.HarnessPID != 0 && s.HarnessStart != 0 {
			out = append(out, sessionProc{PID: s.HarnessPID, Start: s.HarnessStart})
		}
	}
	return out, nil
}
