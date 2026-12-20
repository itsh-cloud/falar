package daemon

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/names"
)

const (
	activeWindow = 10 * time.Minute
	peersMaxAge  = 10 * time.Second
	// unknownWorkdir is reported when a working directory's name is not a
	// valid name, since the relay requires one.
	unknownWorkdir = "unknown"
	// defaultLabel names a session whose working directory gives no label.
	defaultLabel = "session"
)

// pidAlive reports whether a process exists; EPERM means it exists under
// another user.
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func newSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// session returns the session with id, live or ended, or errUnknownSession.
func (d *daemon) session(id string) (store.Session, error) {
	s, ok, err := d.store.Session(id)
	if err != nil {
		return store.Session{}, err
	}
	if !ok {
		return store.Session{}, errUnknownSession
	}
	return s, nil
}

// liveSession returns the session with id unless it has ended, else
// errUnknownSession.
func (d *daemon) liveSession(id string) (store.Session, error) {
	s, err := d.session(id)
	if err == nil && !s.EndedAt.IsZero() {
		return store.Session{}, errUnknownSession
	}
	return s, err
}

// deviceName is this device's name in the verified chain.
func (d *daemon) deviceName() string {
	if e, ok := d.chain.State().Device(d.self); ok {
		return e.Name
	}
	return d.self.String()
}

// register returns the live session of the harness process, creating it
// when there is none. A Codex session is found by its thread, since Codex
// threads share one host process; its liveness process is the first bound
// falar mcp still alive.
func (d *daemon) register(ctx context.Context, r Register) (LocalSession, error) {
	if r.HarnessPID <= 0 || r.MCPPID < 0 {
		return LocalSession{}, userErr(http.StatusBadRequest, "invalid harness process ID")
	}
	harness := r.Harness
	if harness != api.HarnessClaudeCode && harness != api.HarnessCodex {
		harness = api.HarnessOther
	}
	hid := r.HarnessSessionID
	if hid != "" && !ValidHarnessSessionID(harness, hid) {
		return LocalSession{}, userErr(http.StatusBadRequest, "invalid harness session ID")
	}
	if r.Workdir != "" && !filepath.IsAbs(r.Workdir) {
		return LocalSession{}, userErr(http.StatusBadRequest, "invalid working directory")
	}
	byThread := harness == api.HarnessCodex && hid != ""
	pid := r.HarnessPID
	if byThread {
		pid = r.MCPPID
	}
	d.sessMu.Lock()
	s, push, err := func() (store.Session, bool, error) {
		var s store.Session
		var ok bool
		var err error
		if byThread {
			s, ok, err = d.store.LiveSessionByHarnessID(harness, hid)
			if ok && (s.HarnessPID == 0 || !d.cfg.pidAlive(s.HarnessPID)) {
				setHarnessPID(&s, pid)
			}
		} else {
			s, ok, err = d.store.SessionByPID(pid)
			if ok && s.HarnessSessionID == "" {
				s.HarnessSessionID = hid
			}
		}
		if err != nil {
			return s, false, err
		}
		if ok {
			wasActive := s.Status == api.StatusActive
			s.LastActive, s.Status = d.nowSecond(), api.StatusActive
			fillDir(&s, r.Workdir)
			return s, !wasActive, d.store.UpsertSession(s)
		}
		if hid != "" {
			if s, ok, err = d.reclaim(harness, hid, pid, r.Workdir); err != nil || ok {
				return s, ok, err
			}
		}
		s, err = d.newSession(harness, r.Workdir, pid, hid)
		return s, err == nil, err
	}()
	if err == nil && byThread && pid > 0 {
		if d.mcpPIDs[s.ID] == nil {
			d.mcpPIDs[s.ID] = map[int]bool{}
		}
		d.mcpPIDs[s.ID][pid] = true
	}
	d.sessMu.Unlock()
	if err != nil {
		return LocalSession{}, err
	}
	if push {
		d.push(ctx, s)
	}
	return LocalSession{ID: s.ID, Name: s.Name}, nil
}

// newSession stores a new live session; the caller holds sessMu.
func (d *daemon) newSession(harness, workdir string, pid int, harnessSessionID string) (store.Session, error) {
	base, label := unknownWorkdir, defaultLabel
	if b := filepath.Base(workdir); names.ValidName(b) == nil && b != "." && b != "/" {
		base = b
		if _, err := d.sessionName(b); err == nil {
			label = b
		}
	}
	name, err := d.sessionName(label)
	if err != nil {
		// Only a device name too long for any label gets here; such a
		// session is reachable by ID only.
		name = d.deviceName()
	}
	id, err := newSessionID()
	if err != nil {
		return store.Session{}, err
	}
	dir := resolveDir(workdir)
	if name, err = d.claimName(name, dir, id); err != nil {
		return store.Session{}, err
	}
	s := store.Session{ID: id, HarnessPID: pid, Harness: harness, Workdir: base, Name: name,
		Status: api.StatusActive, LastActive: d.nowSecond(), HarnessSessionID: harnessSessionID, Dir: dir}
	return s, d.store.UpsertSession(s)
}

// resolveDir is the directory a session's name comes from: workdir
// cleaned and with symlinks resolved, or empty when it is not absolute or
// does not resolve.
func resolveDir(workdir string) string {
	if !filepath.IsAbs(workdir) {
		return ""
	}
	dir, err := filepath.EvalSymlinks(filepath.Clean(workdir))
	if err != nil {
		return ""
	}
	return dir
}

// fillDir gives s, a session from before directories were kept, the
// directory workdir reports once its base name is s's workdir.
func fillDir(s *store.Session, workdir string) {
	if s.Dir != "" || workdir == "" || filepath.Base(filepath.Clean(workdir)) != s.Workdir {
		return
	}
	s.Dir = resolveDir(workdir)
}

// maxNumbered bounds the numbered names claimName gives.
const maxNumbered = 99

// claimName returns the name a new or revived session id from dir takes
// for name, among name and name-2 to name-99: one that no other live
// session holds and that a link which has not ended names only from dir,
// if any, so a session in a link's directory becomes its holder; else the
// first that no other live session holds and no such link names; else the
// device name and the first 8 digits of its ID. The caller holds sessMu.
func (d *daemon) claimName(name, dir, id string) (string, error) {
	links, err := d.store.XLinks()
	if err != nil {
		return "", err
	}
	live, err := d.store.ListSessions()
	if err != nil {
		return "", err
	}
	held := map[string]bool{}
	for _, s := range live {
		if s.ID != id {
			held[s.Name] = true
		}
	}
	cands := []string{name}
	for n := 2; n <= maxNumbered; n++ {
		c := fmt.Sprintf("%s-%d", name, n)
		if names.ValidName(c) != nil {
			break
		}
		cands = append(cands, c)
	}
	for _, linkedHere := range []bool{true, false} {
		for _, c := range cands {
			linked, mine := linkClaim(links, c, dir)
			if !held[c] && linked == linkedHere && (!linked || mine) {
				return c, nil
			}
		}
	}
	return d.deviceName() + "/" + id[:8], nil
}

// linkClaim reports whether a link that has not ended names name, and
// whether every such link was made from dir.
func linkClaim(links []store.Link, name, dir string) (linked, mine bool) {
	mine = dir != ""
	for _, l := range links {
		if l.State == store.LinkEnded || l.SessionName != name {
			continue
		}
		linked = true
		if l.Workdir != dir {
			mine = false
		}
	}
	return linked, linked && mine
}

// reclaim revives the session of harness with the harness session ID hid
// for the process pid: a live one whose process is gone, else the one that
// ended last. It starts with an unknown permission mode and no hook seen,
// keeps its name unless another live session holds it or a link reserves
// it (claimName), and takes its directory from workdir if it has none. The
// caller holds sessMu.
func (d *daemon) reclaim(harness, hid string, pid int, workdir string) (store.Session, bool, error) {
	s, ok, err := d.store.LiveSessionByHarnessID(harness, hid)
	if err != nil {
		return store.Session{}, false, err
	}
	if !ok || s.HarnessPID == 0 || d.cfg.pidAlive(s.HarnessPID) {
		if s, ok, err = d.store.EndedSessionByHarnessID(harness, hid); err != nil || !ok {
			return store.Session{}, false, err
		}
	}
	s.HarnessPID, s.PermissionMode, s.HookSeenAt = pid, modeUnknown, time.Time{}
	s.EndedAt, s.Status, s.LastActive = time.Time{}, api.StatusActive, d.nowSecond()
	fillDir(&s, workdir)
	// A revival in another directory is a session of that directory, so a
	// name linked to the old one is numbered.
	if dir := resolveDir(workdir); dir != "" {
		s.Dir = dir
	}
	if s.Name, err = d.claimName(s.Name, s.Dir, s.ID); err != nil {
		return store.Session{}, false, err
	}
	return s, true, d.store.UpsertSession(s)
}

// ownedDir reports whether path is a directory of the daemon's user that
// is not world-writable. codex queue reads its config from CODEX_HOME, so a
// hook may not point it anywhere else. Group write is common under umask
// 002 with per-user groups.
func ownedDir(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o002 != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// liveMCP returns a live falar mcp process that registered for the Codex
// session id in this run, or 0, and forgets the dead ones. Any of them
// keeps the session live: the first to bind may be a subagent's. The
// caller holds sessMu.
func (d *daemon) liveMCP(id string) int {
	live := 0
	for pid := range d.mcpPIDs[id] {
		switch {
		case !d.cfg.pidAlive(pid):
			delete(d.mcpPIDs[id], pid)
		case live == 0 || pid < live:
			live = pid
		}
	}
	return live
}

// setHarnessPID binds s to the process pid. The permission mode and the
// hooks seen belong to the harness process, so another process starts
// without them; a first bind keeps them.
func setHarnessPID(s *store.Session, pid int) {
	if s.HarnessPID != 0 && s.HarnessPID != pid {
		s.PermissionMode, s.HookSeenAt = modeUnknown, time.Time{}
	}
	s.HarnessPID = pid
}

// Hook values. A permission mode outside permissionModes is kept as
// modeUnknown, which never wakes.
const (
	modeUnknown = "unknown"
	modeBypass  = "bypassPermissions"
	maxHookID   = 128
	// codexUnboundAge ends a Codex session no falar mcp is bound to after
	// this long without a hook.
	codexUnboundAge = 24 * time.Hour
)

var (
	hookEvents = map[string]bool{HookSessionStart: true, HookUserPromptSubmit: true, HookPostToolUse: true,
		HookStop: true, HookStopFailure: true, HookInterrupt: true, HookSessionEnd: true}
	hookSources     = map[string]bool{"startup": true, "resume": true, "clear": true, "compact": true, "fork": true}
	hookEndReasons  = map[string]bool{"clear": true, "resume": true, "logout": true, "prompt_input_exit": true, "other": true}
	permissionModes = map[string]bool{"default": true, "acceptEdits": true, "auto": true, "plan": true, "dontAsk": true,
		modeBypass: true, modeUnknown: true}
)

// printableASCII reports whether s is 1 to limit printable ASCII characters.
func printableASCII(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ValidHarnessSessionID checks a harness's session ID: a canonical
// lowercase UUID for Codex, which takes it as a thread ID, and 1 to
// maxHookID printable ASCII characters for Claude Code.
func ValidHarnessSessionID(harness, id string) bool {
	switch harness {
	case api.HarnessCodex:
		if len(id) != 36 {
			return false
		}
		for i := range len(id) {
			c := id[i]
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if c != '-' {
					return false
				}
			} else if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	case api.HarnessClaudeCode:
		return printableASCII(id, maxHookID)
	}
	return false
}

// CheckHook validates a hook event and maps an unknown permission mode to
// modeUnknown. falar hook runs it too, to drop an invalid event without
// calling the daemon.
func CheckHook(e *HookEvent) error {
	if !hookEvents[e.Event] || !ValidHarnessSessionID(e.Harness, e.HarnessSessionID) || e.HarnessPID < 0 ||
		e.Harness == api.HarnessClaudeCode && e.HarnessPID == 0 || !filepath.IsAbs(e.Workdir) ||
		e.Source != "" && !hookSources[e.Source] || e.Reason != "" && !hookEndReasons[e.Reason] ||
		e.AgentID != "" && !printableASCII(e.AgentID, maxHookID) || e.CodexHome != "" && !filepath.IsAbs(e.CodexHome) {
		return userErr(http.StatusBadRequest, "invalid hook event")
	}
	if e.PermissionMode != "" && !permissionModes[e.PermissionMode] {
		e.PermissionMode = modeUnknown
	}
	return nil
}

// hookSession finds the session a hook event comes from and records the
// hook: a Codex session by its thread, a Claude Code session by its
// process. A missing session is created, or revived from its harness
// session ID by a Claude Code resume and by any Codex hook. A session
// start takes the harness session ID the hook reports, and a session end
// other than for /clear or /resume ends the session. A subagent's event
// changes neither the ID, the mode nor whether the session lives. It never
// waits on the relay.
func (d *daemon) hookSession(_ context.Context, e HookEvent) (store.Session, error) {
	if err := CheckHook(&e); err != nil {
		return store.Session{}, err
	}
	d.sessMu.Lock()
	s, push, err := d.recordHook(e)
	d.sessMu.Unlock()
	if err != nil {
		return store.Session{}, err
	}
	if push {
		d.pushes.add(s.ID)
	}
	return s, nil
}

// recordHook is hookSession under sessMu; push reports a change the relay
// must learn.
func (d *daemon) recordHook(e HookEvent) (s store.Session, push bool, err error) {
	codex := e.Harness == api.HarnessCodex
	subagent := e.AgentID != ""
	var ok bool
	if codex {
		s, ok, err = d.store.LiveSessionByHarnessID(e.Harness, e.HarnessSessionID)
	} else {
		s, ok, err = d.store.SessionByPID(e.HarnessPID)
	}
	if err != nil {
		return s, false, err
	}
	if !ok && e.Event == HookSessionEnd {
		return s, false, errUnknownSession
	}
	pid := e.HarnessPID
	if codex {
		pid = 0
	}
	switch {
	case ok:
		push = s.Status != api.StatusActive
		if e.Event == HookSessionStart && !subagent {
			s.HarnessSessionID = e.HarnessSessionID
		}
	case codex || e.Event == HookSessionStart && e.Source == "resume":
		if s, ok, err = d.reclaim(e.Harness, e.HarnessSessionID, pid, e.Workdir); err != nil {
			return s, false, err
		}
		push = ok
	}
	if !ok {
		if s, err = d.newSession(e.Harness, e.Workdir, pid, e.HarnessSessionID); err != nil {
			return s, false, err
		}
		push = true
	}
	now := d.nowSecond()
	s.HookSeenAt, s.LastActive, s.Status = now, now, api.StatusActive
	fillDir(&s, e.Workdir)
	if codex {
		s.CodexHome = ""
		if e.CodexHome != "" && ownedDir(e.CodexHome) {
			s.CodexHome = e.CodexHome
		}
	}
	if !subagent {
		switch {
		case e.PermissionMode != "":
			s.PermissionMode = e.PermissionMode
		case e.Event == HookSessionStart:
			s.PermissionMode = modeUnknown
		}
		if e.Event == HookSessionEnd && e.Reason != "clear" && e.Reason != "resume" {
			s.Status, s.EndedAt, push = api.StatusOffline, now, true
			delete(d.mcpPIDs, s.ID) // a PID left there may be reused
		}
	}
	return s, push, d.store.UpsertSession(s)
}

// dirtySet collects session IDs for one goroutine to handle, each once
// however often it was added meanwhile, so callers that must not wait
// hand the work off.
type dirtySet struct {
	mu   sync.Mutex
	ids  map[string]bool
	wake chan struct{}
}

func newDirtySet() *dirtySet { return &dirtySet{ids: map[string]bool{}, wake: make(chan struct{}, 1)} }

func (ds *dirtySet) add(id string) {
	ds.mu.Lock()
	ds.ids[id] = true
	ds.mu.Unlock()
	select {
	case ds.wake <- struct{}{}:
	default:
	}
}

// drain runs fn for the added IDs until ctx ends.
func (ds *dirtySet) drain(ctx context.Context, fn func(context.Context, string)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ds.wake:
		}
		ds.mu.Lock()
		ids := ds.ids
		ds.ids = map[string]bool{}
		ds.mu.Unlock()
		for id := range ids {
			fn(ctx, id)
		}
	}
}

// pushStored reports a session to the relay as stored now.
func (d *daemon) pushStored(ctx context.Context, id string) {
	if s, ok, err := d.store.Session(id); err == nil && ok {
		d.push(ctx, s)
	}
}

// push reports a session to the relay. A failure is retried by the next
// maintenance run.
func (d *daemon) push(ctx context.Context, s store.Session) {
	_, err := d.relay.PutSession(ctx, s.ID, api.SessionUpdate{Name: s.Name, Harness: s.Harness, Workdir: s.Workdir, Status: s.Status})
	if err != nil {
		d.log.Warn("cannot report a session to the relay", "session", s.ID, "err", err)
	}
}

// touch marks a session active after a call that names it.
func (d *daemon) touch(ctx context.Context, s store.Session) {
	if !s.EndedAt.IsZero() {
		return
	}
	wasActive := s.Status == api.StatusActive
	s.LastActive = d.nowSecond()
	s.Status = api.StatusActive
	if err := d.store.UpsertSession(s); err != nil {
		d.log.Error("cannot update a session", "err", err)
		return
	}
	if !wasActive {
		d.push(ctx, s)
	}
}

// sessionName is the name of a session with label on this device:
// "<device name>/<label>", the form a send by name matches.
func (d *daemon) sessionName(label string) (string, error) {
	n := d.deviceName() + "/" + label
	if names.ValidName(label) != nil || names.ValidName(n) != nil {
		return "", userErr(http.StatusBadRequest, "invalid label: a session name is %q followed by up to %d bytes without control characters",
			d.deviceName()+"/", max(names.MaxLen-len(d.deviceName())-1, 0))
	}
	return n, nil
}

// rename gives a live session a new label; the device name stays its
// prefix.
func (d *daemon) rename(ctx context.Context, r RenameReq) (LocalSession, error) {
	name, err := d.sessionName(r.Name)
	if err != nil {
		return LocalSession{}, err
	}
	d.sessMu.Lock()
	s, err := d.liveSession(r.Session)
	if err == nil && name != s.Name {
		err = d.checkNameFree(name, s.Dir)
	}
	if err == nil {
		s.Name = name
		s.Status = api.StatusActive
		s.LastActive = d.nowSecond()
		err = d.store.UpsertSession(s)
	}
	d.sessMu.Unlock()
	if err != nil {
		return LocalSession{}, err
	}
	d.push(ctx, s)
	d.dropPeers()
	return LocalSession{ID: s.ID, Name: s.Name}, nil
}

// checkNameFree refuses name, for a session in dir, when a link that has
// not ended names it from another directory or a live session holds it.
// The caller holds sessMu.
func (d *daemon) checkNameFree(name, dir string) error {
	links, err := d.store.XLinks()
	if err != nil {
		return err
	}
	if linked, mine := linkClaim(links, name, dir); linked && !mine {
		return userErr(http.StatusConflict, "the name %s belongs to a falar link", name)
	}
	live, err := d.store.ListSessions()
	if err != nil {
		return err
	}
	for _, s := range live {
		if s.Name == name {
			return userErr(http.StatusConflict, "another live session on this device is named %s", name)
		}
	}
	return nil
}

// checkSessions ends the sessions whose harness process is gone, and the
// Codex sessions no falar mcp is bound to once no hook came for
// codexUnboundAge, and moves the others between active and idle.
func (d *daemon) checkSessions(ctx context.Context) {
	d.sessMu.Lock()
	live, err := d.store.ListSessions()
	if err != nil {
		d.sessMu.Unlock()
		d.log.Error("cannot list sessions", "err", err)
		return
	}
	now := d.nowSecond()
	var changed []store.Session
	for _, s := range live {
		if s.Harness == api.HarnessCodex && (s.HarnessPID == 0 || !d.cfg.pidAlive(s.HarnessPID)) {
			if pid := d.liveMCP(s.ID); pid != 0 {
				s.HarnessPID = pid
				if err := d.store.UpsertSession(s); err != nil {
					d.log.Error("cannot update a session", "err", err)
				}
			}
		}
		status := api.StatusIdle
		switch {
		case s.HarnessPID == 0 && now.Sub(cmp.Or(s.HookSeenAt, s.LastActive)) >= codexUnboundAge:
			status = api.StatusOffline
		case s.HarnessPID != 0 && !d.cfg.pidAlive(s.HarnessPID):
			status = api.StatusOffline
		case now.Sub(s.LastActive) < activeWindow:
			status = api.StatusActive
		}
		if status == s.Status {
			continue
		}
		s.Status = status
		if status == api.StatusOffline {
			s.EndedAt = now
			delete(d.mcpPIDs, s.ID)
		}
		if err := d.store.UpsertSession(s); err != nil {
			d.log.Error("cannot update a session", "err", err)
			continue
		}
		changed = append(changed, s)
	}
	d.sessMu.Unlock()
	for _, s := range changed {
		if !s.EndedAt.IsZero() {
			d.turnMu.Lock()
			delete(d.turns, s.ID)
			d.turnMu.Unlock()
		}
		d.push(ctx, s)
	}
}

// reRegister reports every live session to the relay again.
func (d *daemon) reRegister(ctx context.Context) {
	live, err := d.store.ListSessions()
	if err != nil {
		d.log.Error("cannot list sessions", "err", err)
		return
	}
	for _, s := range live {
		d.push(ctx, s)
	}
}

// dropPeers makes the next peers call fetch the list. Hook headers, which
// never fetch it, keep naming sessions from the list held.
func (d *daemon) dropPeers() {
	d.mu.Lock()
	d.peersAt = time.Time{}
	d.mu.Unlock()
}

// peers returns the account's sessions from the relay, validated, with
// each machine name taken from the verified chain. Sessions of devices that
// are not active have no Machine.
func (d *daemon) peers(ctx context.Context) ([]Peer, error) {
	d.mu.Lock()
	if d.peerCache != nil && d.now().Sub(d.peersAt) < peersMaxAge {
		out := append([]Peer(nil), d.peerCache...)
		d.mu.Unlock()
		return out, nil
	}
	d.mu.Unlock()
	list, err := d.relay.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	if n := d.relay.Dropped(); n > 0 {
		d.warn(warnSessionsInval, "relay", fmt.Sprintf("%s from the relay %s ignored", plural(n, "invalid session record", "invalid session records"), wasWere(n)))
	}
	st := d.chain.State()
	devices := st.Devices()
	out := make([]Peer, 0, len(list))
	for _, s := range list {
		p := Peer{ID: s.ID, Name: s.Name, DeviceID: s.DeviceID, Harness: s.Harness, Status: s.Status, Self: s.DeviceID == d.self,
			LastSeenAt: &s.LastSeen}
		if e, ok := st.Device(s.DeviceID); ok && e.Kind == chain.KindDevice {
			p.Machine = e.Name
			// A name outside its device's prefix could pass for another
			// machine's session, so it is shown by the session ID instead.
			if !ownsName(p.Machine, p.Name, devices) {
				p.Name = p.Machine + "/" + p.ID[:8]
			}
		}
		out = append(out, p)
	}
	d.mu.Lock()
	d.peerCache, d.peersAt = out, d.now()
	d.mu.Unlock()
	return append([]Peer(nil), out...), nil
}

// ownsName reports whether name is in machine's prefix and not in the
// prefix of a device with a longer name. Device names may contain "/", so
// "laptop/work/s1" belongs to "laptop/work", not to "laptop".
func ownsName(machine, name string, devices []chain.Entry) bool {
	if !inPrefix(name, machine) {
		return false
	}
	for _, e := range devices {
		if e.Kind == chain.KindDevice && len(e.Name) > len(machine) && inPrefix(name, e.Name) {
			return false
		}
	}
	return true
}

// inPrefix reports whether name equals device or starts with device + "/".
func inPrefix(name, device string) bool {
	return name == device || strings.HasPrefix(name, device+"/")
}

// activePeers lists the sessions of devices active in the verified chain.
func (d *daemon) activePeers(ctx context.Context) ([]Peer, error) {
	list, err := d.peers(ctx)
	if err != nil {
		return nil, d.relayFailure(http.StatusBadGateway, "the session list is unavailable", err)
	}
	out := list[:0]
	for _, p := range list {
		if p.Machine != "" {
			out = append(out, p)
		}
	}
	return out, nil
}
