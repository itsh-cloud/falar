package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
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
// when there is none.
func (d *daemon) register(ctx context.Context, r Register) (LocalSession, error) {
	if r.HarnessPID <= 0 {
		return LocalSession{}, userErr(http.StatusBadRequest, "invalid harness process ID")
	}
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	if s, ok, err := d.store.SessionByPID(r.HarnessPID); err != nil {
		return LocalSession{}, err
	} else if ok {
		d.touch(ctx, s)
		return LocalSession{ID: s.ID, Name: s.Name}, nil
	}
	harness := r.Harness
	if harness != api.HarnessClaudeCode && harness != api.HarnessCodex {
		harness = api.HarnessOther
	}
	workdir, label := unknownWorkdir, defaultLabel
	if base := filepath.Base(r.Workdir); names.ValidName(base) == nil && base != "." && base != "/" {
		workdir = base
		if _, err := d.sessionName(base); err == nil {
			label = base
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
		return LocalSession{}, err
	}
	s := store.Session{ID: id, HarnessPID: r.HarnessPID, Harness: harness, Workdir: workdir, Name: name,
		Status: api.StatusActive, LastActive: d.nowSecond()}
	if err := d.store.UpsertSession(s); err != nil {
		return LocalSession{}, err
	}
	d.push(ctx, s)
	return LocalSession{ID: s.ID, Name: s.Name}, nil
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
	defer d.sessMu.Unlock()
	s, err := d.liveSession(r.Session)
	if err != nil {
		return LocalSession{}, err
	}
	s.Name = name
	s.Status = api.StatusActive
	s.LastActive = d.nowSecond()
	if err := d.store.UpsertSession(s); err != nil {
		return LocalSession{}, err
	}
	d.push(ctx, s)
	d.dropPeers()
	return LocalSession{ID: s.ID, Name: s.Name}, nil
}

// checkSessions ends the sessions whose harness process is gone and moves
// the others between active and idle.
func (d *daemon) checkSessions(ctx context.Context) {
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	live, err := d.store.ListSessions()
	if err != nil {
		d.log.Error("cannot list sessions", "err", err)
		return
	}
	now := d.nowSecond()
	for _, s := range live {
		status := api.StatusIdle
		switch {
		case !d.cfg.pidAlive(s.HarnessPID):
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
		}
		if err := d.store.UpsertSession(s); err != nil {
			d.log.Error("cannot update a session", "err", err)
			continue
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

func (d *daemon) dropPeers() {
	d.mu.Lock()
	d.peerCache = nil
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
		d.warn(warnSessionsInval, "relay", fmt.Sprintf("%d invalid session records from the relay were ignored", n))
	}
	st := d.chain.State()
	out := make([]Peer, 0, len(list))
	for _, s := range list {
		p := Peer{ID: s.ID, Name: s.Name, DeviceID: s.DeviceID, Harness: s.Harness, Status: s.Status, Self: s.DeviceID == d.self}
		if e, ok := st.Device(s.DeviceID); ok && e.Kind == chain.KindDevice {
			p.Machine = e.Name
			// A name outside its device's prefix could pass for another
			// machine's session, so it is shown by the session ID instead.
			if p.Name != p.Machine && !strings.HasPrefix(p.Name, p.Machine+"/") {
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
