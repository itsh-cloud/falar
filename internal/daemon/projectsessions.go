package daemon

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/projdir"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

const (
	// projectListGap is the least time between two session lists for one
	// machine (protocol 17.8).
	projectListGap = 10 * time.Second
	// projectListAge is when an unchanged list is sent again: the relay
	// keeps one for 7 days, and the recipient's key changes in that time.
	projectListAge = 24 * time.Hour
	// projectTick is how often the sessions of the projects are checked.
	projectTick = 2 * time.Second
	// endedListed is how long an ended session stays in the list.
	endedListed = 7 * 24 * time.Hour
	// listReadGap follows each read of a session list: a device may make 600
	// requests a minute.
	listReadGap = 200 * time.Millisecond
	// waiterGap bridges the time between two waits of one falar mcp.
	waiterGap = 5 * time.Second

	// sessionOut is the status of a session that takes no part now.
	sessionOut = ""
)

const textHiddenSession = "this session is hidden from project links; your user can undo that with falar project unhide"

// projectSnapshot is what decides which sessions are in which project.
type projectSnapshot struct {
	projects []store.Project // those that have not ended
	live     []store.Session
	places   map[string]projdir.Place // of the sessions whose folder can be in a project
	hidden   map[string]bool
}

func (d *daemon) projectSnapshot() projectSnapshot {
	snap, err := d.readProjectSnapshot()
	if err != nil {
		d.logThrottled("cannot read the sessions of projects", err)
	}
	return snap
}

func (d *daemon) readProjectSnapshot() (projectSnapshot, error) {
	snap := projectSnapshot{places: map[string]projdir.Place{}}
	ps, err := d.store.Projects()
	if err != nil {
		return snap, err
	}
	snap.projects = slices.DeleteFunc(ps, func(p store.Project) bool { return p.State == store.ProjectEnded })
	if len(snap.projects) == 0 {
		return snap, nil
	}
	if snap.hidden, err = d.store.HiddenSessions(); err != nil {
		return snap, err
	}
	live, err := d.store.ListSessions()
	if err != nil {
		return snap, err
	}
	for _, s := range live {
		// A folder that became a symlink since leads somewhere the session is not.
		if s.Dir == "" || resolveDir(s.Dir) != s.Dir {
			continue
		}
		if place, err := projdir.Find(s.Dir); err == nil && place.Refused() == nil {
			snap.places[s.ID] = place
		}
	}
	snap.live = live
	return snap, nil
}

// inner reports whether the project folder a lies deeper than b, both
// holding one place: a repository beats a plain folder, then the longer
// path wins.
func inner(a, b projdir.Root) bool {
	if (a.Repo != "") != (b.Repo != "") {
		return a.Repo != ""
	}
	return len(a.Rel)+len(a.Dir) > len(b.Rel)+len(b.Dir)
}

// holds reports whether s is in the folder of p and in no project's that
// lies deeper.
func (snap projectSnapshot) holds(p store.Project, s store.Session) bool {
	place, ok := snap.places[s.ID]
	if !ok || !rootOf(p).Contains(place) {
		return false
	}
	return !slices.ContainsFunc(snap.projects, func(o store.Project) bool {
		return rootOf(o).Contains(place) && inner(rootOf(o), rootOf(p))
	})
}

// takesPart reports whether s sends and gets messages of p.
func (snap projectSnapshot) takesPart(p store.Project, s store.Session) bool {
	return s.EndedAt.IsZero() && !snap.hidden[s.ID] && knowsProjects(s) && snap.holds(p, s)
}

// knowsProjects reports whether the program that reads for s knows project
// messages: its falar mcp said so, or it is a Codex session none has
// registered for yet, whose falar mcp starts with its first call.
func knowsProjects(s store.Session) bool {
	return s.Projects || s.Harness == api.HarnessCodex && s.MCPPID == 0
}

// folderProblem says why no session can be in the folder r, or "".
func folderProblem(r projdir.Root) string {
	if err := r.Refused(); err != nil {
		return "its folder cannot be a project: " + trimProjdir(err)
	}
	folder := cmp.Or(r.Repo, r.Dir)
	if fi, err := os.Stat(folder); err != nil || !fi.IsDir() {
		return fmt.Sprintf("its folder %q is gone or was moved, so no session of this machine is in it; end the project, or put the folder back", folder)
	}
	return ""
}

// leftProblem names the open sessions that were in p until their own folder
// went away, or "".
func (d *daemon) leftProblem(p store.Project, snap projectSnapshot) string {
	rows, err := d.store.ProjectSessions(p.ID)
	if err != nil {
		return ""
	}
	var left []string
	for _, s := range snap.live {
		if _, ok := snap.places[s.ID]; ok || snap.hidden[s.ID] {
			continue
		}
		if slices.ContainsFunc(rows, func(r store.ProjectSession) bool { return r.Session == s.ID }) {
			left = append(left, fmt.Sprintf("%q", s.Name))
		}
	}
	if len(left) == 0 {
		return ""
	}
	return "no longer in it, since their folder is gone, was moved, or is no worktree of a repository any more: " + strings.Join(left, ", ")
}

// projectName is the name of a session without its machine's. One that has
// no label of its own has a name made of its ID, which stays here.
func (d *daemon) projectName(s store.Session) string {
	label, ok := strings.CutPrefix(s.Name, d.deviceName()+"/")
	if !ok || label == s.ID[:min(8, len(s.ID))] || names.ValidName(label) != nil {
		return defaultLabel
	}
	return label
}

// projectStatus is whether s works or is idle: from its hooks where they
// tell, else as the session registry has it. canWake reports whether a wake
// could go to it now or, while it works, if its turn ended now.
func (d *daemon) projectStatus(s store.Session) (status string, canWake bool) {
	now := d.now()
	d.turnMu.Lock()
	defer d.turnMu.Unlock()
	status = s.Status
	t, known := d.turns[s.ID]
	if known && !s.HookSeenAt.IsZero() && !t.lastHook.IsZero() {
		t.expire(now)
		status = api.StatusIdle
		if t.inTurn {
			status = api.StatusActive
		}
	}
	if s.HookSeenAt.IsZero() || !d.modeWakes(s.PermissionMode) {
		return status, false
	}
	if known && (t.outstanding || t.streak >= maxWakeStreak || now.Before(t.nextAllowed)) {
		return status, false
	}
	switch s.Harness {
	case api.HarnessCodex:
		return status, s.HarnessSessionID != ""
	case api.HarnessClaudeCode:
		if len(d.wakeWaiters[s.ID]) > 0 {
			d.projWaited[s.ID] = time.Now()
		}
		return status, time.Since(d.projWaited[s.ID]) < waiterGap
	}
	return status, false
}

// updateOwnSessions brings the stored sessions of p up to date and returns
// the list to send, at most project.MaxSessions: open ones first, then the
// ended ones whose name no open one has.
func (d *daemon) updateOwnSessions(p store.Project, snap projectSnapshot) ([]project.SessionInfo, error) {
	rows, err := d.store.ProjectSessions(p.ID)
	if err != nil {
		return nil, err
	}
	now := d.nowSecond()
	have := make(map[string]store.ProjectSession, len(rows))
	for _, r := range rows {
		have[r.Session] = r
	}
	put := func(old store.ProjectSession, name, status string) (store.ProjectSession, error) {
		r := old
		r.Name, r.Status = name, status
		if status != old.Status {
			r.Since = now
		}
		if r == old {
			return r, nil
		}
		return r, d.store.PutProjectSession(p.ID, r)
	}
	var open, ended []project.SessionInfo
	live := map[string]bool{}
	taken := map[string]bool{}
	for _, s := range snap.live {
		live[s.ID] = true
		row, known := have[s.ID]
		if !snap.takesPart(p, s) {
			if known && row.Status != sessionOut {
				if _, err := put(row, row.Name, sessionOut); err != nil {
					return nil, err
				}
			}
			continue
		}
		if !known {
			sid, err := newSessionID()
			if err != nil {
				return nil, err
			}
			row = store.ProjectSession{Session: s.ID, SID: sid}
		}
		status, wake := d.projectStatus(s)
		if row, err = put(row, d.projectName(s), status); err != nil {
			return nil, err
		}
		taken[row.Name] = true
		open = append(open, project.SessionInfo{ID: row.SID, Name: row.Name, Status: status, Since: row.Since, CanWake: wake && p.Wake})
	}
	for _, row := range rows {
		if live[row.Session] || row.Status == sessionOut {
			continue
		}
		if snap.hidden[row.Session] { // since the last list
			if _, err := put(row, row.Name, sessionOut); err != nil {
				return nil, err
			}
			continue
		}
		if row, err = put(row, row.Name, api.StatusOffline); err != nil {
			return nil, err
		}
		if !taken[row.Name] && now.Sub(row.Since) < endedListed {
			ended = append(ended, project.SessionInfo{ID: row.SID, Name: row.Name, Status: api.StatusOffline, Since: row.Since})
		}
	}
	byID := func(a, b project.SessionInfo) int { return cmp.Compare(a.ID, b.ID) }
	slices.SortFunc(open, byID)
	slices.SortFunc(ended, func(a, b project.SessionInfo) int { return cmp.Or(b.Since.Compare(a.Since), byID(a, b)) })
	// Of several ended ones with a name only the last can be meant by it.
	last := map[string]bool{}
	ended = slices.DeleteFunc(ended, func(s project.SessionInfo) bool {
		dup := last[s.Name]
		last[s.Name] = true
		return dup
	})
	out := append(open, ended...)
	return out[:min(len(out), project.MaxSessions)], nil
}

// sentList is the list last sent to a machine.
type sentList struct {
	hash [sha256.Size]byte
	key  devicekey.KeyID
	at   time.Time
	gap  time.Time // wall clock
	from time.Time // a connect after it makes a failed list due; zero after one that was taken
	// refused is set from a failed try to the next that works.
	refused bool
}

// projectListLoop sends the session lists: on a change, and to a machine
// that has none for its current key yet. sent lives in the loop alone, so
// every machine gets a list again after a restart.
func (d *daemon) projectListLoop(ctx context.Context) {
	sent := map[string]sentList{}
	tickOrWake(ctx, d.cfg.projectTick, d.projListWake, d.releases.projSessions, func(at time.Time) { releaseLists(sent, at) }, func() {
		snap := d.projectSnapshot()
		for _, p := range snap.projects {
			if p.State != store.ProjectActive || ctx.Err() != nil {
				continue
			}
			if err := d.sendProjectLists(ctx, p, snap, sent); err != nil && ctx.Err() == nil && !refusedPaused(err) {
				d.logThrottled("cannot send a session list", errors.New(cutForLog(err.Error())))
			}
		}
	})
}

func (d *daemon) sendProjectLists(ctx context.Context, p store.Project, snap projectSnapshot, sent map[string]sentList) error {
	d.projMu.Lock() // two first looks at a session would give it two IDs
	list, err := d.updateOwnSessions(p, snap)
	d.projMu.Unlock()
	if err != nil || d.blocked() != nil || p.Paused != "" || d.needsFreshKey(p) || !d.knownNow(p.ID) {
		return err
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(b)
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return err
	}
	var errs []error
	for id, row := range rows {
		if row.Side == p.Side || row.Enc == nil {
			continue
		}
		key := p.ID + "/" + id.String()
		last := sent[key]
		if last.hash == hash && last.key == row.Enc.KeyID() && d.now().Sub(last.at) < projectListAge || time.Since(last.gap) < d.cfg.projectListGap {
			continue
		}
		e, to, ok, err := d.sealSessionList(p.ID, id, list)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		last.gap = time.Now()
		last.from = last.gap
		err = limitedStep(ctx, func(ctx context.Context) error { return d.relay.PutProjectSessions(ctx, p.ID, id, e) })
		if err == nil {
			last.hash, last.key, last.at, last.refused, last.from = hash, to, d.now(), false, time.Time{}
		} else if !last.refused {
			d.syncRefused(p.ID, err)
			last.refused = true
		}
		var ae *relay.APIError
		if errors.As(err, &ae) && ae.RetryAfter > 0 {
			last.from = time.Now().Add(ae.RetryAfter)
			last.gap = last.gap.Add(max(ae.RetryAfter-d.cfg.projectListGap, 0))
		}
		sent[key] = last
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// sealSessionList seals list for the member to under the next counter, with
// the key it went to. ok is false when nothing may go to that member now.
func (d *daemon) sealSessionList(id string, to project.MemberID, list []project.SessionInfo) (e project.Envelope, key devicekey.KeyID, ok bool, err error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, st, row, ok, err := d.sealableTo(id, to)
	if err != nil || !ok || d.now().Sub(row.KeySince) > linkMaxKeyAge {
		return e, key, false, err
	}
	err = d.store.Update(func(tx *store.Tx) error {
		mid, err := envelope.NewID()
		if err != nil {
			return err
		}
		e, _, err = d.sealProject(tx, p, st, row, project.KindSessions, mid, d.nowSecond(), project.Message{Sessions: list})
		return err
	})
	return e, row.Enc.KeyID(), err == nil, err
}

// sealableTo returns what sealing for the member to of project id takes, and
// ok false when nothing may be sealed for it now. The caller holds projMu.
func (d *daemon) sealableTo(id string, to project.MemberID) (p store.Project, st *projectStatements, row store.ProjectMember, ok bool, err error) {
	p, held, err := d.store.Project(id)
	if err != nil || !held || p.State != store.ProjectActive || d.needsFreshKey(p) || d.blocked() != nil || !d.knownNow(id) {
		return p, nil, row, false, err
	}
	if st, err = d.projectState(p); err != nil || !st.accepts(p.Side, to) {
		return p, st, row, false, err
	}
	rows, err := d.store.ProjectMembers(id)
	if err != nil {
		return p, st, row, false, err
	}
	row = rows[to]
	return p, st, row, row.Enc != nil && row.Seq > 0, nil
}

// fetchSessionList takes the newest session list of the member from.
func (d *daemon) fetchSessionList(ctx context.Context, id string, from project.MemberID) error {
	if err := d.blocked(); err != nil {
		return err
	}
	e, err := limited(ctx, func(ctx context.Context) (project.Envelope, error) { return d.relay.ProjectSessions(ctx, id, from) })
	if relay.ErrorCode(err) == api.CodeNotFound {
		return nil // it has sent none
	}
	if err != nil {
		d.syncRefused(id, err) // a sync asks for a list once per connection
		return err
	}
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State != store.ProjectActive {
		return err
	}
	if d.chain.Stops().Any() {
		return errStopped
	}
	st, err := d.projectState(p)
	if err != nil || !st.accepts(p.Side, from) {
		return err
	}
	h, m, verdict := d.openProject(p, st, e)
	switch {
	case verdict == openUnknownKey:
		d.blockForKey(p, h.From)
		return nil
	case verdict == openRetry:
		return errors.New("daemon: a session list could not be opened")
	case verdict != openOK:
		return nil
	case h.Kind != project.KindSessions || h.From != from || h.Counter > math.MaxInt64:
		d.warnProject(p, warnProjectBadEnvelope, "the relay delivered something else than a machine's session list; it was dropped")
		return nil
	}
	rows, err := d.store.ProjectMembers(id)
	if err != nil {
		return err
	}
	row := rows[from]
	row.Member, row.Side = from, p.Side.Other()
	sum := project.SigHashOf(e)
	switch {
	case h.Counter < row.SessionsCounter:
		return nil // an older one the relay served again
	case h.Counter == row.SessionsCounter:
		if string(row.SessionsHash) != string(sum[:]) {
			d.blockForRules(p, from)
		}
		return nil
	}
	if m.Sessions == nil {
		m.Sessions = []project.SessionInfo{}
	}
	row.Sessions, row.SessionsCounter, row.SessionsHash, row.SessionsAt = m.Sessions, h.Counter, sum[:], h.SentAt
	if string(m.View) == string(st.view) {
		row.EqualSeq = max(row.EqualSeq, st.top)
	}
	return d.store.PutProjectMember(id, row)
}

// fetchSessionLists reads the lists of all members the other side has.
func (d *daemon) fetchSessionLists(p store.Project, st *projectStatements) {
	for _, id := range st.accepted(p.Side) {
		d.projLists.add(p.ID + "/" + id.String())
	}
}

// projectListEvent asks for the list the relay's event says is new. The relay
// can make up IDs, which would each cost a request and stay known here; the
// list of a machine added later is asked for with its add.
func (d *daemon) projectListEvent(id string, from project.MemberID) {
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State == store.ProjectEnded {
		return
	}
	if st, err := d.projectState(p); err == nil && st.accepts(p.Side, from) {
		d.projLists.add(id + "/" + from.String())
	}
}

func (d *daemon) fetchListed(ctx context.Context, key string) {
	d.beginAsk(key)
	if wait := d.relayWait(key); wait > 0 {
		d.askAt(d.projLists, key, wait)
		return
	}
	id, member, _ := strings.Cut(key, "/")
	from, err := project.ParseMemberID(member)
	if err == nil {
		err = d.fetchSessionList(ctx, id, from)
	}
	if ctx.Err() != nil {
		return
	}
	d.heedRelay(key, err)
	d.settleAsk(d.projLists, key, err)
	if err != nil && !refusedPaused(err) && !errors.Is(err, errPaused) && !errors.Is(err, errStopped) {
		d.logThrottled("cannot read a session list", errors.New(cutForLog(err.Error())))
	}
}

// readListsSoon asks for the session lists of every active project.
func (d *daemon) readListsSoon() {
	ps, err := d.store.Projects()
	if err != nil {
		d.log.Error("cannot read projects", "err", err)
		return
	}
	for _, p := range ps {
		if p.State != store.ProjectActive {
			continue
		}
		if st, err := d.projectState(p); err == nil {
			d.fetchSessionLists(p, st)
		}
	}
}

// listReadLoop reads the session lists asked for one after the other, those
// of a project with a message to send first. The pause after each keeps a
// reconnect with many projects inside what the relay lets a device ask.
func (d *daemon) listReadLoop(ctx context.Context) {
	d.projLists.drainBy(ctx, d.nextList, func(ctx context.Context, key string) {
		d.fetchListed(ctx, key)
		sleepCtx(ctx, d.cfg.listReadGap)
	})
}

// nextList picks the session list to read next.
func (d *daemon) nextList(keys map[string]bool) (next string) {
	waiting, _ := d.waitingProjectSent()
	for k := range keys {
		next = k
		id, _, _ := strings.Cut(k, "/")
		if slices.ContainsFunc(waiting, func(m store.ProjectSent) bool { return m.Project == id }) {
			break
		}
	}
	return next
}

// listedSession is a session of the other side as the user and the agents
// see it.
type listedSession struct {
	member  project.MemberID
	info    project.SessionInfo
	name    string // info's, numbered when several have it
	files   bool
	usable  bool // its machine's key can be used now
	counter uint64
}

func (l listedSession) shown() ProjectSession {
	return ProjectSession{ID: l.info.ID, Name: l.name, Status: l.info.Status, Since: l.info.Since, CanWake: l.info.CanWake}
}

// listedSessions returns the sessions of the other side: those of the
// machines in the order they joined, open ones numbered before the ended.
// The sessions of a machine that is not connected are away.
func (d *daemon) listedSessions(p store.Project, st *projectStatements, rows map[project.MemberID]store.ProjectMember) []listedSession {
	var out []listedSession
	raw := map[string]bool{}
	for _, id := range st.accepted(p.Side) {
		row := rows[id]
		for _, s := range row.Sessions {
			if !row.Online || s.Status == project.StatusOffline {
				s.Status, s.CanWake = project.StatusOffline, false
			}
			raw[s.Name] = true
			out = append(out, listedSession{member: id, info: s, files: row.Files, counter: row.SessionsCounter,
				usable: row.Enc != nil && d.now().Sub(row.KeySince) <= linkMaxKeyAge})
		}
	}
	slices.SortStableFunc(out, func(a, b listedSession) int {
		return cmp.Compare(btoi(a.info.Status == project.StatusOffline), btoi(b.info.Status == project.StatusOffline))
	})
	used := map[string]bool{}
	next := map[string]int{}
	for i := range out {
		name := out[i].info.Name
		if used[name] {
			for {
				next[name] = max(next[name], 1) + 1
				n := fmt.Sprintf("%s (%d)", name, next[name])
				if !raw[n] {
					name = n
					break
				}
			}
		}
		used[name] = true
		out[i].name = name
	}
	return out
}

// otherSessions is listedSessions of p as it is stored now.
func (d *daemon) otherSessions(p store.Project) ([]listedSession, error) {
	st, err := d.projectState(p)
	if err != nil {
		return nil, err
	}
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return nil, err
	}
	return d.listedSessions(p, st, rows), nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// sessionProjects lists the projects a session is in.
func (d *daemon) sessionProjects(_ context.Context, r SessionProjectsReq) ([]SessionProject, error) {
	s, err := d.liveSession(r.Session)
	if err != nil {
		return nil, err
	}
	out := []SessionProject{}
	snap := d.projectSnapshot()
	for _, p := range snap.projects {
		if !snap.holds(p, s) {
			continue
		}
		info := d.projectInfo(p, snap)
		sp := SessionProject{ID: p.ID, Label: p.Label, Side: int(p.Side), State: info.State, Paused: info.Paused,
			Hidden: snap.hidden[s.ID], Restart: !knowsProjects(s), FilesOut: info.FilesOut, Sessions: []ProjectSession{}}
		if snap.takesPart(p, s) {
			sp.Sessions = info.Sessions
		}
		out = append(out, sp)
	}
	return out, nil
}

// hideSession takes the calling session out of every project. There is no
// way back for an agent.
func (d *daemon) hideSession(_ context.Context, r ProjectSessionReq) (LocalSession, error) {
	s, err := d.liveSession(r.Session)
	if err != nil {
		return LocalSession{}, err
	}
	return d.setHidden(s, true)
}

func (d *daemon) adminHideSession(_ context.Context, r ProjectSessionReq) (LocalSession, error) {
	s, err := d.namedSession(r.Session)
	if err != nil {
		return LocalSession{}, err
	}
	return d.setHidden(s, true)
}

func (d *daemon) showSession(_ context.Context, r ProjectSessionReq) (LocalSession, error) {
	s, err := d.namedSession(r.Session)
	if err != nil {
		return LocalSession{}, err
	}
	return d.setHidden(s, false)
}

func (d *daemon) setHidden(s store.Session, hide bool) (LocalSession, error) {
	if err := d.store.HideSession(s.ID, hide); err != nil {
		return LocalSession{}, err
	}
	wakeUp(d.projListWake)
	if !hide {
		d.notifyArrival()
	}
	return LocalSession{ID: s.ID, Name: s.Name}, nil
}

// namedSession finds a live session of this machine by its ID, else by its
// name or its name without the machine's.
func (d *daemon) namedSession(ref string) (store.Session, error) {
	live, err := d.store.ListSessions()
	if err != nil {
		return store.Session{}, err
	}
	for _, is := range []func(s store.Session) bool{
		func(s store.Session) bool { return s.ID == ref },
		func(s store.Session) bool { return s.Name == ref || s.Name == d.deviceName()+"/"+ref },
	} {
		if i := slices.IndexFunc(live, is); i >= 0 {
			return live[i], nil
		}
	}
	return store.Session{}, userErr(http.StatusNotFound, "no session %q on this machine", ref)
}

// inboxKeys names the project messages s may read: those for its own IDs,
// and those for a session that is gone and had its name.
func (d *daemon) inboxKeys(s store.Session) []string { return d.inboxKeysIn(d.projectSnapshot(), s) }

func (d *daemon) inboxKeysIn(snap projectSnapshot, s store.Session) []string {
	var keys []string
	for _, p := range snap.projects {
		if p.State != store.ProjectActive || !snap.takesPart(p, s) {
			continue
		}
		rows, err := d.store.ProjectSessions(p.ID)
		if err != nil {
			d.logThrottled("cannot read a project's sessions", err)
			continue
		}
		waiting, err := d.store.ProjectWaitings(p.ID)
		if err != nil {
			d.logThrottled("cannot read a project's messages", err)
			continue
		}
		keys = append(keys, d.projectInboxKeys(p, s, snap, rows, waiting)...)
	}
	return keys
}

func (d *daemon) projectInboxKeys(p store.Project, s store.Session, snap projectSnapshot, rows []store.ProjectSession, waiting []store.ProjectWaiting) []string {
	var keys []string
	for _, r := range rows {
		if r.Session == s.ID {
			keys = append(keys, store.ProjectKey(p.ID, r.SID))
		}
	}
	name := d.projectName(s)
	for _, w := range waiting {
		if w.Name != name {
			continue
		}
		open := slices.ContainsFunc(rows, func(r store.ProjectSession) bool {
			return r.SID == w.SID && slices.ContainsFunc(snap.live, func(o store.Session) bool { return o.ID == r.Session && snap.takesPart(p, o) })
		})
		if !open {
			keys = append(keys, store.ProjectKey(p.ID, w.SID))
		}
	}
	return keys
}

// askedInboxKeys is inboxKeys for a request, none unless it asked with
// QueryProjects: what an older falar mcp asks for never holds, counts or
// acknowledges a project message.
func (d *daemon) askedInboxKeys(ctx context.Context, session string) []string {
	if !asksProjects(ctx) {
		return nil
	}
	s, ok, err := d.store.Session(session)
	if err != nil || !ok {
		return nil
	}
	return d.inboxKeys(s)
}

// projectReaders asks for a wake check of each session that can read the
// messages for sids of p.
func (d *daemon) projectReaders(id string, sids []string) {
	snap := d.projectSnapshot()
	for _, p := range snap.projects {
		if p.ID != id || !p.Wake {
			continue
		}
		for _, s := range snap.live {
			if !snap.takesPart(p, s) {
				continue
			}
			keys := d.inboxKeysIn(snap, s)
			if slices.ContainsFunc(sids, func(sid string) bool { return slices.Contains(keys, store.ProjectKey(id, sid)) }) {
				d.wakes.add(s.ID)
			}
		}
	}
}

// openVerdict is what openProject found out about an envelope.
type openVerdict int

const (
	openOK openVerdict = iota
	openDropped
	// openRetry leaves the envelope with the relay.
	openRetry
	openUnknownKey
)

// openProject checks and opens an envelope from a member st accepts, warning
// of what it drops. The caller holds projMu.
func (d *daemon) openProject(p store.Project, st *projectStatements, e project.Envelope) (project.Header, project.Message, openVerdict) {
	sl, held := d.currentProjectKeys().Get(p.ID)
	h, m, err := project.Open(e, d.now(), p.PID(), p.Self(), func(id project.MemberID) (ed25519.PublicKey, bool) {
		return st.sets[p.Side.Other()].Live[id], st.accepts(p.Side, id)
	}, func(k devicekey.KeyID) (*devicekey.EncKey, bool) {
		if !held {
			return nil, false
		}
		return sl.Lookup(k)
	})
	switch {
	case err == nil:
		return h, m, openOK
	case errors.Is(err, project.ErrStale):
		d.warnProject(p, warnProjectDropped, "an envelope older than the freshness window was dropped")
	case errors.Is(err, project.ErrFuture):
		d.warnProject(p, warnProjectClock, "an envelope dated more than 5 minutes ahead was dropped; the clock of this machine or of the other person's is probably wrong")
	case errors.Is(err, project.ErrUnknownKey):
		peek, perr := project.PeekHeader(e)
		if perr != nil {
			return h, m, openDropped
		}
		known, kerr := d.store.OwnProjectKeyKnown(p.ID, peek.ToKey)
		if kerr != nil {
			d.log.Error("cannot read the project key record", "err", kerr)
			return h, m, openRetry
		}
		if !known {
			return peek, m, openUnknownKey
		}
		d.warnProject(p, warnProjectDropped, "an envelope sealed to a key this machine has deleted was dropped")
	case errors.Is(err, project.ErrDecrypt), errors.Is(err, project.ErrBadMessage), errors.Is(err, xlink.ErrBadMessage):
		d.warnProject(p, warnProjectDropped, "an envelope that could not be opened was dropped")
	default:
		d.warnProject(p, warnProjectBadEnvelope, "the relay delivered an envelope that no machine of the other person signed for this one; it was dropped")
	}
	return h, m, openDropped
}

func (d *daemon) warnProject(p store.Project, kind, what string) {
	d.warn(kind, p.ID, fmt.Sprintf("project %q: %s", p.Label, what))
}
