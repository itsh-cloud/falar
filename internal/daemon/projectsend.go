package daemon

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/project"
)

// Texts of project sends that cannot go out.
const (
	textMachineGone     = "the machine it was for is no longer in the project"
	textProjectNoFiles  = "no machine of the other person that could get this takes files over this project; send text, or ask them to allow files"
	textNobodyFree      = "nobody there is free: no session there is working or idle and can be woken now; nothing was sent"
	textNobodyThere     = "the other person has no open session in this project now; nothing was sent"
	textProjectNotKnown = "the relay does not answer, so it is not known who is free; nothing was sent"
	textPausedOwn       = "this project is paused: your account has more project links than its plan allows; your user can choose the one to keep with falar project keep, or see falar plan"
	textPausedOther     = "this project is paused: the other person's account has more project links than its plan allows; only they can change that"
	textProjectLate     = "the message could not be sent within 7 days"
)

func pausedProjectText(side string) string {
	if side == api.PausedOwn {
		return textPausedOwn
	}
	return textPausedOther
}

// errNotInProject answers for a project that is unknown here and for one the
// session is not in alike.
func errNotInProject(ref string) error {
	return userErr(http.StatusNotFound, "this session is in no project %q", ref)
}

// sendableProject finds the project a send of from names and checks that
// from takes part in it.
func (d *daemon) sendableProject(ref string, from store.Session) (store.Project, error) {
	p, err := d.resolveProject(ref)
	var ue *userError
	if errors.As(err, &ue) || err == nil && p.State == store.ProjectEnded {
		return p, errNotInProject(ref)
	}
	if err != nil {
		return p, err
	}
	snap, err := d.readProjectSnapshot()
	switch {
	case err != nil:
		return p, err
	case !snap.holds(p, from):
		return p, errNotInProject(ref)
	case snap.hidden[from.ID]:
		return p, userErr(http.StatusForbidden, "%s", textHiddenSession)
	case !knowsProjects(from):
		return p, userErr(http.StatusConflict, "this session was open before falar was updated; it takes part in projects after its next restart")
	case p.State != store.ProjectActive:
		return p, userErr(http.StatusConflict, "project %q is not active yet", p.Label)
	case p.Paused != "":
		return p, userErr(http.StatusConflict, "%s", pausedProjectText(p.Paused))
	}
	return p, nil
}

// sendProject sends to sessions of the other side of a project. A copy for
// each machine is stored before any is sealed, so whom it is for never
// changes.
func (d *daemon) sendProject(ctx context.Context, r SendReq, from store.Session) (SendRes, error) {
	switch {
	case r.Link != "":
		return SendRes{}, userErr(http.StatusBadRequest, "name a project or a link, not both")
	case r.To == "":
		return SendRes{}, userErr(http.StatusBadRequest, "name who gets it with to: a session of the project, %s or %s", ProjectToFree, ProjectToAll)
	case len(r.Files) > envelope.MaxFiles:
		return SendRes{}, userErr(http.StatusBadRequest, "a message carries at most %d files", envelope.MaxFiles)
	}
	if err := checkText(r.Text, len(r.Files) > 0); err != nil {
		return SendRes{}, err
	}
	files := make([]sendFile, 0, len(r.Files))
	defer func() {
		for _, f := range files {
			_ = f.f.Close()
		}
	}()
	for _, path := range r.Files {
		f, err := d.openSendFile(path)
		if err != nil {
			return SendRes{}, err
		}
		files = append(files, f)
	}
	select {
	case <-d.revoked:
		return SendRes{}, errTokenRefused
	default:
	}
	d.touch(from)
	m, dup, err := d.storeProjectSend(ctx, r, from, files)
	if err != nil {
		return SendRes{}, err
	}
	res := SendRes{ID: m.ID, Queued: true, Status: SendQueued}
	for _, c := range m.Copies {
		for _, s := range c.Sessions {
			res.SentTo = append(res.SentTo, s.Name)
		}
	}
	if len(files) > 0 {
		wakeUp(d.projUpWake)
		return res, nil
	}
	res, taken, err := d.postNewCopies(ctx, m, res)
	if !taken {
		d.release(dup) // the same may be sent again at once
	}
	return res, err
}

// storeProjectSend picks whom r is for and stores it. dup is the key that
// refuses a repeat.
func (d *daemon) storeProjectSend(ctx context.Context, r SendReq, from store.Session, files []sendFile) (_ store.ProjectSent, dup [sha256.Size]byte, err error) {
	p, err := d.sendableProject(r.Project, from)
	if err != nil {
		return store.ProjectSent{}, dup, err
	}
	if r.To == ProjectToFree && !d.knownNow(p.ID) {
		// Without the relay a message waits, but nobody can be picked.
		if _, err := d.readProject(ctx, p.ID, nil); err != nil {
			d.log.Info("the state of a project is unavailable", "project", p.ID, "err", cutForLog(err.Error()))
		}
		d.projSyncs.add(p.ID)
	}
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if p, err = d.sendableProject(p.ID, from); err != nil {
		return store.ProjectSent{}, dup, err
	}
	if !d.knownNow(p.ID) {
		if r.To == ProjectToFree {
			return store.ProjectSent{}, dup, userErr(http.StatusServiceUnavailable, "%s", textProjectNotKnown)
		}
		d.askKnown(p.ID)
	}
	sid, err := d.ownProjectSession(p, from)
	if err != nil {
		return store.ProjectSent{}, dup, err
	}
	list, err := d.otherSessions(p)
	if err != nil {
		return store.ProjectSent{}, dup, err
	}
	how, to, err := d.projectRecipients(p, r.To, list, len(files) > 0)
	if err != nil {
		return store.ProjectSent{}, dup, err
	}
	m := store.ProjectSent{Project: p.ID, FromSession: from.ID, FromSID: sid, FromName: d.projectName(from), How: how, Text: r.Text, CreatedAt: d.nowSecond()}
	if m.ID, err = envelope.NewID(); err != nil {
		return m, dup, err
	}
	if how == project.HowSession {
		m.Name = to[0].info.Name
	}
	for _, l := range to {
		i := slices.IndexFunc(m.Copies, func(c store.ProjectCopy) bool { return c.Member == l.member })
		if i < 0 {
			id, err := envelope.NewID()
			if err != nil {
				return m, dup, err
			}
			i = len(m.Copies)
			m.Copies = append(m.Copies, store.ProjectCopy{ID: id, Member: l.member})
		}
		m.Copies[i].Sessions = append(m.Copies[i].Sessions, store.CopySession{SID: l.info.ID, Name: l.name})
	}
	if len(m.Copies) == 1 {
		m.Copies[0].ID = m.ID // the only envelope there is
	}

	var sums [][sha256.Size]byte
	if len(files) > 0 {
		d.files.spoolMu.Lock()
		defer d.files.spoolMu.Unlock()
		if err := d.spoolRoom(files); err != nil {
			return m, dup, err
		}
		if m.Files, sums, err = d.spool(m.ID, files); err != nil {
			return m, dup, err
		}
	}
	// The recipient as it was written: a repeated send to free is one too.
	dupInput := []byte(from.ID + "\x00project\x00" + p.ID + "\x00" + r.To + "\x00" + r.Text)
	for _, s := range sums {
		dupInput = append(dupInput, s[:]...)
	}
	dup = sha256.Sum256(dupInput)
	if !d.reserve(dup, m.CreatedAt) {
		d.removeSpool(m.Files)
		return m, dup, userErr(http.StatusConflict, "duplicate message: the same went to %q less than 30 seconds ago", r.To)
	}
	if err := d.store.PutProjectSent(m); err != nil {
		d.release(dup)
		d.removeSpool(m.Files)
		if errors.Is(err, store.ErrProjectWaitingFull) {
			err = userErr(http.StatusConflict, "%d messages or %d MiB of text already wait for this project; this message was not sent",
				store.MaxProjectWaiting, store.MaxProjectWaitingBytes>>20)
		}
		return m, dup, err
	}
	if how == project.HowFree {
		d.projPicked[p.ID+"/"+to[0].info.ID] = to[0].counter
	}
	return m, dup, nil
}

// ownProjectSession returns the ID the other side knows from by.
func (d *daemon) ownProjectSession(p store.Project, from store.Session) (string, error) {
	find := func() (string, error) {
		rows, err := d.store.ProjectSessions(p.ID)
		if i := slices.IndexFunc(rows, func(r store.ProjectSession) bool { return r.Session == from.ID }); err == nil && i >= 0 {
			return rows[i].SID, nil
		}
		return "", err
	}
	if sid, err := find(); err != nil || sid != "" {
		return sid, err
	}
	// Its first message can come before the first look at the sessions.
	if _, err := d.updateOwnSessions(p, d.projectSnapshot()); err != nil {
		return "", err
	}
	sid, err := find()
	if err == nil && sid == "" {
		err = errNotInProject(p.Label)
	}
	return sid, err
}

// projectRecipients picks the sessions of list a send to to goes to. The
// caller holds projMu.
func (d *daemon) projectRecipients(p store.Project, to string, list []listedSession, files bool) (how string, out []listedSession, err error) {
	away := func(l listedSession) bool { return l.info.Status == project.StatusOffline }
	takes := func(ls []listedSession) []listedSession {
		return slices.DeleteFunc(slices.Clone(ls), func(l listedSession) bool { return files && !l.files })
	}
	switch to {
	case ProjectToAll:
		open := slices.DeleteFunc(slices.Clone(list), away)
		if len(open) == 0 {
			return "", nil, userErr(http.StatusConflict, "%s", textNobodyThere)
		}
		if out = takes(open); len(out) == 0 {
			return "", nil, userErr(http.StatusConflict, "%s", textProjectNoFiles)
		}
		return project.HowAll, out, nil
	case ProjectToFree:
		free := func(l listedSession) bool {
			return l.usable && (l.info.Status == project.StatusActive || l.info.Status == project.StatusIdle && l.info.CanWake)
		}
		could := slices.DeleteFunc(slices.Clone(list), func(l listedSession) bool { return !free(l) })
		if len(could) == 0 {
			return "", nil, userErr(http.StatusConflict, "%s", textNobodyFree)
		}
		if out = takes(could); len(out) == 0 {
			return "", nil, userErr(http.StatusConflict, "%s", textProjectNoFiles)
		}
		picked := func(l listedSession) int {
			at, ok := d.projPicked[p.ID+"/"+l.info.ID]
			return btoi(ok && at == l.counter)
		}
		rank := func(l listedSession) int {
			switch {
			case l.info.Status == project.StatusActive && l.info.CanWake:
				return 1
			case l.info.Status == project.StatusActive, picked(l) == 1:
				// It may be about to stop with no wake for a while. So may an
				// idle one that was picked: its machine listed it before it
				// got that message.
				return 2
			}
			return 0
		}
		slices.SortStableFunc(out, func(a, b listedSession) int {
			return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(picked(a), picked(b)), a.info.Since.Compare(b.info.Since))
		})
		return project.HowFree, out[:1], nil
	}
	i := slices.IndexFunc(list, func(l listedSession) bool { return l.info.ID == to })
	if i < 0 {
		i = slices.IndexFunc(list, func(l listedSession) bool { return l.name == to })
	}
	if i < 0 {
		return "", nil, userErr(http.StatusNotFound, "the other person has no session %[2]q in project %[1]q", p.Label, to)
	}
	if files && !list[i].files {
		return "", nil, userErr(http.StatusConflict, "%s", textProjectNoFiles)
	}
	return project.HowSession, list[i : i+1], nil
}

// postNewCopies seals and posts the copies of the new message m within the
// request, and answers for it: refused when no copy was taken and none waits.
func (d *daemon) postNewCopies(ctx context.Context, m store.ProjectSent, res SendRes) (_ SendRes, taken bool, err error) {
	pctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	if err := d.sealWaiting(m.Project, m.ID); err != nil {
		d.log.Info("a project message waits", "id", m.ID, "err", cutForLog(err.Error()))
	}
	// The loop posts what is not first in its lane or not taken now.
	now := d.now()
	due, err := d.store.DueProjectOut(now.Add(inlineHold))
	if err != nil {
		return SendRes{}, true, err
	}
	var refusal error
	for _, o := range due {
		if !slices.ContainsFunc(m.Copies, func(c store.ProjectCopy) bool { return c.ID == o.ID }) || !o.NextTry.After(now) || !d.knownNow(o.Project) {
			continue
		}
		err := d.postProject(pctx, o)
		switch code := relay.ErrorCode(err); {
		case err == nil:
			err = d.store.CopySent(o.ID)
		case inlineRefusals[code] || code == api.CodeProjectPaused || code == api.CodeUnauthorized:
			text := d.projectRefusal(o.Project, err)
			refusal = userErr(http.StatusConflict, "%s", text)
			if refusedPaused(err) {
				refusal = errPaused
			}
			d.syncRefused(o.Project, err)
			err = d.store.EndCopy(o.ID, store.SignedRefused, text)
		default:
			err = d.store.MarkProjectRetry(o.ID, d.now())
		}
		if err != nil {
			return SendRes{}, true, err
		}
	}
	for _, c := range m.Copies {
		if err := d.store.ReleaseProjectOut(c.ID, now); err != nil {
			return SendRes{}, true, err
		}
	}
	wakeUp(d.projWake)
	stored, ok, err := d.store.ProjectSentByID(m.ID)
	if err != nil || !ok {
		return res, true, err
	}
	count := map[store.SignedStatus]int{}
	reason := ""
	for _, c := range stored.Copies {
		count[c.Status]++
		reason = cmp.Or(reason, c.Error)
	}
	switch gone := count[store.SignedRefused] + count[store.SignedFailed]; {
	case gone == len(stored.Copies):
		return SendRes{}, false, cmp.Or(refusal, userErr(http.StatusConflict, "%s", reason))
	case count[store.CopyWaiting] > 0 && count[store.SignedQueued] == 0:
		res.Status = SendHeld
	case count[store.CopyWaiting]+count[store.SignedQueued] == 0:
		res.Queued, res.Status = false, SendSent
	}
	return res, true, nil
}

// tickOrWake is tickEvery that also runs fn when wake says so, and after
// release when one of releases, which can be nil, has come.
func tickOrWake(ctx context.Context, interval time.Duration, wake <-chan struct{}, releases <-chan time.Time, release func(at time.Time), fn func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
		case at := <-releases:
			release(at)
		}
		fn()
	}
}

// projectLoop seals what waits for a machine, and posts what is sealed.
func (d *daemon) projectLoop(ctx context.Context) {
	tickOrWake(ctx, d.cfg.tick, d.projWake, d.releases.projOutbox, d.releaseProjectOutbox, func() {
		d.syncProjectsOnConn(false)
		waiting, ok := d.waitingProjectSent()
		if !ok {
			return
		}
		done := map[string]bool{}
		for _, m := range waiting {
			if done[m.Project] {
				continue
			}
			done[m.Project] = true
			if err := d.sealWaiting(m.Project, ""); err != nil && ctx.Err() == nil && !errors.Is(err, errNotKnown) {
				d.logThrottled("cannot seal a project message", errors.New(cutForLog(err.Error())))
			}
		}
		d.flushProjectOutbox(ctx)
	})
}

// waitingProjectSent reads the messages with a copy that is not sealed yet,
// for the loops, which do nothing in a stop or a pause.
func (d *daemon) waitingProjectSent() ([]store.ProjectSent, bool) {
	if d.blocked() != nil {
		return nil, false
	}
	waiting, err := d.store.WaitingProjectSent()
	if err != nil {
		d.logThrottled("cannot read the waiting project messages", err)
	}
	return waiting, err == nil
}

// sealWaiting seals the copies of project id that may go out now, in the
// order in which each session sent them to each machine. One that has to
// wait holds up no other machine's. The copies of the message inline are left
// to the request that sends it for inlineHold.
func (d *daemon) sealWaiting(id, inline string) error {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if err := d.blocked(); err != nil {
		return err
	}
	waiting, err := d.store.WaitingProjectSent()
	if err != nil {
		return err
	}
	waiting = slices.DeleteFunc(waiting, func(m store.ProjectSent) bool { return m.Project != id })
	if len(waiting) == 0 {
		return nil
	}
	now := d.nowSecond()
	for _, m := range waiting {
		if now.Sub(m.CreatedAt) >= envelope.Freshness {
			if err := d.endWaiting(m, store.SignedFailed, textProjectLate); err != nil {
				return err
			}
		}
	}
	if !d.knownNow(id) {
		d.askKnown(id)
		return errNotKnown
	}
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State != store.ProjectActive {
		return err
	}
	if p.Paused != "" {
		// Refused, not kept: the sender hears why.
		for _, m := range waiting {
			if err := d.endWaiting(m, store.SignedRefused, pausedProjectText(p.Paused)); err != nil {
				return err
			}
		}
		return nil
	}
	if d.needsFreshKey(p) {
		if p.Pending == nil { // else the sync that failed is made again in its time
			d.askKnown(id) // the sync announces one, and the next pass seals
		}
		return nil
	}
	stuck := map[string]bool{}
	for _, m := range waiting {
		for _, c := range m.Copies {
			lane := m.FromSession + "/" + c.Member.String()
			if c.Status != store.CopyWaiting || stuck[lane] {
				continue
			}
			next := now
			if m.ID == inline {
				next = now.Add(inlineHold)
			}
			ok, err := d.sealCopy(id, m, c, now, next)
			if err != nil {
				return err
			}
			stuck[lane] = !ok
		}
	}
	return nil
}

// sealCopy seals the copy c of m, due at next, or ends it, and reports false
// when it waits.
func (d *daemon) sealCopy(id string, m store.ProjectSent, c store.ProjectCopy, now, next time.Time) (bool, error) {
	p, st, row, ok, err := d.sealableTo(id, c.Member)
	switch {
	case err != nil:
		return false, err
	case st != nil && !st.accepts(p.Side, c.Member):
		return true, d.endCopy(m, c.ID, store.SignedFailed, textMachineGone)
	case !ok:
		return false, nil // no announcement yet, or the connection went away
	case len(m.Files) > 0 && !row.Files:
		return true, d.endCopy(m, c.ID, store.SignedFailed, textProjectNoFiles)
	case len(m.Files) > 0 && now.Sub(d.waitingSince(m.CreatedAt)) >= fileBlobLife:
		return true, d.endCopy(m, c.ID, store.SignedFailed, "the files expired on the relay before the message could be sent")
	case len(c.Blobs) < len(m.Files), now.Sub(row.KeySince) > linkMaxKeyAge:
		return false, nil
	}
	msg := copyMessage(m, c)
	tell, err := d.noticesFor(p, st, row, now)
	if err != nil {
		return false, err
	}
	msg.Notices = tell.first
	err = d.store.Update(func(tx *store.Tx) error {
		e, n, err := d.sealProject(tx, p, st, row, project.KindText, c.ID, now, msg)
		if err != nil {
			return err
		}
		if err := tx.QueueProjectOut(store.ProjectOutgoing{ID: c.ID, Project: id, Member: c.Member, Lane: store.LaneText, Counter: n,
			Envelope: e, CreatedAt: now, NextTry: next}); err != nil {
			return err
		}
		// Only a text makes an own remove an old one. One the relay loses is never shown as
		// delivered, while nobody notices a lost acknowledgement.
		if err := tx.TextToldProjectMember(id, c.Member, st.top); err != nil {
			return err
		}
		if err := d.queueRest(tx, p, st, row, tell, now); err != nil {
			return err
		}
		return tx.CopySealed(c.ID, project.SigHashOf(e), now)
	})
	if errors.Is(err, project.ErrTooLarge) {
		return true, d.endCopy(m, c.ID, store.SignedFailed, "the message is too long to be sent; shorten it")
	}
	if err != nil {
		return false, err
	}
	d.sweepSealed(m)
	return true, nil
}

// copyMessage is what the envelope of the copy c of m says.
func copyMessage(m store.ProjectSent, c store.ProjectCopy) project.Message {
	msg := project.Message{From: project.Session{ID: m.FromSID, Name: m.FromName}, To: project.Address{How: m.How, Name: m.Name}, Text: m.Text}
	for _, s := range c.Sessions {
		msg.To.Sessions = append(msg.To.Sessions, s.SID)
	}
	if m.How == project.HowAll {
		msg.Others = -1 // the session that reads it is none of them
		for _, o := range m.Copies {
			msg.Others += len(o.Sessions)
		}
	}
	for _, f := range m.Files {
		f.BlobID = c.Blobs[f.Idx]
		msg.Files = append(msg.Files, f.Ref())
	}
	return msg
}

// projectLane is the counter lane of envelopes of kind.
func projectLane(kind string) string {
	switch kind {
	case project.KindControl:
		return store.LaneControl
	case project.KindSessions:
		return store.LaneSessions
	}
	return store.LaneText
}

// sealProject seals msg for the member row under the next counter of its
// kind, which is never handed out again.
func (d *daemon) sealProject(tx *store.Tx, p store.Project, st *projectStatements, row store.ProjectMember, kind, id string, now time.Time, msg project.Message) (project.Envelope, uint64, error) {
	signer, err := d.projectSigner(p.ID)
	if err != nil {
		return project.Envelope{}, 0, err
	}
	n, err := tx.NextProjectCounter(p.ID, row.Member, projectLane(kind))
	if err != nil {
		return project.Envelope{}, 0, err
	}
	msg.View = st.view
	e, err := project.Seal(signer, row.Enc, project.Header{ID: id, Project: p.PID(), Kind: kind, To: row.Member, Counter: n, SentAt: now}, msg)
	return e, n, err
}

// noticesFor returns what the member with row has to be told now. While control
// envelopes for it wait in the outbox there is no rest, so that a relay that
// takes none does not let them pile up.
func (d *daemon) noticesFor(p store.Project, st *projectStatements, row store.ProjectMember, now time.Time) (notices, error) {
	tell := projectNotices(p, st, row, now, d.cfg.noticePick)
	waiting, err := d.store.ProjectControlPending(p.ID, row.Member)
	if waiting {
		tell.rest = nil
	}
	return tell, err
}

// queueRest queues the control envelopes for what tell could not put into the
// envelope with a text or an acknowledgement.
func (d *daemon) queueRest(tx *store.Tx, p store.Project, st *projectStatements, row store.ProjectMember, tell notices, now time.Time) error {
	if len(tell.rest) == 0 {
		return nil
	}
	for _, part := range tell.rest {
		if err := d.queueControl(tx, p, st, row, project.Message{Notices: part}, now); err != nil {
			return err
		}
	}
	var at time.Time
	if tell.all {
		at = now
	}
	return tx.ToldProjectMember(p.ID, row.Member, tell.told, at)
}

func (d *daemon) queueControl(tx *store.Tx, p store.Project, st *projectStatements, row store.ProjectMember, msg project.Message, now time.Time) error {
	id, err := envelope.NewID()
	if err != nil {
		return err
	}
	e, n, err := d.sealProject(tx, p, st, row, project.KindControl, id, now, msg)
	if err != nil {
		return err
	}
	return tx.QueueProjectOut(store.ProjectOutgoing{ID: id, Project: p.ID, Member: row.Member, Lane: store.LaneControl, Counter: n, Envelope: e,
		CreatedAt: now, NextTry: now})
}

// endWaiting ends the copies of m that are not sealed yet, in m too.
func (d *daemon) endWaiting(m store.ProjectSent, st store.SignedStatus, reason string) error {
	for i, c := range m.Copies {
		if c.Status != store.CopyWaiting {
			continue
		}
		if err := d.endCopy(m, c.ID, st, reason); err != nil {
			return err
		}
		m.Copies[i].Status = st
	}
	return nil
}

// endCopy ends the copy id of m, which was never delivered.
func (d *daemon) endCopy(m store.ProjectSent, id string, st store.SignedStatus, reason string) error {
	if err := d.store.EndCopy(id, st, reason); err != nil {
		return err
	}
	d.sweepSealed(m)
	d.log.Info("a project message ended", "id", m.ID, "status", string(st), "reason", reason)
	return nil
}

// sweepSealed removes m's spooled files once no copy needs them.
func (d *daemon) sweepSealed(m store.ProjectSent) {
	if len(m.Files) == 0 {
		return
	}
	if now, ok, err := d.store.ProjectSentByID(m.ID); err == nil && (!ok || len(now.Files) == 0) {
		d.removeSpool(m.Files)
	}
}

func (d *daemon) postProject(ctx context.Context, o store.ProjectOutgoing) error {
	pctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	_, err := d.relay.SendProject(pctx, o.Project, o.Envelope)
	return err
}

// projectRefusal is the text of a send the relay refused.
func (d *daemon) projectRefusal(id string, err error) string {
	label := id
	paused := api.PausedOther
	if p, ok, serr := d.store.Project(id); serr == nil && ok {
		label, paused = p.Label, cmp.Or(p.Paused, paused)
	}
	var ae *relay.APIError
	if !errors.As(err, &ae) {
		return fmt.Sprintf("project %q: %s", label, err)
	}
	if ae.Code == api.CodeProjectPaused {
		return pausedProjectText(paused)
	}
	text := ae.Error()
	if ae.Code == api.CodeNotFound {
		text = textMachineGone
	}
	switch ae.Limit {
	case api.LimitProjectRate:
		text = fmt.Sprintf("your account's send rate over this project is used up; try again in %d seconds", max(int(ae.RetryAfter/time.Second), 1))
	case api.LimitProjectDay:
		text = "your account's daily message cap over this project is reached; it resets at 00:00 UTC"
	case api.LimitProjectBytes:
		text = "your account's daily volume over this project is used up; it resets at 00:00 UTC"
	case api.LimitProjectQueue:
		text = "too much is waiting for that machine; try again once it has caught up"
	case api.LimitAccountDay:
		text = "your account's daily message cap is reached; it resets at 00:00 UTC"
	}
	return fmt.Sprintf("project %q: %s", label, text)
}

// flushProjectOutbox posts the oldest due envelope of each lane until none
// is due.
func (d *daemon) flushProjectOutbox(ctx context.Context) {
	for ctx.Err() == nil && d.blocked() == nil {
		due, err := d.store.DueProjectOut(d.now())
		if err != nil {
			d.log.Error("cannot read the project outbox", "err", err)
			return
		}
		moved := false
		for _, o := range due {
			// What was sealed before the connection went away waits for the
			// statements too: its machine may have been removed meanwhile.
			if !d.knownNow(o.Project) {
				d.askKnown(o.Project)
				continue
			}
			if d.postProjectOut(ctx, o) {
				moved = true
			}
		}
		if !moved {
			return
		}
	}
}

// postProjectOut is postLinkOut for a project.
func (d *daemon) postProjectOut(ctx context.Context, o store.ProjectOutgoing) bool {
	control := o.Lane == store.LaneControl
	now := d.now()
	if control && !now.Before(o.CreatedAt.Add(controlMaxAge)) {
		if err := d.store.DeleteProjectOut(o.ID); err != nil {
			d.log.Error("cannot drop a project control envelope", "id", o.ID, "err", err)
			return false
		}
		return true
	}
	began := time.Now()
	err := d.postProject(ctx, o)
	if err == nil {
		if control {
			err = d.store.DeleteProjectOut(o.ID)
		} else {
			err = d.store.CopySent(o.ID)
		}
		if err != nil {
			d.log.Error("cannot record a sent project envelope", "id", o.ID, "err", err)
			return false
		}
		return true
	}
	if ctx.Err() != nil || refusedPaused(err) {
		return false // the envelope waits out a pause as it is
	}
	code := relay.ErrorCode(err)
	var ae *relay.APIError
	answered := errors.As(err, &ae)
	wait, own := d.backoff(o.Attempts), true
	if o.Attempts == 0 {
		d.syncRefused(o.Project, err)
	}
	switch {
	case control && code == api.CodeProjectPaused:
		wait, own = controlRetryMin, false
	case control && answered:
		wait, own = min(max(ae.RetryAfter, controlRetryMin), controlRetryMax), false
	case control:
		wait = min(wait, controlRetryMax)
	case queuedRefusals[code] || code == api.CodeProjectPaused:
		text := d.projectRefusal(o.Project, err)
		if err := d.store.EndCopy(o.ID, store.SignedRefused, text); err != nil {
			d.log.Error("cannot end a refused project message", "id", o.ID, "err", err)
			return false
		}
		d.warn(warnSendRefused, o.Project, TextProjectSendRefused+text)
		return true
	case (code == api.CodeRateLimited || code == api.CodeUnavailable) && answered && ae.RetryAfter > 0:
		wait, own = ae.RetryAfter, false
	}
	d.releases.proj.set(o.ID, own, began)
	if err := d.store.MarkProjectRetry(o.ID, ceilSecond(now.Add(wait))); err != nil {
		d.log.Error("cannot reschedule a project envelope", "id", o.ID, "err", err)
	}
	return false
}

// flushProjectAcks is flushLinkAcks for projects: what the member has to be
// told goes first, and acknowledgements fill the rest of the envelope.
func (d *daemon) flushProjectAcks(ctx context.Context) {
	targets, err := d.store.ProjectAckTargets()
	if err != nil {
		d.log.Error("cannot read the project acknowledgement queue", "err", err)
		return
	}
	if len(targets) == 0 {
		return
	}
	for _, t := range targets {
		if ctx.Err() != nil || d.blocked() != nil {
			return
		}
		if pending, err := d.store.ProjectControlPending(t.Project, t.Member); err != nil || pending {
			continue
		}
		if err := d.sealProjectAcks(t); err != nil && ctx.Err() == nil {
			d.logThrottled("cannot seal project acknowledgements", errors.New(cutForLog(err.Error())))
		}
	}
	wakeUp(d.projWake)
}

const ackSize = 256 // the most JSON one acknowledgement takes

func (d *daemon) sealProjectAcks(t store.ProjectAckTarget) error {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if !d.knownNow(t.Project) {
		d.askKnown(t.Project)
		return nil
	}
	p, st, row, ok, err := d.sealableTo(t.Project, t.Member)
	if err != nil || !ok || p.Paused != "" {
		return err
	}
	now := d.nowSecond()
	tell, err := d.noticesFor(p, st, row, now)
	if err != nil {
		return err
	}
	return d.store.Update(func(tx *store.Tx) error {
		msg := project.Message{Notices: tell.first}
		size := controlLimit
		for _, r := range msg.Notices {
			size -= recordSize(r)
		}
		acks, err := tx.TakeProjectAcks(p.ID, t.Member, min(max(size/ackSize, 1), envelope.MaxAcks))
		if err != nil || len(acks)+len(msg.Notices) == 0 {
			return err
		}
		msg.Acks = acks
		if err := d.queueControl(tx, p, st, row, msg, now); err != nil {
			return err
		}
		return d.queueRest(tx, p, st, row, tell, now)
	})
}

// projectUploadLoop uploads the files of waiting project messages, a blob
// for each machine that gets them.
func (d *daemon) projectUploadLoop(ctx context.Context) {
	retry := map[string]fileRetry{}
	tickOrWake(ctx, d.cfg.tick, d.projUpWake, d.releases.projUploads, func(at time.Time) { releaseUploads(retry, at) }, func() {
		waiting, _ := d.waitingProjectSent()
		for _, m := range waiting {
			for _, c := range m.Copies {
				if c.Status == store.CopyWaiting && len(c.Blobs) < len(m.Files) && ctx.Err() == nil && d.blocked() == nil {
					d.uploadCopy(ctx, m, c, retry)
				}
			}
		}
	})
}

// uploadCopy uploads the files c of m still lacks, until one fails.
func (d *daemon) uploadCopy(ctx context.Context, m store.ProjectSent, c store.ProjectCopy, retry map[string]fileRetry) {
	now := d.now()
	end := func(reason string) {
		delete(retry, c.ID)
		if err := d.endCopy(m, c.ID, store.SignedFailed, reason); err != nil {
			d.log.Error("cannot end a project message", "id", m.ID, "err", err)
		}
	}
	if now.Sub(d.waitingSince(m.CreatedAt)) >= fileDeadline {
		end("the files could not be uploaded within 2 hours")
		return
	}
	if r, ok := retry[c.ID]; ok && now.Before(r.next) || !d.knownNow(m.Project) {
		return
	}
	d.projMu.Lock()
	p, st, row, ok, err := d.sealableTo(m.Project, c.Member)
	d.projMu.Unlock()
	switch {
	case err != nil || p.Paused != "":
		return
	case st != nil && !st.accepts(p.Side, c.Member):
		end(textMachineGone)
		return
	case !ok:
		return
	case !row.Files:
		end(textProjectNoFiles)
		return
	}
	for _, o := range m.Files {
		if c.Blobs[o.Idx] != "" {
			continue
		}
		began := time.Now()
		blob, err := d.uploadProjectFile(ctx, m.Project, c.Member, o)
		if err == nil {
			if err := d.store.SetProjectBlob(c.ID, o.Idx, blob); err != nil {
				d.log.Error("cannot record an uploaded file", "err", err)
				return
			}
			continue
		}
		code := relay.ErrorCode(err)
		if retry[c.ID].attempts == 0 {
			d.syncRefused(m.Project, err)
		}
		switch {
		case ctx.Err() != nil || refusedPaused(err):
		case code == api.CodeProjectPaused:
			end(d.projectRefusal(m.Project, err))
		case uploadRefusals[code]:
			end(d.uploadRefusal(ctx, code, o.Size))
		case errors.Is(err, errSpoolGone):
			end("a file of this message is no longer in the spool")
		default:
			r := retry[c.ID]
			r.attempts++
			wait, from := fileBackoff(r.attempts, err, began, errors.Is(err, relay.ErrTransferCut))
			r.next, r.from = d.now().Add(wait), from
			retry[c.ID] = r
			d.logThrottled("cannot upload a file", errors.New(cutForLog(err.Error())))
		}
		return
	}
	delete(retry, c.ID)
	wakeUp(d.projWake)
}

func (d *daemon) uploadProjectFile(ctx context.Context, id string, to project.MemberID, o store.OutFile) (string, error) {
	f, err := d.openSpooled(o)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	created, err := d.relay.PutProjectBlob(ctx, id, to, f, o.Size+filecrypt.Overhead)
	return created.ID, err
}

// projectSent lists the newest messages session sent over projects, or the
// one id names.
func (d *daemon) projectSent(session, id string, limit int) ([]SentMessage, error) {
	var ms []store.ProjectSent
	var err error
	if id == "" {
		ms, err = d.store.ProjectSentBy(session, limit)
	} else {
		var m store.ProjectSent
		var ok bool
		if m, ok, err = d.store.ProjectSentByID(id); ok && m.FromSession == session {
			ms = append(ms, m)
		}
	}
	if err != nil {
		return nil, err
	}
	out := make([]SentMessage, len(ms))
	for i, m := range ms {
		out[i] = d.shownSent(m)
	}
	return out, nil
}

func (d *daemon) shownSent(m store.ProjectSent) SentMessage {
	out := SentMessage{ID: m.ID, Project: d.projectLabel(m.Project), How: m.How, SentAt: m.CreatedAt}
	count := map[store.SignedStatus]int{}
	var failed []string
	for _, c := range m.Copies {
		count[c.Status]++
		if c.Error != "" {
			var who []string
			for _, s := range c.Sessions {
				who = append(who, fmt.Sprintf("%q", s.Name))
			}
			failed = append(failed, strings.Join(who, ", ")+": "+c.Error)
		}
		for _, s := range c.Sessions {
			out.SentTo = append(out.SentTo, s.Name)
			if !s.DeliveredAt.IsZero() {
				out.Delivered++
				out.DeliveredAt = later(out.DeliveredAt, s.DeliveredAt)
			}
			if !s.ReadAt.IsZero() {
				out.Read++
				out.ReadAt = later(out.ReadAt, s.ReadAt)
			}
		}
	}
	total := len(out.SentTo)
	switch {
	case count[store.CopyWaiting] > 0 && len(m.Files) > 0:
		out.Status = string(store.SignedUploading)
	case count[store.CopyWaiting] > 0:
		out.Status = string(store.SignedHeld)
	case count[store.SignedQueued] > 0:
		out.Status = string(store.SignedQueued)
	case out.Read == total:
		out.Status = string(store.SignedRead)
	case out.Delivered == total:
		out.Status = string(store.SignedDelivered)
	case count[store.SignedSent] > 0 && d.now().Sub(m.CreatedAt) >= store.SignedExpiry:
		out.Status = string(store.SignedExpired)
	case count[store.SignedSent] > 0:
		out.Status = string(store.SignedSent)
	case count[store.SignedRefused] > 0:
		out.Status = string(store.SignedRefused)
	default:
		out.Status = string(store.SignedFailed)
	}
	// These say that the message has reached everybody it is for.
	if out.Delivered < total {
		out.DeliveredAt = time.Time{}
	}
	if out.Read < total {
		out.ReadAt = time.Time{}
	}
	out.Error = strings.Join(failed, "; ")
	return out
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// projectLabel is the label of project id, or the ID once it is gone.
func (d *daemon) projectLabel(id string) string {
	if p, ok, err := d.store.Project(id); err == nil && ok {
		return p.Label
	}
	return id
}
