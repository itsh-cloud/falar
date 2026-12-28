package daemon

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/project"
)

const (
	warnProjectBadEnvelope = "project_bad_envelope"
	warnProjectDropped     = "project_dropped"
	warnProjectClock       = "project_clock"
	warnProjectGap         = "project_gap"
	warnProjectUnknownKey  = "project_unknown_key"
	warnProjectAckConflict = "project_ack_conflict"
	warnProjectFull        = "project_full"
)

// projectFullEvery is how often the user hears that a project takes no texts.
const projectFullEvery = 24 * time.Hour

// requestBlobs is the key in projAsked for downloads and deletes of project
// files. All projects share it: what the relay limits is this machine's requests.
const requestBlobs = "blobs"

// blockForKey blocks a machine that sealed to a key this one never had.
func (d *daemon) blockForKey(p store.Project, from project.MemberID) {
	d.blockMember(p, from, warnProjectUnknownKey,
		"a machine of the other person sealed something to a key this machine has no record of: its key is in someone else's hands, or this machine runs on a restored copy of its data from before a key change")
}

// blockForRules blocks a machine that used a number or an ID twice.
func (d *daemon) blockForRules(p store.Project, from project.MemberID) {
	d.blockMember(p, from, warnProjectMisbehaved,
		"a machine of the other person signed two different things under one number, which falar never does by itself: it runs on a restored copy of its data, or its key is in someone else's hands")
}

// receiveProject handles one project envelope from the relay and reports
// whether it was consumed. Only evidence a machine signed blocks it;
// whatever a relay can do is dropped or warned.
func (d *daemon) receiveProject(ctx context.Context, id string, e project.Envelope) bool {
	if d.chain.Stops().Any() {
		return false
	}
	h, err := project.PeekHeader(e)
	readable := err == nil && h.Project.String() == id && h.Counter <= math.MaxInt64
	if readable {
		// A machine that joined a moment ago is known after a read of the state.
		if p, ok, err := d.store.Project(id); err == nil && ok && p.State != store.ProjectEnded && d.projectStranger(p, h.From) {
			known := d.mayHold(id) && d.readForStranger(ctx, id)
			d.projSyncs.add(id) // what the read asks this machine to post, or another read
			if !known && d.holdForStranger(id) {
				d.endHoldSoon()
				return false
			}
		}
	}
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, ok, err := d.store.Project(id)
	switch {
	case err != nil:
		d.log.Error("cannot read a project", "err", err)
		return false
	case !ok:
		d.warn(warnProjectBadEnvelope, "relay", "the relay delivered an envelope for a project this machine is not in")
		return true
	case p.State == store.ProjectEnded:
		return true
	case !readable:
		d.warnProject(p, warnProjectBadEnvelope, "the relay delivered an envelope that cannot be read or names another project; it was dropped")
		return true
	case p.State != store.ProjectActive:
		d.warnProject(p, warnProjectBadEnvelope, "the relay delivered an envelope before the project is active; it was dropped")
		return true
	}
	st, err := d.projectState(p)
	if err != nil {
		d.log.Error("cannot read a project's statements", "err", err)
		return false
	}
	opened, m, verdict := d.openProject(p, st, e)
	switch verdict {
	case openRetry:
		return false
	case openDropped:
		return true
	case openUnknownKey:
		d.blockForKey(p, opened.From)
		return true
	}
	h = opened
	if h.Kind == project.KindSessions {
		d.warnProject(p, warnProjectBadEnvelope, "the relay delivered a session list as a message; it was dropped")
		return true
	}
	if len(m.Notices) > 0 {
		goes, err := d.takeNotices(p, m.Notices)
		if err != nil {
			d.log.Error("cannot store a project's statements", "err", err)
			return false
		}
		if !goes {
			return true // it ended
		}
		if st, err = d.projectState(p); err != nil {
			return false
		}
		if !st.accepts(p.Side, h.From) {
			d.warnProject(p, warnProjectDropped, "a message was dropped, since the machine that sent it is no longer in the project")
			return true
		}
	}
	lane := projectLane(h.Kind)
	in := store.ProjectIncoming{Project: id, Member: h.From, ID: h.ID, Lane: lane, Counter: h.Counter, SentAt: h.SentAt, ReceivedAt: d.nowSecond(),
		SigHash: project.SigHashOf(e), From: m.From, How: m.To.How, Name: m.To.Name, SIDs: m.To.Sessions, Others: m.Others, Text: m.Text,
		Refs: m.Files, RefuseFiles: !p.FilesIn}
	v, gap, err := d.store.AcceptProjectEnvelope(in)
	switch {
	case err != nil:
		d.log.Error("cannot store a project envelope", "err", err)
		return false
	case v == store.LinkDuplicate:
		return true
	case v != store.LinkStored && v != store.LinkFull && v != store.LinkMadeRoom:
		d.blockForRules(p, h.From)
		return true
	}
	if gap > 0 {
		what := "messages"
		if lane == store.LaneControl {
			what = "acknowledgements"
		}
		d.warnProject(p, warnProjectGap, fmt.Sprintf("%d %s from machine %d of the other person may be missing", gap, what, st.number(p.Side.Other(), h.From)))
	}
	if string(m.View) == string(st.view) {
		if err := d.sameView(id, h.From, st.top); err != nil {
			d.log.Error("cannot record a machine's view", "err", err)
		}
	}
	if v == store.LinkMadeRoom {
		d.warnFull(p, true)
	}
	if v == store.LinkFull {
		d.warnFull(p, false)
		wakeUp(d.projDropWake)
		return true
	}
	if lane == store.LaneControl {
		return d.projectAcks(p, h.From, m.Acks)
	}
	d.notifyArrival()
	if len(m.Files) > 0 {
		if p.FilesIn {
			wakeUp(d.files.fetchWake)
		} else {
			wakeUp(d.projDropWake)
		}
	}
	if m.To.How != project.HowAll {
		d.projectReaders(id, m.To.Sessions)
	}
	return true
}

// warnFull tells the user that p refused a text for want of room or, with
// madeRoom, deleted others for it. Each is told once in projectFullEvery, so
// that the one does not hide the other. The caller holds projMu.
func (d *daemon) warnFull(p store.Project, madeRoom bool) {
	now, key := d.now(), p.ID
	what := "a message of the other person was refused, and more will be"
	if madeRoom {
		key += " made room"
		what = "unread messages of the other person to sessions that have ended were deleted to make room for new ones, which are refused once there are none left to delete"
	}
	if last, ok := d.projFull[key]; ok && now.Sub(last) < projectFullEvery {
		return
	}
	d.projFull[key] = now
	d.warnProject(p, warnProjectFull, fmt.Sprintf(what+": this machine keeps at most %d unread messages of a project, and %d MiB of text; have your sessions read them, or end the project link",
		store.MaxProjectUnread, store.MaxProjectUnreadBytes>>20))
}

// heedBlobs reports whether err refuses a request for a project file as one too
// many, and notes the wait, during which none goes out: each would only be
// refused, and count.
func (d *daemon) heedBlobs(err error) bool {
	if relay.ErrorCode(err) != api.CodeRateLimited {
		return false
	}
	d.heedRelay(requestBlobs, err)
	return true
}

// strangerHolds is how often the stream stops for messages of machines not known
// here while the state of their project cannot be read, for whatever reason. The
// messages of the own account wait behind them, and the other person has a hand
// in both. After that the messages are dropped without a read, and the syncs go
// on trying.
const strangerHolds = 2

// strangerHold counts the stops for one project. A state read that succeeds
// starts the count again; one message after the other would stop the stream for
// ever if each had a count of its own.
type strangerHold struct {
	n    int
	open bool      // the last stop goes on
	conn relayConn // the connection it began on
	up   bool
}

func (d *daemon) mayHold(id string) bool {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	return d.projHolds[id].n < strangerHolds
}

// readForStranger reads the state of project id, which may name a machine not
// known here, and reports whether that settled it.
func (d *daemon) readForStranger(ctx context.Context, id string) bool {
	conn, up := d.projectConn()
	d.projStateMu.Lock()
	h := d.projHolds[id]
	h.conn, h.up = conn, up
	d.projHolds[id] = h
	d.projStateMu.Unlock()
	if d.readWaits(id) {
		return false
	}
	_, err := d.readProject(ctx, id, nil)
	if errors.Is(err, errProjectMoved) {
		_, err = d.readProject(ctx, id, nil)
	}
	return err == nil || settledRefusal(err)
}

// holdForStranger reports whether the stream may stop once more for project id,
// and counts it.
func (d *daemon) holdForStranger(id string) bool {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	h := d.projHolds[id]
	if h.n >= strangerHolds {
		return false
	}
	h.n++
	h.open = true
	d.projHolds[id] = h
	return true
}

// endHolds runs before the stream starts again after a stop. One during which
// the connection broke by itself does not count: this machine's own network,
// not the state, may have been why the read failed.
func (d *daemon) endHolds() {
	conn, up := d.projectConn()
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	for id, h := range d.projHolds {
		if h.open && (!h.up || h.conn.stream == conn.stream && (h.conn.n != conn.n || !up)) {
			h.n--
		}
		h.open = false
		d.projHolds[id] = h
	}
}

// projectStranger reports whether p is not active yet or no statement known
// here adds the member id to the other side.
func (d *daemon) projectStranger(p store.Project, id project.MemberID) bool {
	st, err := d.projectState(p)
	return err == nil && (p.State != store.ProjectActive || st.signers[p.Side.Other()][id] == nil)
}

// takeNotices takes in statements a message carried and reports whether the
// project goes on.
func (d *daemon) takeNotices(p store.Project, recs []project.Record) (bool, error) {
	var in [2][]project.Record
	for _, r := range recs {
		if s, err := project.PeekStatement(r); err == nil && s.Side.Valid() {
			in[s.Side] = append(in[s.Side], r)
		}
	}
	before, err := d.projectState(p)
	if err != nil {
		return false, err
	}
	goes, err := d.takeStatements(p, in, nil, false)
	if err != nil || !goes {
		return goes, err
	}
	after, err := d.projectState(p)
	if err == nil && after != before {
		d.projSyncs.add(p.ID) // the relay may hold more, and gets what this machine signed
	}
	return true, err
}

func (d *daemon) sameView(id string, from project.MemberID, top int64) error {
	rows, err := d.store.ProjectMembers(id)
	if err != nil {
		return err
	}
	row, ok := rows[from]
	if !ok || row.EqualSeq >= top {
		return nil
	}
	row.EqualSeq = top
	return d.store.PutProjectMember(id, row)
}

// projectAcks applies the acknowledgements of a verified control envelope.
// One this machine has no matching record of blocks its signer.
func (d *daemon) projectAcks(p store.Project, from project.MemberID, acks []project.Ack) bool {
	if len(acks) == 0 {
		return true
	}
	now := d.nowSecond()
	since := later(now.Add(-ackWindow), p.CreatedAt)
	conflicts, err := d.store.ApplyProjectAcks(p.ID, from, acks, func(t time.Time) bool { return !t.Before(since) }, now)
	if err != nil {
		d.log.Error("cannot apply project acknowledgements", "err", err)
		return false
	}
	if len(conflicts) > 0 {
		ids := make([]string, 0, maxConflictIDs)
		for _, a := range conflicts[:min(len(conflicts), maxConflictIDs)] {
			ids = append(ids, a.ID)
		}
		d.log.Warn("project acknowledgements without a matching record", "project", p.ID, "ids", strings.Join(ids, ","))
		d.blockMember(p, from, warnProjectAckConflict,
			"a machine of the other person acknowledged messages this one has no record of sending: a key of either machine is in someone else's hands, or this machine runs on a restored copy of its data")
	}
	return true
}

// projectDropLoop deletes the files of messages this machine refused.
func (d *daemon) projectDropLoop(ctx context.Context) {
	tickOrWake(ctx, d.cfg.tick, d.projDropWake, nil, nil, func() {
		if d.blocked() != nil || d.relayWait(requestBlobs) > 0 {
			return
		}
		drops, err := d.store.DueBlobDrops(d.now())
		if err != nil {
			d.logThrottled("cannot read the project blobs to delete", err)
			return
		}
		for _, b := range drops {
			dctx, cancel := context.WithTimeout(ctx, postTimeout)
			err := d.relay.DeleteProjectBlob(dctx, b.Project, b.Blob)
			cancel()
			if ctx.Err() != nil || refusedPaused(err) || d.heedBlobs(err) {
				return
			}
			if err == nil || settledRefusal(err) {
				err = d.store.BlobDropped(b)
			} else {
				err = d.store.RetryBlobDrop(b, d.now().Add(maintainEvery))
			}
			if err != nil {
				d.logThrottled("cannot record a deleted project blob", err)
				return
			}
		}
	})
}

// dropProjectBlob deletes a file nobody needs any more, unless the relay asked
// to wait: it deletes the file by itself in time.
func (d *daemon) dropProjectBlob(ctx context.Context, id, blob string) {
	if d.relayWait(requestBlobs) > 0 {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	err := d.relay.DeleteProjectBlob(dctx, id, blob)
	d.heedBlobs(err)
	if err != nil && relay.ErrorCode(err) != api.CodeNotFound && ctx.Err() == nil {
		d.logThrottled("cannot delete a project blob", errors.New(cutForLog(err.Error())))
	}
}

// dropFile deletes the blob of a received file.
func (d *daemon) dropFile(ctx context.Context, p store.PendingFile) {
	if p.Project != "" {
		d.dropProjectBlob(ctx, p.Project, p.Ref.BlobID)
		return
	}
	d.dropBlob(ctx, p.Link, p.Ref.BlobID)
}

// projectFileReaders wakes the readers of a message whose file landed.
func (d *daemon) projectFileReaders(p store.PendingFile) {
	sids, err := d.store.ProjectRowSIDs(p.Row)
	if err != nil {
		d.log.Error("cannot read a project message", "err", err)
		return
	}
	d.projectReaders(p.Project, sids)
}

// inProjectMessage describes a read project message. The name is the one its
// sender is listed by, so an answer to it goes to that session.
func (d *daemon) inProjectMessage(im *InMessage, m store.Incoming, listed map[string][]listedSession) {
	im.Project, im.How, im.Others, im.FromSessionName = d.projectLabel(m.Project), m.How, m.Others, m.FromName
	list, ok := listed[m.Project]
	if !ok {
		if p, held, err := d.store.Project(m.Project); err == nil && held {
			list, _ = d.otherSessions(p) // without them the sender's own name stays
		}
		listed[m.Project] = list
	}
	if i := slices.IndexFunc(list, func(l listedSession) bool { return l.info.ID == m.FromSession && l.info.Name == m.FromName }); i >= 0 {
		im.FromSessionName = list[i].name
	}
}
