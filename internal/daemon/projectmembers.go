package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

const (
	warnProjectMisbehaved = "project_misbehaved"
	warnProjectBlocked    = "project_blocked"
	warnProjectFlood      = "project_flood"
	warnProjectNotRemoved = "project_not_removed"
)

// projectStatements is what the stored statements of a project say.
type projectStatements struct {
	stored []store.ProjectStatement
	bodies []project.Statement // of stored
	recs   [2][]project.Record
	// ledgers answer everything about recs, whose signatures are checked once.
	ledgers [2]*project.Ledger
	sets    [2]project.Set
	// signers are the keys ever added to each side, its root included.
	signers [2]map[project.MemberID]ed25519.PublicKey
	// order is everyone ever on a side in the order they joined, which gives
	// each machine its number.
	order [2][]project.MemberID
	view  []byte
	top   int64 // the newest statement's Seq
	// stale says that the stored statements changed since. Its ledgers still
	// save the next state most checks.
	stale bool
}

// accepts reports whether side takes envelopes of the member id of the other
// side and seals to it. A key that side knows as one of its own stays that,
// also when the other side adds it.
func (st *projectStatements) accepts(side project.Side, id project.MemberID) bool {
	return st.signers[side][id] == nil && st.sets[side.Other()].Live[id] != nil && !st.sets[side].Blocks[id]
}

// accepted are the members accepts takes, in the order they joined.
func (st *projectStatements) accepted(side project.Side) []project.MemberID {
	return slices.DeleteFunc(slices.Clone(st.order[side.Other()]), func(id project.MemberID) bool { return !st.accepts(side, id) })
}

// number is the number people know the member id of side by, from 1.
func (st *projectStatements) number(side project.Side, id project.MemberID) int {
	return slices.Index(st.order[side], id) + 1
}

// projectState returns what the stored statements of p say, computed again
// only after they changed.
func (d *daemon) projectState(p store.Project) (*projectStatements, error) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	known := d.projStates[p.ID]
	switch {
	case known == nil:
		known = &projectStatements{}
	case !known.stale:
		return known, nil
	}
	stored, err := d.store.ProjectStatements(p.ID)
	if err != nil {
		return nil, err
	}
	st := &projectStatements{stored: stored, bodies: make([]project.Statement, len(stored))}
	for i, s := range stored {
		if st.bodies[i], err = project.PeekStatement(s.Record); err != nil {
			return nil, err
		}
		st.recs[s.Side] = append(st.recs[s.Side], s.Record)
		st.top = max(st.top, s.Seq)
	}
	for side, root := range p.Roots {
		if root == nil {
			return st, nil // before the redemption is pinned; not kept
		}
		st.ledgers[side] = project.NewLedger(root, p.PID(), project.Side(side), st.recs[side], known.ledgers[side])
		st.sets[side] = st.ledgers[side].Set()
		st.signers[side], st.order[side] = everAdded(root, st.recs[side])
	}
	st.view = project.View(st.recs[0], st.recs[1])
	d.projStates[p.ID] = st
	return st, nil
}

// everAdded returns the keys the valid adds in recs lead to from root, and
// their order. Every machine that knows the same statements orders them the
// same way.
func everAdded(root ed25519.PublicKey, recs []project.Record) (map[project.MemberID]ed25519.PublicKey, []project.MemberID) {
	type joined struct {
		id project.MemberID
		at time.Time
	}
	first := project.MemberIDOf(root)
	keys := map[project.MemberID]ed25519.PublicKey{first: root}
	var js []joined
	at := map[project.MemberID]int{}
	for _, r := range recs { // stored ones, which project.Valid returned
		s, err := project.PeekStatement(r)
		if err != nil || s.Kind != project.KindAdd || s.Member == first {
			continue
		}
		if i, ok := at[s.Member]; ok {
			if s.Time.Before(js[i].at) {
				js[i].at = s.Time
			}
			continue
		}
		at[s.Member] = len(js)
		keys[s.Member] = s.Sign
		js = append(js, joined{s.Member, s.Time})
	}
	slices.SortFunc(js, func(a, b joined) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return bytes.Compare(a.id[:], b.id[:])
	})
	order := []project.MemberID{first}
	for _, j := range js {
		order = append(order, j.id)
	}
	return keys, order
}

// forgetProject drops what is computed of project id.
func (d *daemon) forgetProject(id string) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	delete(d.projStates, id)
	delete(d.projRead, id)
	delete(d.projHolds, id)
	delete(d.projDue, id)
}

// changeStatements changes the stored statements of a project and what is
// computed of them.
func (d *daemon) changeStatements(id string, side project.Side, c store.StatementChange) error {
	if len(c.Add)+len(c.Posted)+len(c.Drop) == 0 {
		return nil
	}
	err := d.store.ChangeProjectStatements(id, side, c)
	d.forgetStatements(id)
	return err
}

// forgetStatements has the statements of project id read again.
func (d *daemon) forgetStatements(id string) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	if st := d.projStates[id]; st != nil {
		d.projStates[id] = &projectStatements{stale: true, ledgers: st.ledgers}
	}
}

// noteChecked keeps l, which checked statements that were just stored, for the
// next state of project id.
func (d *daemon) noteChecked(id string, side project.Side, l *project.Ledger) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	if st := d.projStates[id]; st != nil && st.stale {
		st.ledgers[side] = l
	}
}

var errOfferUnverified = errors.New("daemon: the relay served an offer that does not verify for the project")

var errTooManyStatements = errors.New("daemon: a side of a project has too many machines")

// maxSideStatements is how many statements of one side a machine works with.
// People need a few hundred at most. A stolen machine can sign many more,
// which every machine would check at each start.
const maxSideStatements = 2000

// mergeStatements stores what project.Valid keeps of in, statements of side
// from outside, and returns the new ones. A check like the relay's own could
// be led to drop a remove by withholding an add.
func (d *daemon) mergeStatements(p store.Project, side project.Side, in []project.Record) ([]project.Record, error) {
	st, err := d.projectState(p)
	if err != nil {
		return nil, err
	}
	have := make(map[project.StatementID]bool, len(st.stored))
	for _, s := range st.stored {
		have[s.ID] = true
	}
	all := slices.Clone(st.recs[side])
	for _, r := range in {
		if id := project.StatementIDOf(r); !have[id] {
			all = append(all, r)
		}
	}
	if len(all) == len(st.recs[side]) {
		return nil, nil
	}
	ledger := project.NewLedger(p.Roots[side], p.PID(), side, all, st.ledgers[side])
	valid := ledger.Valid()
	if ledger.Set().TooMany || len(valid) > maxSideStatements {
		return nil, errTooManyStatements
	}
	keep := make(map[project.StatementID]bool, len(valid))
	var add []project.Record
	for _, r := range valid {
		id := project.StatementIDOf(r)
		keep[id] = true
		if !have[id] {
			add = append(add, r)
		}
	}
	var drop []project.StatementID // only of a signer that floods
	for _, s := range st.stored {
		if s.Side == side && !keep[s.ID] {
			drop = append(drop, s.ID)
		}
	}
	if err := d.changeStatements(p.ID, side, store.StatementChange{Add: add, Drop: drop}); err != nil {
		return nil, err
	}
	d.noteChecked(p.ID, side, ledger)
	return add, nil
}

// takeStatements merges in into p's statements, stores what this machine has
// to sign for them, and reports whether p goes on. Removes are signed only
// when in is all the relay has (fetched), since one keeps nothing this
// machine has not seen. served are the own side's members in that answer. The
// caller holds projMu.
func (d *daemon) takeStatements(p store.Project, in [2][]project.Record, served []api.ProjectMember, fetched bool) (bool, error) {
	before, err := d.projectState(p)
	if err != nil {
		return false, err
	}
	for side := range in {
		added, err := d.mergeStatements(p, project.Side(side), in[side])
		if errors.Is(err, errTooManyStatements) {
			d.warnProjectEnd(p, warnProjectFlood, endTooMany)
			d.endProject(p, endTooMany, "too many machines")
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if len(added) > 0 && project.Side(side) == p.Side {
			if fetched {
				// The read that brought them counts once all it leads to is signed.
				d.projStateMu.Lock()
				d.staleRead(p.ID)
				d.projStateMu.Unlock()
			} else {
				d.readAgain(p.ID)
			}
		}
		if err := d.alarmBlocks(p, project.Side(side), added); err != nil {
			return false, err
		}
	}
	st, err := d.projectState(p)
	if err != nil {
		return false, err
	}
	if st.sets[p.Side].Live[p.Self()] == nil {
		if p.State == store.ProjectJoining {
			return false, nil // the relay counts it in, but no add that counts does
		}
		d.warnProjectEnd(p, warnProjectRemoved, endRemoved)
		d.endProject(p, endRemoved, "a statement removed this machine")
		return false, nil
	}
	for id := range st.sets[p.Side.Other()].Flooding {
		if !st.sets[p.Side].Blocks[id] {
			d.warn(warnProjectFlood, p.ID+"/"+id.String(), fmt.Sprintf(
				"project %q: machine %d of the other person signed more changes than falar ever signs; your machines no longer take anything from it", p.Label, st.number(p.Side.Other(), id)))
			if err := d.signBlock(p, id); err != nil {
				return false, err
			}
		}
	}
	if err := d.noteLive(p, st); err != nil {
		return false, err
	}
	// Before the removals: the devices say whose member a revocation ends.
	if err := d.noteOwnDevices(p, st, served); err != nil {
		return false, err
	}
	if fetched {
		if err := d.removeMachines(p, st); err != nil {
			return false, err
		}
	}
	if st, err = d.projectState(p); err != nil {
		return false, err
	}
	if err := d.dropGoneMembers(p, st); err != nil {
		return false, err
	}
	if len(st.accepted(p.Side)) == 0 {
		reason := endNoMachine
		for id := range st.sets[p.Side.Other()].Live {
			reason = endMisbehaved
			if st.signers[p.Side][id] != nil && !st.sets[p.Side].Blocks[id] {
				reason = endSharedKey // which side was wrong to add it nobody can tell
				break
			}
		}
		d.warnProjectEnd(p, warnProjectEnded, reason)
		d.endProject(p, reason, "no machine of the other side is left")
		return false, nil
	}
	for _, id := range st.accepted(p.Side) {
		if !before.accepts(p.Side, id) {
			// The event of its list was dropped if it came before its add.
			d.projLists.add(p.ID + "/" + id.String())
		}
	}
	return true, nil
}

// removeMachines signs what the own side needs: removes of the machines the
// account revoked and of those that flood, and those that cover what others
// removed.
func (d *daemon) removeMachines(p store.Project, st *projectStatements) error {
	targets, err := d.goneMachines(p, st)
	if err != nil {
		return err
	}
	for id := range st.sets[p.Side].Flooding {
		if id != p.Self() && !st.sets[p.Side].Removed[id] {
			name, _ := d.memberName(p, st, id)
			d.warn(warnProjectFlood, p.ID+"/"+id.String(), fmt.Sprintf(
				"project %q: %s of your account signed more changes than falar ever signs and was removed from the project; revoke it with falar devices revoke if it is not in your hands",
				p.Label, name))
			targets = append(targets, id)
		}
	}
	return d.signRemovals(p, targets...)
}

// proofWait is how long an own member may be without a valid proof of its
// device before a revocation counts against it.
const proofWait = 10 * time.Minute

// noteLive stores when this machine first knew each own member as live. A time
// ahead of the clock, which was set back since, counts as now.
func (d *daemon) noteLive(p store.Project, st *projectStatements) error {
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return err
	}
	now := d.nowSecond()
	for id := range st.sets[p.Side].Live {
		row := rows[id]
		if !row.LiveSince.IsZero() && !row.LiveSince.After(now) {
			continue
		}
		row.Member, row.Side, row.LiveSince = id, p.Side, now
		if err := d.store.PutProjectMember(p.ID, row); err != nil {
			return err
		}
	}
	return nil
}

// goneMachines are the members of the own side that the account's revocations
// end and this machine has not removed: those whose proven device is revoked,
// also when no add that counts leads to them here, since the relay may show the
// other side one that does; and, once a device was ever revoked, the live ones
// without a proof for proofWait, since the relay could hide that way whose
// member the revoked one is (waitStarts). Only this machine's clock counts: any
// other time is the relay's or the other person's to choose.
func (d *daemon) goneMachines(p store.Project, st *projectStatements) ([]project.MemberID, error) {
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return nil, err
	}
	cs := d.chain.State()
	live := st.sets[p.Side].Live
	var unproven, out []project.MemberID // of the first also who is out by now
	for _, id := range st.order[p.Side] {
		switch row := rows[id]; {
		case id == p.Self():
		case !row.Proven:
			unproven = append(unproven, id)
		default:
			if _, active := cs.Device(row.Device); !active && !st.ledgers[p.Side].Removed(p.Self(), id) {
				out = append(out, id)
			}
		}
	}
	if len(unproven) == 0 {
		return out, nil
	}
	links, err := d.store.Links()
	if err != nil || !everRevoked(links) {
		return out, err
	}
	now := d.now()
	starts := waitStarts(st.recs[p.Side], unproven, func(id project.MemberID) (since time.Time, vouches bool) {
		row := rows[id]
		if id != p.Self() && !row.Proven {
			if row.LiveSince.IsZero() {
				return now, false // it was out before this machine heard of it
			}
			return row.LiveSince, false
		}
		_, active := cs.Device(row.Device)
		return time.Time{}, active || id == p.Self()
	})
	for _, id := range unproven {
		if live[id] == nil {
			continue
		}
		if due := starts[id].Add(proofWait); now.Before(due) {
			d.syncWhenDue(p.ID, due)
			continue
		}
		out = append(out, id)
	}
	return out, nil
}

// waitStarts tells since when each of unproven waits for its proof. A member
// that nobody who vouches for it added has waited as long as the one that did,
// which is for ever when that one's device is revoked: a remove keeps what its
// target added, so a revoked machine could start the wait again and again with
// new members. about gives for a member without a proof since when it is known,
// else whether its device is still active.
func waitStarts(recs []project.Record, unproven []project.MemberID, about func(project.MemberID) (since time.Time, vouches bool)) map[project.MemberID]time.Time {
	waits := map[project.MemberID]bool{}
	for _, id := range unproven {
		waits[id] = true
	}
	adders := map[project.MemberID][]project.MemberID{}
	for _, r := range recs {
		if s, err := project.PeekStatement(r); err == nil && s.Kind == project.KindAdd && s.By != s.Member {
			adders[s.Member] = append(adders[s.Member], s.By)
		}
	}
	type answer struct {
		since   time.Time
		vouches bool
	}
	known := map[project.MemberID]answer{}
	ask := func(id project.MemberID) (time.Time, bool) {
		a, ok := known[id]
		if !ok {
			a.since, a.vouches = about(id)
			known[id] = a
		}
		return a.since, a.vouches
	}
	// Starts only move ahead, from the members somebody vouches for on, so a
	// circle of adds gains nothing. The loop ends, since each start is one of the
	// times about gave, and it is asked once for each member.
	starts := map[project.MemberID]time.Time{}
	for moved := true; moved; {
		moved = false
		for _, id := range unproven {
			own, _ := ask(id)
			start := own
			if by := adders[id]; len(by) > 0 {
				start = time.Time{}
				for _, a := range by {
					since, vouches := ask(a)
					switch {
					case vouches:
						since = own
					case waits[a]:
						since = starts[a]
					}
					if since.After(start) {
						start = since
					}
				}
				if start.After(own) {
					start = own
				}
			}
			if start.After(starts[id]) {
				starts[id], moved = start, true
			}
		}
	}
	return starts
}

// everRevoked reports whether links revoke any device.
func everRevoked(links []chain.Link) bool {
	return slices.ContainsFunc(links, func(l chain.Link) bool {
		b, err := l.Body()
		return err == nil && b.Type == chain.TypeRevoke
	})
}

// syncWhenDue has project id read again at due, by the clock of now, or before
// when an earlier wait runs out. From then on nothing is sealed for it until
// that is done, also when the timer is late, as after a sleep.
func (d *daemon) syncWhenDue(id string, due time.Time) {
	d.projStateMu.Lock()
	defer d.projStateMu.Unlock()
	if old, ok := d.projDue[id]; ok && !due.Before(old) {
		return
	}
	d.projDue[id] = due
	d.cfg.afterFunc(due.Sub(d.now()), func() {
		d.projStateMu.Lock()
		mine := d.projDue[id].Equal(due)
		if mine {
			delete(d.projDue, id)
		}
		d.projStateMu.Unlock()
		if mine {
			d.readAgain(id)
		}
	})
}

// chainKeys are the signing keys of every device links ever added.
func chainKeys(links []chain.Link) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, l := range links {
		if b, err := l.Body(); err == nil && b.Device != nil {
			out = append(out, b.Device.Sign)
		}
	}
	return out
}

// deviceProof is what a member's join with the signature of its device says.
type deviceProof int

const (
	proofNone     deviceProof = iota // there is none for this member
	proofUnknown                     // no device of the chain signed it
	proofVerified                    // the device returned did
)

// proveDevice checks the proof the relay serves for the own member m against
// the devices ever on the verified chain, whose keys are given.
func proveDevice(p store.Project, m api.ProjectMember, keys []ed25519.PublicKey) (devicekey.ID, deviceProof) {
	if m.Join == nil || len(m.DeviceSig) == 0 {
		return devicekey.ID{}, proofNone
	}
	j, err := project.VerifyJoin(*m.Join)
	if err != nil || j.Project.String() != p.ID || j.Side != p.Side || project.MemberIDOf(j.Sign) != m.ID {
		return devicekey.ID{}, proofNone
	}
	for _, k := range keys {
		if _, err := project.VerifyJoinDevice(*m.Join, k, m.DeviceSig); err == nil {
			return devicekey.IDFromSignKey(k), proofVerified
		}
	}
	return devicekey.ID{}, proofUnknown
}

// signRemovals stores the removes that ending targets takes, or without
// targets those that cover what others removed: also of a machine that is out
// already, since only this one's own remove keeps nothing it has not seen.
func (d *daemon) signRemovals(p store.Project, targets ...project.MemberID) error {
	st, err := d.projectState(p)
	if err != nil {
		return err
	}
	recs, err := d.signRemoves(p, st.ledgers[p.Side].Removals(p.Self(), targets...))
	if err != nil {
		return err
	}
	return d.changeStatements(p.ID, p.Side, store.StatementChange{Add: recs, Unposted: true})
}

func (d *daemon) signRemoves(p store.Project, rems []project.Removal) ([]project.Record, error) {
	if len(rems) == 0 {
		return nil, nil
	}
	signer, err := d.projectSigner(p.ID)
	if err != nil {
		return nil, err
	}
	recs := make([]project.Record, len(rems))
	for i, r := range rems {
		if recs[i], err = project.SignStatement(signer, project.Statement{Project: p.PID(), Side: p.Side, Kind: project.KindRemove,
			Member: r.Member, Keep: r.Keep, Time: d.nowSecond()}); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

// signBlock signs and stores this machine's block of the member id of the
// other side.
func (d *daemon) signBlock(p store.Project, id project.MemberID) error {
	signer, err := d.projectSigner(p.ID)
	if err != nil {
		return err
	}
	rec, err := project.SignStatement(signer, project.Statement{Project: p.PID(), Side: p.Side, Kind: project.KindBlock, Member: id, Time: d.nowSecond()})
	if err != nil {
		return err
	}
	return d.changeStatements(p.ID, p.Side, store.StatementChange{Add: []project.Record{rec}, Unposted: true})
}

// blockMember stops accepting the member id of the other side after proof
// that it broke the rules, which detail states, and tells the relay. The
// project goes on with the other machines, or ends without any. The caller
// holds projMu.
func (d *daemon) blockMember(p store.Project, id project.MemberID, kind, detail string) {
	st, err := d.projectState(p)
	if err == nil && !st.accepts(p.Side, id) {
		return
	}
	if err == nil {
		d.warn(kind, p.ID+"/"+id.String(), fmt.Sprintf(
			"project %q: %s; your machines no longer take anything from machine %d of the other person, who has to remove it and add it again",
			p.Label, detail, st.number(p.Side.Other(), id)))
		if err = d.signBlock(p, id); err == nil {
			d.projSyncs.add(p.ID) // it tells the relay, whatever comes of the rest
			_, err = d.takeStatements(p, [2][]project.Record{}, nil, false)
		}
	}
	if err != nil {
		d.log.Error("cannot block a machine", "project", p.ID, "err", err)
	}
}

// alarmBlocks tells the user of blocks in added, statements of side that
// others signed.
func (d *daemon) alarmBlocks(p store.Project, side project.Side, added []project.Record) error {
	for _, r := range added {
		s, err := project.PeekStatement(r)
		if err != nil || s.Kind != project.KindBlock {
			continue
		}
		st, err := d.projectState(p)
		if err != nil {
			return err
		}
		if st.number(side.Other(), s.Member) == 0 {
			continue // no machine this side knows
		}
		text := fmt.Sprintf("project %q: another machine of your account found that machine %d of the other person broke the project's rules, so your machines no longer take anything from it; "+
			"the other person has to remove it and add it again", p.Label, st.number(side.Other(), s.Member))
		if side != p.Side {
			name, ref := d.memberName(p, st, s.Member)
			remove := "falar project remove"
			if ref != "" {
				remove += " " + ref + " --project " + p.ID // a label can hold what a shell expands
			}
			text = fmt.Sprintf("project %q: the other person's falar found that %s broke the project's rules and no longer takes anything from it: it probably runs on a restored copy of its data, or its key is in someone else's hands. "+
				"Remove it with %s, and add it again if it is in your hands", p.Label, name, remove)
		}
		d.warn(warnProjectBlocked, p.ID+"/"+s.Member.String(), text)
	}
	return nil
}

// memberName names a machine of the own side for its owner. For one without a
// proof the device is only the relay's word, so its member ID stands for it,
// which is also ref, all that a command takes for it.
func (d *daemon) memberName(p store.Project, st *projectStatements, id project.MemberID) (name, ref string) {
	if id == p.Self() {
		return "this machine", ""
	}
	if rows, err := d.store.ProjectMembers(p.ID); err == nil {
		if !rows[id].Proven {
			return "machine " + id.String() + " of yours", id.String()
		}
		if n := d.machineName(rows[id].Device); n != "" {
			return "machine " + n, ""
		}
	}
	return fmt.Sprintf("machine %d of yours", st.number(p.Side, id)), ""
}

// dropGoneMembers fails what waits for members of the other side that are
// no longer accepted, and drops what they sent and nobody has read.
func (d *daemon) dropGoneMembers(p store.Project, st *projectStatements) error {
	waiting, err := d.store.WaitingProjectSent()
	if err != nil {
		return err
	}
	for _, id := range st.order[p.Side.Other()] {
		if !st.accepts(p.Side, id) {
			err, cerr := d.store.DropProjectMember(p.ID, id, textMachineGone)
			if err != nil {
				return err
			}
			if cerr != nil {
				d.logThrottled("cannot checkpoint the database after deleting unread messages", cerr)
			}
		}
	}
	for _, m := range waiting {
		if m.Project == p.ID {
			d.sweepSealed(m)
		}
	}
	return nil
}

// takeProjectMembers takes the members, statements, announcements and joins
// of read, a state of the active project p, which holds every statement known
// here if complete says so.
func (d *daemon) takeProjectMembers(p store.Project, read projectRead, complete bool) (posts bool, err error) {
	ps := read.state
	var in [2][]project.Record
	var joins []api.ProjectOpenJoin
	for _, s := range ps.Sides {
		if !s.Side.Valid() {
			continue
		}
		in[s.Side] = append(in[s.Side], s.Statements...)
		if s.Side == p.Side {
			joins = s.Joins
		}
	}
	if p.State == store.ProjectJoining {
		// Until when the offer lasts was the word of the relay's list so far.
		if ps.Offer == nil {
			return false, errOfferUnverified
		}
		o, err := project.VerifyOffer(*ps.Offer, p.Roots[project.SideInviter])
		if err != nil || o.Project.String() != p.ID {
			return false, errOfferUnverified
		}
		p.ExpiresAt = o.ExpiresAt
	}
	if complete {
		// This read judges the wait that was over when it began.
		d.projStateMu.Lock()
		if due, ok := d.projDue[p.ID]; ok && !read.at.Before(due) {
			delete(d.projDue, p.ID)
			d.staleRead(p.ID)
		}
		d.projStateMu.Unlock()
	}
	goes, err := d.takeStatements(p, in, membersOf(ps, p.Side), complete)
	if err != nil || !goes {
		return false, err
	}
	st, err := d.projectState(p)
	if err != nil {
		return false, err
	}
	if err := d.noteTaken(p, st, in, complete); err != nil {
		return false, err
	}
	if p.State == store.ProjectJoining {
		p.State, p.Pending = store.ProjectActive, nil
	}
	if ps.Paused != api.PausedOwn && ps.Paused != api.PausedOther {
		ps.Paused = ""
	}
	resumed := p.Paused != "" && ps.Paused == ""
	if resumed {
		p.FreshKey = true // a key announced before the pause may be too old
	}
	p.Paused = ps.Paused
	if err := d.store.UpdateProject(p, devicekey.KeyID{}); err != nil {
		return false, err
	}
	if err := d.takeProjectAnnouncements(p, st, ps); err != nil {
		return false, err
	}
	d.projStateMu.Lock()
	first := complete && d.projRead[p.ID].conn != read.known.conn
	if complete && read.n > d.projUnread[p.ID] {
		d.projRead[p.ID] = read.known
	}
	d.projStateMu.Unlock()
	if first || resumed {
		d.fetchSessionLists(p, st) // the events of new ones may have been missed
	}
	wakeUp(d.projWake)
	wakeUp(d.projListWake)

	if d.blocked() != nil {
		d.syncAfterStop()
		return false, nil
	}
	if err := d.addMachines(p, st, joins); err != nil {
		return false, err
	}
	return true, nil
}

// noteTaken records which unposted statements of st the relay holds, which
// served in. A remove it refused of a machine it did not know then is owed again
// once the relay knows that machine, which only a complete read tells.
func (d *daemon) noteTaken(p store.Project, st *projectStatements, in [2][]project.Record, complete bool) error {
	taken := map[project.StatementID]bool{}
	for _, r := range slices.Concat(in[0], in[1]) {
		taken[project.StatementIDOf(r)] = true
	}
	for _, s := range st.stored {
		if !s.Unposted || !taken[s.ID] {
			continue
		}
		if err := d.store.StatementPosted(p.ID, s.ID); err != nil {
			return err
		}
		d.forgetStatements(p.ID)
	}
	if !complete {
		return nil
	}
	there := project.NewLedger(p.Roots[p.Side], p.PID(), p.Side, in[p.Side], st.ledgers[p.Side])
	last := map[project.MemberID]*store.ProjectStatement{}
	for i, b := range st.bodies {
		if b.Kind == project.KindRemove && b.By == p.Self() && there.Ever(b.Member) && !there.Removed(b.By, b.Member) {
			if s := &st.stored[i]; last[b.Member] == nil || !last[b.Member].Unposted {
				last[b.Member] = s
			}
		}
	}
	for _, s := range last {
		if s.Unposted {
			continue
		}
		if err := d.store.StatementOwed(p.ID, s.ID); err != nil {
			return err
		}
		d.forgetStatements(p.ID)
	}
	return nil
}

// noteOwnDevices keeps which device each member of the own side is, as served
// by the relay. Until its device has signed for it, that is the relay's word
// and only shown. A member no statement ever added is one the relay made up.
func (d *daemon) noteOwnDevices(p store.Project, st *projectStatements, members []api.ProjectMember) error {
	if members == nil {
		return nil // nothing was read
	}
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return err
	}
	served := map[project.MemberID]api.ProjectMember{}
	for _, m := range members {
		if st.signers[p.Side][m.ID] == nil {
			continue
		}
		served[m.ID] = m
		if _, ok := rows[m.ID]; !ok {
			rows[m.ID] = store.ProjectMember{Member: m.ID, Side: p.Side}
		}
	}
	var keys []ed25519.PublicKey
	for id, row := range rows {
		moved := row.Side != p.Side // the other side added its key too
		if moved {
			if _, own := served[id]; !own {
				continue
			}
			row = store.ProjectMember{Member: id, Side: p.Side, LiveSince: row.LiveSince}
		}
		m, next := served[id], row
		next.Online = m.Online
		if !row.Proven && m.ID == id {
			if keys == nil {
				links, err := d.store.Links()
				if err != nil {
					return err
				}
				keys = chainKeys(links)
			}
			next.Device = m.Device
			switch dev, proof := proveDevice(p, m, keys); proof {
			case proofVerified:
				next.Device, next.Proven = dev, true
			case proofUnknown:
				d.requestChainSync() // it may have been added a moment ago
			case proofNone:
			}
		}
		if moved || next.Device != row.Device || next.Proven != row.Proven || next.Online != row.Online {
			if err := d.store.PutProjectMember(p.ID, next); err != nil {
				return err
			}
		}
	}
	return nil
}

// postProof posts the proof that this device is the member that set up its side
// of project id, when read lacks it, and reports whether the relay has it. A
// machine that was added has given it with its join.
func (d *daemon) postProof(ctx context.Context, id string, read projectRead) (bool, error) {
	p, ok, err := d.store.Project(id)
	if err != nil || !ok || p.State != store.ProjectActive {
		return false, err
	}
	if p.Self() != project.MemberIDOf(p.Roots[p.Side]) {
		return true, nil
	}
	for _, m := range membersOf(read.state, p.Side) {
		if m.ID != p.Self() {
			continue
		}
		if _, proof := proveDevice(p, m, []ed25519.PublicKey{d.signer.PublicKey()}); proof == proofVerified {
			return true, nil
		}
	}
	d.projStateMu.Lock()
	tried := d.projProved[p.ID] == read.known.conn
	d.projStateMu.Unlock()
	if tried {
		return false, nil // the relay refused it on this connection
	}
	sl, ok := d.currentProjectKeys().Get(p.ID)
	if !ok {
		return false, errProjectKeysMissing
	}
	enc, err := sl.Current()
	if err != nil {
		return false, err
	}
	join, err := d.signProjectJoin(devicekey.NewSigner(sl.Seed), enc.Public(), project.Join{Project: p.PID(), Side: p.Side, Files: p.FilesIn, Time: d.nowSecond()})
	if err != nil {
		return false, err
	}
	err = limitedStep(ctx, func(ctx context.Context) error { return d.relay.JoinProject(ctx, p.ID, join) })
	d.heedRelay(p.ID+" "+api.ProjectStepJoin, err)
	if err == nil {
		return true, nil
	}
	if !settledRefusal(err) {
		return false, err
	}
	d.log.Warn("the relay refused the proof of this machine", "project", p.ID, "err", cutForLog(err.Error()))
	d.projStateMu.Lock()
	d.projProved[p.ID] = read.known.conn
	d.projStateMu.Unlock()
	return false, nil
}

// takeProjectAnnouncements keeps the newest key each accepted member of the
// other side announced. A key the relay shows without an announcement that
// verifies counts for nothing.
func (d *daemon) takeProjectAnnouncements(p store.Project, st *projectStatements, ps api.ProjectState) error {
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return err
	}
	other := p.Side.Other()
	served := map[project.MemberID]api.ProjectMember{}
	for _, m := range membersOf(ps, other) {
		served[m.ID] = m
	}
	for _, id := range st.accepted(p.Side) {
		row, had := rows[id]
		row.Member, row.Side = id, other
		m := served[id]
		changed := !had || row.Online != m.Online
		row.Online = m.Online
		if m.Announce != nil {
			a, err := project.VerifyAnnounce(*m.Announce, st.sets[other].Live[id])
			switch {
			case err != nil || a.Project.String() != p.ID || a.Side != other:
				d.log.Warn("the relay served an announcement that does not verify", "project", p.ID)
			case a.Seq <= row.Seq:
			case !keyMatches(m.Enc, a.EncHash):
				d.warn(warnProjectKeyMismatch, p.ID, fmt.Sprintf("project %q: the relay served a key that does not match its hash; it was ignored", p.Label))
			default:
				row.Enc, row.KeySince, row.Files, row.Seq, changed = m.Enc, a.KeySince, a.Files, a.Seq, true
			}
		}
		if changed {
			if err := d.store.PutProjectMember(p.ID, row); err != nil {
				return err
			}
		}
	}
	return nil
}

// addMachines signs the add of each open join that an active device of the
// verified chain made for this project and side.
func (d *daemon) addMachines(p store.Project, st *projectStatements, joins []api.ProjectOpenJoin) error {
	cs := d.chain.State()
	room := project.MaxMembers - len(st.sets[p.Side].Live)
	left := project.MaxAdded - (len(st.order[p.Side]) - 1)
	added := map[project.MemberID]bool{} // the relay can list a join several times
	for _, j := range joins {
		if room <= 0 || left <= 0 {
			return nil
		}
		dev, ok := cs.Device(j.Device)
		if !ok || dev.Kind != chain.KindDevice {
			d.requestChainSync() // it may have been added a moment ago
			d.askAgain(d.projSyncs, p.ID, 0)
			continue
		}
		join, err := project.VerifyJoinDevice(j.Join, dev.Sign, j.DeviceSig)
		if err != nil || join.Project.String() != p.ID || join.Side != p.Side || !keyMatches(j.Enc, join.EncHash) {
			d.log.Warn("the relay served a join that does not verify", "project", p.ID)
			continue
		}
		id := project.MemberIDOf(join.Sign)
		if added[id] || st.signers[p.Side][id] != nil || st.signers[p.Side.Other()][id] != nil {
			continue // a key joins once
		}
		signer, err := d.projectSigner(p.ID)
		if err != nil {
			return err
		}
		rec, err := project.SignStatement(signer, project.Statement{Project: p.PID(), Side: p.Side, Kind: project.KindAdd, Sign: join.Sign, Time: d.nowSecond()})
		if err != nil {
			return err
		}
		if err := d.store.PutProjectMember(p.ID, store.ProjectMember{Member: id, Side: p.Side, Device: j.Device, Proven: true}); err != nil {
			return err
		}
		if err := d.changeStatements(p.ID, p.Side, store.StatementChange{Add: []project.Record{rec}, Unposted: true}); err != nil {
			return err
		}
		added[id] = true
		d.log.Info("adding a machine to a project", "project", p.ID, "device", j.Device.String())
		room, left = room-1, left-1
	}
	return nil
}

// errStatementsOwed is the outcome of posting statements that the relay does
// not have after a few rounds. It is made again.
var errStatementsOwed = errors.New("daemon: the relay does not have every statement of this machine yet")

// owedStatements are the statements of project id the relay has not taken.
func (d *daemon) owedStatements(id string) ([]store.ProjectStatement, error) {
	stored, err := d.store.ProjectStatements(id)
	return slices.DeleteFunc(stored, func(s store.ProjectStatement) bool { return !s.Unposted }), err
}

// postStatements posts the statements of project id the relay has not taken, in
// the order they were signed, and nil means that it owes none any more. A
// machine that left the project keeps its keys until then. The caller holds the
// request lock and not projMu.
func (d *daemon) postStatements(ctx context.Context, id string) error {
	for range 3 {
		p, ok, err := d.store.Project(id)
		if err != nil || !ok {
			return err
		}
		owed, err := d.owedStatements(id)
		if err != nil {
			return err
		}
		if len(owed) == 0 {
			return d.leftProject(id)
		}
		refused, err := d.postOwed(ctx, p, owed)
		if err != nil {
			return err
		}
		if len(refused) == 0 {
			continue
		}
		if err := d.signAgain(ctx, p, refused); err != nil {
			return err
		}
	}
	return errStatementsOwed
}

// leftProject drops the keys of project id if it ended here and nothing is left
// to sign or post.
func (d *daemon) leftProject(id string) error {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, ok, err := d.store.Project(id)
	if err != nil || !ok {
		return err
	}
	needed, err := d.projectKeysNeeded(p)
	if err != nil || needed {
		return err
	}
	if _, held := d.currentProjectKeys().Get(id); held {
		d.dropProjectKeys(id)
	}
	return nil
}

// projectKeysNeeded reports whether p goes on here, or ended for this machine
// alone while the relay lacks something it signed, which it may have to sign
// again.
func (d *daemon) projectKeysNeeded(p store.Project) (bool, error) {
	if p.State != store.ProjectEnded || leavePending(p) {
		return true, nil
	}
	if p.EndReason != endLeft && p.EndReason != endRemoved {
		return false, nil
	}
	owed, err := d.owedStatements(p.ID)
	return len(owed) > 0, err
}

// postOwed posts owed, the statements of p the relay has not taken, and returns
// the removes and blocks it refused. The remove of this machine itself goes
// last and only once none was refused: nothing of it is taken after that.
func (d *daemon) postOwed(ctx context.Context, p store.Project, owed []store.ProjectStatement) (refused []store.ProjectStatement, err error) {
	id := p.ID
	leaves := func(s store.ProjectStatement) bool {
		b, err := project.PeekStatement(s.Record)
		return err == nil && b.Kind == project.KindRemove && b.Member == p.Self()
	}
	slices.SortStableFunc(owed, func(a, b store.ProjectStatement) int {
		switch la, lb := leaves(a), leaves(b); {
		case la == lb:
			return 0
		case la:
			return 1
		}
		return -1
	})
	for _, s := range owed {
		if len(refused) > 0 && leaves(s) {
			break
		}
		body, err := project.PeekStatement(s.Record)
		if err != nil {
			return nil, err
		}
		kept, err := limited(ctx, func(ctx context.Context) (project.Record, error) {
			return d.relay.PostProjectStatement(ctx, id, s.Record)
		})
		d.heedRelay(id+requestStatements, err)
		code := relay.ErrorCode(err)
		settle := func() error { return d.statementsPosted(id, s) }
		switch {
		case err == nil && sameRecord(&kept, s.Record):
		case err == nil && body.Kind == project.KindAdd:
			// Another member was first. This one stays, since the relay may have
			// shown it to others, who learn both from the notices.
			settle = func() error { return d.keepBothAdds(p, s, kept) }
		case err == nil: // an earlier one of this machine's; both count
		case !settledRefusal(err) || refusedPaused(err) || code == api.CodeUnauthorized:
			return nil, err
		case code == api.CodeNotFound && d.stillThere(ctx, id):
			return nil, errStillThere
		case body.Kind == project.KindAdd:
			// The join is gone or the side is full, says the relay.
			settle = func() error { return d.takeBackAdd(p, s, body.Member) }
			d.log.Warn("the relay refused the add of a machine", "project", id, "err", cutForLog(err.Error()))
		case body.Kind == project.KindRemove || code == api.CodeConflict || code == api.CodeNotFound || code == api.CodeForbidden:
			refused = append(refused, s)
			continue // it stays unposted until signAgain settles it
		default:
			d.log.Warn("the relay refused a statement", "project", id, "kind", body.Kind, "err", cutForLog(err.Error()))
		}
		d.projMu.Lock()
		err = settle()
		d.projMu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return refused, nil
}

// statementsPosted records that the relay needs none of ss again.
func (d *daemon) statementsPosted(id string, ss ...store.ProjectStatement) error {
	defer d.forgetStatements(id)
	for _, s := range ss {
		if err := d.store.StatementPosted(id, s.ID); err != nil {
			return err
		}
	}
	return nil
}

// keepBothAdds settles own, an add of this machine, and stores kept, the add of
// the same key that the relay holds.
func (d *daemon) keepBothAdds(p store.Project, own store.ProjectStatement, kept project.Record) error {
	if err := d.statementsPosted(p.ID, own); err != nil {
		return err
	}
	st, err := d.projectState(p)
	if err != nil || slices.ContainsFunc(st.recs[p.Side], func(r project.Record) bool { return sameRecord(&r, kept) }) {
		return err
	}
	added, err := d.mergeStatements(p, p.Side, []project.Record{kept})
	if len(added) > 0 {
		d.readAgain(p.ID)
	}
	if errors.Is(err, errTooManyStatements) || err == nil && len(added) == 0 {
		// The adder may be unknown here yet; the next state read shows it.
		d.projSyncs.add(p.ID)
		return nil
	}
	return err
}

// takeBackAdd settles own, the add of member that the relay refused for good,
// with a remove of member. A machine may have seen the add all the same, and
// one that is forgotten here could be neither removed nor told of.
func (d *daemon) takeBackAdd(p store.Project, own store.ProjectStatement, member project.MemberID) error {
	cur, ok, err := d.store.Project(p.ID)
	if err != nil || !ok {
		return err
	}
	needed, err := d.projectKeysNeeded(cur)
	if err != nil {
		return err
	}
	if !needed { // it ended meanwhile, for both sides
		return d.statementsPosted(p.ID, own)
	}
	st, err := d.projectState(cur)
	if err != nil {
		return err
	}
	recs, err := d.signRemoves(cur, st.ledgers[p.Side].Removals(p.Self(), member))
	if err != nil {
		return err
	}
	return d.changeStatements(p.ID, p.Side, store.StatementChange{Add: recs, Unposted: true, Posted: []project.StatementID{own.ID}})
}

// signAgain settles the removes and blocks of p the relay refused, and nil means
// that it did or that the next round posts what it left owed. It reads the
// statements again, and a remove counts as settled only once the relay's answer
// has one of this machine for that member, or does not know the member, or one
// that keeps only adds of the answer waits to be posted. The refused one stays:
// both count, and their lists intersect. Nothing is left to do once the project
// ended, and nothing can be done once this machine is out.
func (d *daemon) signAgain(ctx context.Context, p store.Project, refused []store.ProjectStatement) error {
	before, err := d.projectState(p)
	if err != nil {
		return err
	}
	ps, err := d.stateForStep(ctx, p.ID)
	gone := relay.ErrorCode(err) == api.CodeNotFound
	if gone && d.stillThere(ctx, p.ID) {
		return errStillThere
	}
	if err != nil && !gone {
		return err
	}
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if p.State != store.ProjectEnded && (gone || ps.State != api.ProjectActive || ps.Offer == nil) {
		d.projSyncs.add(p.ID) // which ends it here
	}
	switch {
	case gone || ps.State == api.ProjectEnded || ps.End != nil:
		return d.statementsPosted(p.ID, refused...)
	case ps.Offer == nil:
		if err := d.warnNotRemoved(p, refused); err != nil {
			return err
		}
		return d.statementsPosted(p.ID, refused...)
	case ps.State != api.ProjectActive:
		return errStatementsOwed
	}
	now, err := d.projectState(p)
	if err != nil {
		return err
	}
	if now.top != before.top {
		return errProjectMoved
	}
	var served []project.Record
	for _, s := range ps.Sides {
		if !s.Side.Valid() {
			continue
		}
		if s.Side == p.Side {
			served = append(served, s.Statements...)
		}
		added, err := d.mergeStatements(p, s.Side, s.Statements)
		if err != nil {
			return err
		}
		if len(added) > 0 && s.Side == p.Side {
			d.readAgain(p.ID) // this read serves the refused removes alone
		}
	}
	if now, err = d.projectState(p); err != nil {
		return err
	}
	ledger := now.ledgers[p.Side]
	there := project.NewLedger(p.Roots[p.Side], p.PID(), p.Side, served, ledger)
	rems := ledger.Removals(p.Self()) // of who is out by what was just read
	owed := map[project.StatementID]bool{}
	for _, m := range removeTargets(refused) {
		if !there.Ever(m) || there.Removed(p.Self(), m) {
			continue
		}
		keep := ledger.KeepIn(there, m)
		var same *store.ProjectStatement
		signed := 0
		for i, b := range now.bodies {
			if b.Kind == project.KindRemove && b.By == p.Self() && b.Member == m {
				signed++
				if slices.Equal(b.Keep, keep) {
					same = &now.stored[i]
				}
			}
		}
		switch {
		case same != nil: // the relay had fewer adds when it refused it
			owed[same.ID] = true
			if err := d.store.StatementOwed(p.ID, same.ID); err != nil {
				return err
			}
			d.forgetStatements(p.ID)
		case signed >= project.MaxRepeats:
			d.warnStillIn(p, now, m, "since the relay refused every change of this machine that removes it")
		default:
			rems = append(rems, project.Removal{Member: m, Keep: keep})
		}
	}
	recs, err := d.signRemoves(p, rems)
	if err != nil {
		return err
	}
	var settled []project.StatementID
	for _, s := range refused {
		if !owed[s.ID] {
			settled = append(settled, s.ID)
		}
	}
	return d.changeStatements(p.ID, p.Side, store.StatementChange{Add: recs, Unposted: true, Posted: settled})
}

// warnStillIn tells the user that the member id of the own side is still in p
// although this machine removed it, and why.
func (d *daemon) warnStillIn(p store.Project, st *projectStatements, id project.MemberID, why string) {
	d.warn(warnProjectNotRemoved, p.ID+"/"+id.String(), fmt.Sprintf(
		"project %q: machine %d of yours is still in it, %s; run falar project remove %s --project %s on another of your machines",
		p.Label, st.number(p.Side, id), why, id, p.ID))
}

// removeTargets are the members the removes among ss name.
func removeTargets(ss []store.ProjectStatement) []project.MemberID {
	var out []project.MemberID
	for _, s := range ss {
		if b, err := project.PeekStatement(s.Record); err == nil && b.Kind == project.KindRemove && !slices.Contains(out, b.Member) {
			out = append(out, b.Member)
		}
	}
	return out
}

// warnNotRemoved tells the user which machines are still in p although they
// were removed here: this one was out before the relay had its removes. One
// that another machine removed too is out.
func (d *daemon) warnNotRemoved(p store.Project, refused []store.ProjectStatement) error {
	st, err := d.projectState(p)
	if err != nil {
		return err
	}
	for _, id := range removeTargets(refused) {
		if id == p.Self() || slices.ContainsFunc(st.recs[p.Side], func(r project.Record) bool {
			b, err := project.PeekStatement(r)
			return err == nil && b.Kind == project.KindRemove && b.Member == id && b.By != p.Self()
		}) {
			continue
		}
		d.warnStillIn(p, st, id, "since this machine was removed before the relay took the change that removes it")
	}
	return nil
}

const (
	// controlLimit bounds what a control envelope says, so that it fits with its
	// header, padding of the encoding included.
	controlLimit = 56 << 10
	// noticeLimit bounds the notices in one envelope and leaves room for
	// acknowledgements and for the longest text.
	noticeLimit = controlLimit / 2
	// Each group of notices has room for groupNotices statements of
	// groupNoticeLimit together, which any single one fits, and the own removes
	// and blocks for ownNotices.
	groupNotices     = 8
	groupNoticeLimit = 8 << 10
	ownNotices       = project.MaxNotices - 2*groupNotices
	// tellAgain is how long control envelopes that carry nothing but notices
	// wait before they tell the same again, and maxRest how many there are at a
	// time.
	tellAgain = 10 * time.Minute
	maxRest   = 32
)

// notices is what a member has to be told: the statements of both sides that
// this machine learned since the member last had an equal view. Nothing else
// ends the telling, since the relay can take an envelope and drop it.
type notices struct {
	// first goes with the text or the acknowledgement (textNotices).
	first []project.Record
	// rest goes in control envelopes of its own, which tell up to the statement
	// told. all says that they begin to tell everything again.
	rest [][]project.Record
	told int64
	all  bool
}

// randomPick returns a random number below n that no one can foresee.
func randomPick(n int) int {
	i, _ := rand.Int(rand.Reader, big.NewInt(int64(n))) // crypto/rand never fails
	return int(i.Int64())
}

// projectNotices returns what the member with row has to be told at now. pick
// returns a number below n.
func projectNotices(p store.Project, st *projectStatements, row store.ProjectMember, now time.Time, pick func(n int) int) notices {
	var out notices
	in := map[int]bool{}
	out.first = textNotices(p, st, row, in, pick)
	since := now.Sub(row.ToldAt)
	out.all = row.ToldAt.IsZero() || since < 0 || since >= tellAgain
	var left, again []int // by index in st.stored
	for i, s := range st.stored {
		switch {
		case s.Seq <= row.EqualSeq || in[i]:
		case s.Seq > row.ToldSeq:
			left = append(left, i)
		case out.all:
			again = append(again, i)
		}
	}
	out.rest, out.told = noticeParts(st, append(left, again...), out.first)
	if out.told == 0 {
		out.told = st.top
	}
	return out
}

// textNotices returns what a text or an acknowledgement tells the member with
// row, and notes it in in by index. There is no fixed or stored order that
// whoever signs many statements, or the relay that delays them, could use to
// keep one of them out. There are three groups, each with room of its own, and
// what one leaves goes to the others:
//
//   - the removes and blocks of this machine, those no text told yet first, then
//     from a random start. They need no proof: who takes the envelope knows the
//     key;
//   - the adds that lead to the machines of the receiver's side that count as
//     live here. They decide whom that side still has to remove, and there are
//     64 at most, whatever anybody signs;
//   - all others from a random start, those that prove others before them, since
//     the receiver keeps what it proved.
func textNotices(p store.Project, st *projectStatements, row store.ProjectMember, in map[int]bool, pick func(n int) int) (first []project.Record) {
	var fresh, own, live, adds, others []int
	place := map[project.StatementID]int{}
	theirs := p.Side.Other()
	if l := st.ledgers[theirs]; l != nil {
		for n, id := range l.LiveAdds() {
			place[id] = n
		}
	}
	for i, s := range st.stored {
		_, leads := place[s.ID]
		switch b := st.bodies[i]; {
		case s.Seq <= row.EqualSeq:
		case leads && s.Side == theirs:
			live = append(live, i)
		case b.Kind == project.KindAdd:
			adds = append(adds, i)
		case b.By != p.Self():
			others = append(others, i)
		case s.Seq > row.OwnTold:
			fresh = append(fresh, i)
		default:
			own = append(own, i)
		}
	}
	if len(live)+len(fresh)+len(own)+len(adds)+len(others) == 0 {
		return nil
	}
	slices.Reverse(fresh)
	slices.SortFunc(live, func(a, b int) int { return place[st.stored[a].ID] - place[st.stored[b].ID] })
	var depth [2]map[project.MemberID]int
	for side, l := range st.ledgers {
		depth[side] = map[project.MemberID]int{}
		if l != nil {
			for n, id := range l.Joined() {
				depth[side][id] = n
			}
		}
	}
	rank := func(i int) int { return depth[st.stored[i].Side][st.bodies[i].By] }
	slices.SortStableFunc(adds, func(a, b int) int { return rank(a) - rank(b) })

	// from turns order so that it begins at start.
	from := func(order []int, start int) []int { return slices.Concat(order[start:], order[:start]) }
	random := func(order []int) []int {
		if len(order) == 0 {
			return nil
		}
		return from(order, pick(len(order)))
	}
	own = append(fresh, random(own)...)
	others = random(append(adds, others...))
	if len(live) > 0 {
		// More than a side has at a time are made-up keys. They can form a chain,
		// of which a receiver keeps only what follows on what it has. Fixed
		// pieces, each of which always has room, take fewer texts for that than
		// any start.
		if pieces := (len(live) + groupNotices - 1) / groupNotices; len(live) > project.MaxMembers {
			live = from(live, pick(pieces)*groupNotices)
		} else {
			live = random(live)
		}
	}

	size := 0
	take := func(order []int, records, limit int) {
		for _, i := range order {
			r := st.stored[i].Record
			if !in[i] && len(first) < records && size+recordSize(r) <= limit {
				first, size, in[i] = append(first, r), size+recordSize(r), true
			}
		}
	}
	take(own, ownNotices, noticeLimit-2*groupNoticeLimit)
	take(live, project.MaxNotices-groupNotices, noticeLimit-groupNoticeLimit)
	for _, order := range [][]int{others, live, own} {
		take(order, project.MaxNotices, noticeLimit)
	}
	return first
}

// noticeParts puts the statements left, by index in st.stored, into as many
// control envelopes as may go at a time, and returns the Seq of the last one it
// told if there are more. A receiver keeps only what it can prove, so each part
// has the adds that lead to its signers. Only a path too long for one part
// starts in those before, of which first is one.
func noticeParts(st *projectStatements, left []int, first []project.Record) (parts [][]project.Record, last int64) {
	type signer struct {
		side project.Side
		id   project.MemberID
	}
	paths := map[signer][]project.Record{}
	told := map[string]bool{}
	for _, r := range first {
		told[string(r.Sig)] = true
	}
	// next takes the next part off left.
	next := func() (part []project.Record) {
		in, size := map[string]bool{}, 0
		add := func(rs []project.Record) {
			for _, r := range rs {
				part, size = append(part, r), size+recordSize(r)
				in[string(r.Sig)], told[string(r.Sig)] = true, true
			}
		}
		fits := func(rs []project.Record) bool {
			n := size
			for _, r := range rs {
				n += recordSize(r)
			}
			return len(part)+len(rs) <= project.MaxNotices && n <= noticeLimit
		}
		for ; len(left) > 0; left = left[1:] {
			s, by := st.stored[left[0]], st.bodies[left[0]].By
			if in[string(s.Record.Sig)] || st.bodies[left[0]].Kind == project.KindAdd && told[string(s.Record.Sig)] {
				last = s.Seq
				continue
			}
			path, ok := paths[signer{s.Side, by}]
			if !ok {
				path, _ = st.ledgers[s.Side].PathTo(by)
				paths[signer{s.Side, by}] = path
			}
			lacks := func(told map[string]bool) []project.Record {
				return append(slices.DeleteFunc(slices.Clone(path), func(r project.Record) bool { return told[string(r.Sig)] }), s.Record)
			}
			rs := lacks(in)
			if !fits(rs) {
				if len(part) > 0 {
					return part
				}
				if rs = lacks(told); !fits(rs) {
					for n := range rs {
						if !fits(rs[n : n+1]) {
							break
						}
						add(rs[n : n+1])
					}
					return part
				}
			}
			add(rs)
			last = s.Seq
		}
		return part
	}
	for len(left) > 0 && len(parts) < maxRest {
		if part := next(); len(part) > 0 {
			parts = append(parts, part)
		}
	}
	if len(left) == 0 {
		last = 0
	}
	return parts, last
}

func recordSize(r project.Record) int { return (len(r.Body)+len(r.Sig))*4/3 + 64 }
