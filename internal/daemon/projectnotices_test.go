package daemon

import (
	"bytes"
	"database/sql"
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/project"
)

// adds returns the adds of the member id, as n knows them.
func (pn *projNet) adds(n *node, side project.Side, id project.MemberID) []project.Record {
	pn.t.Helper()
	return slices.DeleteFunc(slices.Clone(pn.statements(n).recs[side]), func(r project.Record) bool {
		s, err := project.PeekStatement(r)
		return err != nil || s.Kind != project.KindAdd || s.Member != id
	})
}

// active are the machines the project goes on for.
func (pn *projNet) active() []*node {
	return slices.DeleteFunc(pn.nodes(), func(n *node) bool { return pn.stored(n).State != store.ProjectActive })
}

// talk has every machine write to all until all have the same view.
func (pn *projNet) talk() {
	pn.t.Helper()
	from := map[*node]LocalSession{}
	for _, n := range pn.active() {
		from[n] = pn.session(n, "talk-"+n.name)
	}
	for _, n := range pn.active() {
		var others []string
		for _, m := range pn.active() {
			if pn.stored(n).Side != pn.stored(m).Side {
				others = append(others, "talk-"+m.name)
			}
		}
		pn.sees(n, others...)
	}
	for round := range 4 {
		for _, n := range pn.active() {
			pn.send(n, from[n], ProjectToAll, fmt.Sprintf("hello %d", round))
			eventually(pn.t, "the message to arrive", func() bool {
				return !slices.ContainsFunc(pn.active(), func(m *node) bool { return pn.stored(n).Side != pn.stored(m).Side && pn.unread(m, from[m]) == 0 })
			})
			for _, m := range pn.active() {
				pn.read(m, from[m].ID)
			}
		}
		views := map[string]bool{}
		for _, n := range pn.active() {
			views[string(pn.statements(n).view)] = true
		}
		if len(views) == 1 {
			return
		}
	}
	pn.t.Fatal("the machines never agree")
}

// envelopes counts what the relay took but session lists.
func (pn *projNet) envelopes() (n int) {
	pn.ps.set(func() {
		for _, h := range pn.ps.sent {
			if h.Kind != project.KindSessions {
				n++
			}
		}
	})
	return n
}

// hide leaves the statements that match out of every state n reads.
func (pn *projNet) hide(n *node, match func(project.Statement) bool) {
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev == n.id {
					st.Sides[i].Statements = slices.DeleteFunc(slices.Clone(st.Sides[i].Statements), func(r project.Record) bool {
						s, err := project.PeekStatement(r)
						return err == nil && match(s)
					})
				}
			}
		}
	})
}

// sign has the signer by sign st for the first side.
func (pn *projNet) sign(by *devicekey.Signer, st project.Statement) project.Record {
	pn.t.Helper()
	st.Project = pn.stored(pn.a.nodes[0]).PID()
	if st.Time.IsZero() {
		st.Time = pn.a.nodes[0].d.nowSecond()
	}
	r, err := project.SignStatement(by, st)
	if err != nil {
		pn.t.Fatal(err)
	}
	return r
}

// learn has n take in statements as from a message.
func (pn *projNet) learn(n *node, recs ...project.Record) {
	pn.t.Helper()
	n.d.projMu.Lock()
	goes, err := n.d.takeNotices(pn.stored(n), recs)
	n.d.projMu.Unlock()
	if err != nil || !goes {
		pn.t.Fatal(goes, err)
	}
}

// TestRefusedAddIsSignedOnce: the relay refuses the add of a machine again and
// again. Those that signed one keep it, sign no other and remove the key, and
// in the end all machines know every one of these.
func TestRefusedAddIsSignedOnce(t *testing.T) {
	clock := &testClock{}
	pn := projectOf(t, withClock(clock), []string{"alpha", "delta"}, []string{"beta"})
	na, nd, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	ng := pn.a.addNode("gamma")
	var refused, refusedToo atomic.Int32
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			switch {
			case step != api.ProjectStepStatements:
				return nil
			case dev == na.id:
				refused.Add(1)
			case dev == nd.id:
				refusedToo.Add(1)
			}
			return &linkAnswer{code: api.CodeConflict}
		}
	})
	pn.add(ng)
	id := pn.self(ng)
	eventually(t, "the relay to refuse", func() bool { return refused.Load() > 0 && refusedToo.Load() > 0 })
	var add project.Record
	for i := range 4 {
		clock.add(2 * time.Second)
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		as := pn.adds(na, 0, id)
		if len(as) != 1 || i > 0 && !sameRecord(&as[0], add) {
			t.Fatalf("alpha holds %d adds, or another one", len(as))
		}
		add = as[0]
	}
	if by := pn.removes(na, 0, id); len(by) != 1 {
		t.Fatalf("removes by %v", by)
	}
	if owed, err := na.d.owedStatements(pn.id); err != nil || len(owed) != 0 {
		t.Fatalf("%d owed, %v", len(owed), err)
	}
	pn.talk()
	for _, n := range []*node{na, nd, nb} {
		if len(pn.adds(n, 0, id)) != 2 || len(pn.removes(n, 0, id)) != 2 || pn.statements(n).sets[0].Live[id] != nil {
			t.Fatalf("%s does not know all of them", n.name)
		}
		if w := append(n.warnings(warnProjectFlood), n.warnings(warnProjectBlocked)...); len(w) != 0 {
			t.Fatalf("%s: %+v", n.name, w)
		}
	}
}

// TestRefusedAddShownToOthers: the relay refuses an add, hides it from the one
// that signed it and shows it to the other side. That machine is out there too
// after the next message.
func TestRefusedAddShownToOthers(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	ng := pn.a.addNode("gamma")
	var refused atomic.Bool
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev == na.id && step == api.ProjectStepStatements {
				return &linkAnswer{code: api.CodeConflict, stored: !refused.Swap(true)}
			}
			return nil
		}
	})
	id := pn.add(ng).ID
	if id == "" {
		t.Fatal("no project")
	}
	gone := pn.self(ng)
	pn.hide(na, func(s project.Statement) bool { return s.Member == gone })
	eventually(t, "beta to take gamma", func() bool { return pn.statements(nb).accepts(1, gone) })
	pn.a.revoke(ng)
	eventually(t, "alpha to know", func() bool {
		_, active := na.d.chain.State().Device(ng.id)
		return !active && na.d.knownNow(pn.id)
	})
	pn.send(na, from, "to", "gamma is gone")
	pn.gets(nb, to, "gamma is gone")
	if pn.statements(nb).accepts(1, gone) {
		t.Fatal("beta still takes the machine")
	}
}

// TestRevokedMemberThatIsNotLive: a machine that no counting add leads to here
// is removed all the same once its device is revoked, and only once.
func TestRevokedMemberThatIsNotLive(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	gamma := pn.signer(ng)
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	x := newSigner(t)
	id := project.MemberIDOf(x.PublicKey())
	pn.learn(na, pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}))
	if st := pn.statements(na); st.signers[0][id] == nil || st.sets[0].Live[id] != nil {
		t.Fatal("the key is not one that was added and does not count")
	}
	if err := na.d.store.PutProjectMember(pn.id, store.ProjectMember{Member: id, Device: newSigner(t).ID(), Proven: true}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
	}
	if by := pn.removes(na, 0, id); len(by) != 1 {
		t.Fatalf("%d removes", len(by))
	}
}

// TestRemoveOwedOnceTheRelayKnows: the relay does not know a machine when it
// refuses its remove, and takes its add later. It gets the remove again.
func TestRemoveOwedOnceTheRelayKnows(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na := pn.a.nodes[0]
	x := newSigner(t)
	add := pn.sign(pn.signer(pn.a.nodes[1]), project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()})
	id := project.MemberIDOf(x.PublicKey())
	pn.learn(na, add)
	na.d.projMu.Lock()
	err := na.d.signRemovals(pn.stored(na), id)
	na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if owed, _ := na.d.owedStatements(pn.id); len(owed) != 0 {
		t.Fatal("the remove is not settled")
	}
	pn.ps.set(func() { p := pn.ps.all[pn.id]; p.recs[0] = append(p.recs[0], add) })
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	var out bool
	pn.ps.set(func() { out = pn.ps.all[pn.id].set(0).Removed[id] })
	if !out {
		t.Fatal("the relay does not have the remove")
	}
}

// hiddenRemove has alpha remove gamma while the relay hides that from beta and
// loses every control envelope. flood has gamma sign some hundred statements
// before.
func hiddenRemove(t *testing.T, flood bool) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	pn.sees(nb, "from")
	gamma, gone := pn.signer(ng), pn.self(ng)
	pn.hide(nb, func(s project.Statement) bool { return s.Kind == project.KindRemove })
	lost := 0
	pn.ps.set(func() {
		pn.ps.drop = func(h project.Header) bool {
			if h.Kind == project.KindControl {
				lost++
			}
			return h.Kind == project.KindControl
		}
	})
	if flood {
		var recs []project.Record
		for range 60 {
			nobody := project.MemberIDOf(newSigner(t).PublicKey())
			for i := range project.MaxRepeats {
				recs = append(recs, pn.sign(gamma, project.Statement{Kind: project.KindRemove, Member: nobody, Time: at(i)}))
			}
		}
		pn.learn(na, recs...)
	}
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	// An acknowledgement carries the remove too, and is lost.
	pn.send(nb, to, "from", "hello")
	pn.gets(na, from, "hello")
	eventually(t, "an envelope to be lost", func() bool { n := 0; pn.ps.set(func() { n = lost }); return n > 0 })
	if !pn.statements(nb).accepts(1, gone) {
		t.Fatal("beta knows already")
	}
	pn.send(na, from, "to", "gamma is gone")
	pn.gets(nb, to, "gamma is gone")
	if pn.statements(nb).accepts(1, gone) {
		t.Fatal("beta still takes gamma")
	}
}

func TestLostNoticesAreToldAgain(t *testing.T) { hiddenRemove(t, false) }

// TestNoticesPutOwnRemovesFirst: no number of statements that a removed machine
// signs keeps the remove that ended it out of a text.
func TestNoticesPutOwnRemovesFirst(t *testing.T) { hiddenRemove(t, true) }

// TestNoticesComeToRest: machines with different views that hear from each
// other tell each other what they lack, and then nothing more is sent.
func TestNoticesComeToRest(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	// Alpha knows more than fits one envelope and beta does not.
	gamma := pn.signer(ng)
	var recs []project.Record
	for i := range 40 {
		recs = append(recs, pn.sign(gamma, project.Statement{Kind: project.KindBlock, Member: project.MemberIDOf(newSigner(t).PublicKey()), Time: at(i)}))
	}
	pn.learn(na, recs...)
	if string(pn.statements(na).view) == string(pn.statements(nb).view) {
		t.Fatal("the views are equal")
	}
	before := pn.envelopes()
	for _, text := range []string{"hello", "again"} {
		pn.send(na, from, "to", text)
		pn.gets(nb, to, text)
		pn.sameViews(na, nb) // so that the next acknowledgement has alpha's view
	}
	dbs := []*sql.DB{openRaw(t, na), openRaw(t, nb)}
	waiting := func(db *sql.DB) (sum int) {
		if err := db.QueryRow("SELECT (SELECT count(*) FROM project_outbox) + (SELECT count(*) FROM project_ack_out)").Scan(&sum); err != nil {
			t.Fatal(err)
		}
		return sum
	}
	eventually(t, "nothing to be left to tell or send", func() bool {
		tell := projectNotices(pn.stored(na), pn.statements(na), pn.members(na)[pn.self(nb)], na.d.now(), randomPick)
		return len(tell.first)+len(tell.rest) == 0 && waiting(dbs[0])+waiting(dbs[1]) == 0
	})
	// Two texts, for each the acknowledgements that beta has it and that its
	// session read it, and from each side one envelope with what did not fit.
	sent := pn.envelopes() - before
	if sent > 8 {
		t.Fatalf("%d envelopes", sent)
	}
	time.Sleep(2 * time.Second)
	if n := pn.envelopes() - before; n != sent {
		t.Fatalf("%d envelopes after %d", n, sent)
	}
}

// TestNoticePacing: control envelopes for notices alone tell the same again
// only after a while, and what is new at once.
func TestNoticePacing(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, gamma := pn.a.nodes[0], pn.signer(pn.a.nodes[1])
	block := func(i int) project.Record {
		return pn.sign(gamma, project.Statement{Kind: project.KindBlock, Member: project.MemberIDOf(newSigner(t).PublicKey()), Time: at(i)})
	}
	for i := range 50 {
		pn.learn(na, block(i))
	}
	now := na.d.now()
	p, st := pn.stored(na), pn.statements(na)
	row := store.ProjectMember{}
	tell := projectNotices(p, st, row, now, func(int) int { return 0 })
	if len(tell.first) == 0 || len(tell.rest) != 1 || !tell.all {
		t.Fatalf("%d first, %d envelopes, all %v", len(tell.first), len(tell.rest), tell.all)
	}
	row.ToldSeq, row.ToldAt = st.top, now
	if again := projectNotices(p, st, row, now.Add(tellAgain-time.Second), func(int) int { return 0 }); len(again.first) != len(tell.first) || len(again.rest) != 0 {
		t.Fatalf("%d first, %d envelopes", len(again.first), len(again.rest))
	}
	pn.learn(na, block(51))
	st = pn.statements(na)
	if news := projectNotices(p, st, row, now.Add(time.Minute), func(int) int { return 0 }); len(news.rest) != 1 || news.all || !sameRecord(&news.rest[0][len(news.rest[0])-1], st.stored[len(st.stored)-1].Record) {
		t.Fatalf("%d envelopes, all %v", len(news.rest), news.all)
	}
	for _, later := range []time.Duration{tellAgain, -time.Hour} {
		if again := projectNotices(p, st, row, now.Add(later), func(int) int { return 0 }); len(again.rest) != 1 || !again.all {
			t.Fatalf("after %v: %d envelopes, all %v", later, len(again.rest), again.all)
		}
	}
	row.EqualSeq = st.top
	if none := projectNotices(p, st, row, now.Add(time.Hour), func(int) int { return 0 }); len(none.first)+len(none.rest) != 0 {
		t.Fatal("tells after an equal view")
	}
}

// TestLongestTextHasRoomForNotices: no text is so long that it goes without
// what it has to tell.
func TestLongestTextHasRoomForNotices(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	p, st := pn.stored(na), pn.statements(na)
	msg := project.Message{From: project.Session{ID: strings.Repeat("a", 32), Name: strings.Repeat("a", 64)}, Others: 640,
		To: project.Address{How: project.HowAll}, Text: strings.Repeat("\x01", envelope.MaxText), View: st.view}
	for i := range 64 {
		msg.To.Sessions = append(msg.To.Sessions, fmt.Sprintf("%032x", i+1))
	}
	for range envelope.MaxFiles {
		msg.Files = append(msg.Files, filecrypt.Ref{Name: strings.Repeat("<", 255), Size: 1, BlobID: strings.Repeat("a", 64)})
	}
	var keep []project.StatementID
	for i := range project.MaxAdded {
		keep = append(keep, project.StatementID{byte(i + 1)})
	}
	for size := 0; ; {
		r := pn.sign(pn.signer(na), project.Statement{Kind: project.KindRemove, Member: project.MemberIDOf(newSigner(t).PublicKey()), Keep: keep})
		if size += recordSize(r); size > noticeLimit {
			break
		}
		msg.Notices = append(msg.Notices, r)
	}
	_, err := project.Seal(pn.signer(na), pn.keyOf(nb), project.Header{ID: mustID(t), Project: p.PID(), Kind: project.KindText, To: pn.self(nb), Counter: 1, SentAt: na.d.nowSecond()}, msg)
	if err != nil {
		t.Fatal(err)
	}
}

// TestChainChangeHoldsMessages: after a revocation no message goes out before
// the project was read under the new chain, so none goes out without the remove
// it leads to. A relay that works holds a message up for one read.
func TestChainChangeHoldsMessages(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng, nd, nb := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	gone, next := pn.self(ng), pn.self(nd)
	// Only alpha's messages tell beta of removes.
	pn.hide(nb, func(s project.Statement) bool { return s.Kind == project.KindRemove })
	nd.stop()
	var fails atomic.Bool
	var reads atomic.Int32
	fails.Store(true)
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev != na.id || step != stepState {
				return nil
			}
			reads.Add(1)
			if fails.Load() {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	knows := func(n *node) {
		t.Helper()
		eventually(t, "alpha to know of the revocation", func() bool { _, active := na.d.chain.State().Device(n.id); return !active })
	}
	pn.a.revoke(ng)
	knows(ng)
	if pn.send(na, from, "to", "gamma is gone"); pn.unread(nb, to) != 0 {
		t.Fatal("sent before a read")
	}
	time.Sleep(500 * time.Millisecond)
	if pn.unread(nb, to) != 0 {
		t.Fatal("sent without a read")
	}
	fails.Store(false)
	pn.gets(nb, to, "gamma is gone")
	if pn.statements(nb).accepts(1, gone) {
		t.Fatal("beta still takes gamma")
	}

	eventually(t, "alpha to come to rest", func() bool { return na.d.knownNow(pn.id) && pn.quietFor(300*time.Millisecond) })
	reads.Store(0)
	pn.a.revoke(nd)
	knows(nd)
	pn.send(na, from, "to", "delta too")
	pn.gets(nb, to, "delta too")
	if n := reads.Load(); n > 2 { // the one that let it go, and one the posted remove asked for
		t.Fatalf("%d reads", n)
	}
	if pn.statements(nb).accepts(1, next) {
		t.Fatal("beta still takes delta")
	}
}

// TestIncompleteReadIsNotKnown: a read during which a message brought
// statements does not let messages go.
func TestIncompleteReadIsNotKnown(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na := pn.a.nodes[0]
	p := pn.stored(na)
	var ps api.ProjectState
	ps, err := na.d.relay.Project(bg, pn.id)
	if err != nil {
		t.Fatal(err)
	}
	na.d.projMu.Lock()
	defer na.d.projMu.Unlock()
	na.d.projStateMu.Lock()
	delete(na.d.projRead, pn.id)
	na.d.projStateMu.Unlock()
	conn, _ := na.d.projectConn()
	read := projectRead{n: math.MaxUint64, at: na.d.now(), known: projectKnown{conn: conn, head: na.d.chain.Head()}, state: ps}
	if _, err := na.d.takeProjectMembers(p, read, false); err != nil || na.d.knownNow(pn.id) {
		t.Fatalf("known after an incomplete read, %v", err)
	}
	if _, err := na.d.takeProjectMembers(p, read, true); err != nil || !na.d.knownNow(pn.id) {
		t.Fatalf("not known after a complete one, %v", err)
	}
}

// manyStatements returns n statements that a few signers of the first side made.
func (pn *projNet) manyStatements(n int) []project.Record {
	pn.t.Helper()
	root := pn.signer(pn.a.nodes[0])
	var signers []*devicekey.Signer
	var recs []project.Record
	for range 10 {
		s := newSigner(pn.t)
		recs = append(recs, pn.sign(root, project.Statement{Kind: project.KindAdd, Sign: s.PublicKey()}))
		signers = append(signers, s)
	}
	for i := 0; len(recs) < n; i++ {
		var who project.MemberID
		copy(who[:], fmt.Sprintf("nobody %d", i/40))
		recs = append(recs, pn.sign(signers[i%10], project.Statement{Kind: project.KindBlock, Member: who, Time: at(i / 10 % 4)}))
	}
	return recs
}

// TestManyStatementsAreCheckedOnce: with as many statements as a side may
// hold, telling them takes no signature checks, which would take minutes if
// each looked for its proof anew.
func TestManyStatementsAreCheckedOnce(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	nb := pn.b.nodes[0]
	have := len(pn.statements(nb).recs[0])
	pn.learn(nb, pn.manyStatements(maxSideStatements-have)...)
	st := pn.statements(nb)
	if n := len(st.recs[0]); n != maxSideStatements {
		t.Fatalf("%d statements", n)
	}
	began := time.Now()
	tell := projectNotices(pn.stored(nb), st, store.ProjectMember{}, nb.d.now(), randomPick)
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("took %v", took)
	}
	if len(tell.rest) == 0 {
		t.Fatal("nothing to tell")
	}
	// One more is too many.
	nb.d.projMu.Lock()
	x := newSigner(t)
	goes, err := nb.d.takeNotices(pn.stored(nb), []project.Record{pn.sign(pn.signer(pn.a.nodes[0]), project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()})})
	nb.d.projMu.Unlock()
	if err != nil || goes {
		t.Fatalf("goes on, %v", err)
	}
	if p := pn.stored(nb); p.State != store.ProjectEnded || p.EndReason != endTooMany {
		t.Fatalf("%+v", p)
	}
}

// TestRemoveKeepsWhatTheRelayHas: a machine told another one of an add that the
// relay never had. The remove that keeps it is refused, and one without it
// ends the machine there too.
func TestRemoveKeepsWhatTheRelayHas(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	gamma, gone := pn.signer(ng), pn.self(ng)
	x := newSigner(t)
	madeUp := project.MemberIDOf(x.PublicKey())
	pn.learn(na, pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}),
		pn.sign(x, project.Statement{Kind: project.KindRemove, Member: project.MemberIDOf(newSigner(t).PublicKey())}))
	if pn.statements(na).sets[0].Live[madeUp] == nil {
		t.Fatal("alpha does not know the made-up machine")
	}
	info, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"})
	if err != nil || info.RemovePending {
		t.Fatalf("%+v %v", info, err)
	}
	var live bool
	pn.ps.set(func() { live = pn.ps.all[pn.id].live(gone) != nil })
	if live {
		t.Fatal("the relay still counts gamma in")
	}
	e, err := project.Seal(gamma, pn.keyOf(nb), project.Header{ID: mustID(t), Project: pn.stored(na).PID(), Kind: project.KindControl, To: pn.self(nb),
		Counter: 1000, SentAt: na.d.nowSecond()}, project.Message{View: make([]byte, 32), Notices: pn.statements(na).recs[0][:1]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ng.d.relay.SendProject(bg, pn.id, e); err == nil {
		t.Fatal("the relay takes what gamma sends")
	}
	if len(pn.removes(na, 0, gone)) != 2 {
		t.Fatalf("%d removes", len(pn.removes(na, 0, gone)))
	}
}

// TestRemoveTheRelayNeverTakes: the relay refuses every remove and shows one
// add less each time. The user is told, and no command says that it is done.
func TestRemoveTheRelayNeverTakes(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng := pn.a.nodes[0], pn.a.nodes[1]
	gamma, gone := pn.signer(ng), pn.self(ng)
	var adds []project.Record
	for range project.MaxRepeats + 1 {
		adds = append(adds, pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: newSigner(t).PublicKey()}))
	}
	pn.learn(na, adds...)
	var posts atomic.Int32
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev == na.id && step == api.ProjectStepStatements {
				posts.Add(1)
				return &linkAnswer{code: api.CodeConflict}
			}
			return nil
		}
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if dev == na.id && st.Sides[i].Side == 0 {
					st.Sides[i].Statements = append(slices.Clone(st.Sides[i].Statements), adds[min(int(posts.Load()), len(adds)):]...)
				}
			}
		}
	})
	info, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"})
	if err != nil || !info.RemovePending {
		t.Fatalf("%+v %v", info, err)
	}
	eventually(t, "the warning", func() bool {
		na.d.projSyncs.add(pn.id)
		return len(na.warnings(warnProjectNotRemoved)) == 1
	})
	if n := len(pn.removes(na, 0, gone)); n != project.MaxRepeats {
		t.Fatalf("%d removes", n)
	}
}

// TestKeyOfOwnSideStaysThere: the other side adds the key of a machine of this
// side. It stays one of this side.
func TestKeyOfOwnSideStaysThere(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	id := pn.self(ng)
	add := pn.sign(pn.signer(nb), project.Statement{Side: 1, Kind: project.KindAdd, Sign: pn.signer(ng).PublicKey()})
	pn.ps.set(func() { p := pn.ps.all[pn.id]; p.recs[1] = append(p.recs[1], add) })
	for range 2 {
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
	}
	st := pn.statements(na)
	if st.sets[1].Live[id] == nil {
		t.Fatal("alpha does not know the add")
	}
	if row := pn.members(na)[id]; row.Side != 0 || row.Device != ng.id || !row.Proven {
		t.Fatalf("%+v", row)
	}
	if st.accepts(0, id) || slices.Contains(st.accepted(0), id) {
		t.Fatal("alpha takes its own machine for one of the other side")
	}
}

// TestEndByRemovedMachine: a machine that was removed signs an end, which only
// the relay can have let through.
func TestEndByRemovedMachine(t *testing.T) {
	for _, removed := range []bool{false, true} {
		pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
		na, ng := pn.a.nodes[0], pn.a.nodes[1]
		gamma := pn.signer(ng)
		p := pn.stored(na)
		if removed {
			if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
				t.Fatal(err)
			}
			pn.state(ng, store.ProjectEnded)
		}
		end, err := project.SignEnd(gamma, project.End{Project: p.PID(), Side: 0, Reason: project.ReasonRevoked, Time: na.d.nowSecond()})
		if err != nil {
			t.Fatal(err)
		}
		pn.ps.set(func() { fp := pn.ps.all[pn.id]; fp.state, fp.end = api.ProjectEnded, &end })
		na.d.projSyncs.add(pn.id)
		want, warned := endRevoked, 0
		if removed {
			want, warned = endRelay, 1
		}
		if p := pn.state(na, store.ProjectEnded); p.EndReason != want || len(na.warnings(warnProjectEndedRelay)) != warned {
			t.Fatalf("removed %v: ended as %q", removed, p.EndReason)
		}
	}
}

// loseControl has the relay take every control envelope and lose it.
func (pn *projNet) loseControl() {
	pn.ps.set(func() { pn.ps.drop = func(h project.Header) bool { return h.Kind == project.KindControl } })
}

// picker is a choice that a test sets: a text begins at place.
type picker struct{ place atomic.Int64 }

func (c *picker) with(cfg *config) {
	cfg.noticePick = func(n int) int { return int(c.place.Load()) % n }
}

// knows reports whether n holds every one of recs.
func (pn *projNet) knows(n *node, recs []project.Record) bool {
	pn.t.Helper()
	st := pn.statements(n)
	return !slices.ContainsFunc(recs, func(r project.Record) bool {
		return !slices.ContainsFunc(slices.Concat(st.recs[0], st.recs[1]), func(o project.Record) bool { return sameRecord(&o, r) })
	})
}

// TestOwnRemovesTakeTurns: a stolen machine adds and removes so many keys that
// the removes which cover them do not fit one text. The one that ends it, and
// every other, gets into the next texts all the same.
func TestOwnRemovesTakeTurns(t *testing.T) {
	var choice picker
	pn := projectOf(t, choice.with, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from, to := pn.session(na, "from"), pn.session(nb, "to")
	pn.sees(na, "to")
	gamma, gone, self := pn.signer(ng), pn.self(ng), pn.self(na)
	pn.hide(nb, func(s project.Statement) bool {
		return s.Member == gone && s.Kind == project.KindRemove || s.By == self
	})
	pn.loseControl()
	var planted []project.Record
	for range 40 {
		x := newSigner(t)
		planted = append(planted, pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}),
			pn.sign(gamma, project.Statement{Kind: project.KindRemove, Member: project.MemberIDOf(x.PublicKey())}))
	}
	pn.learn(na, planted...)
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if _, err := na.d.removeFromProject(bg, "to b", ProjectRemoveReq{Machine: "gamma"}); err != nil {
		t.Fatal(err)
	}
	var own []project.Record
	for _, r := range pn.statements(na).recs[0] {
		if s, _ := project.PeekStatement(r); s.By == self && s.Kind == project.KindRemove {
			own = append(own, r)
		}
	}
	if len(own) <= project.MaxNotices {
		t.Fatalf("%d removes fit one text", len(own))
	}
	for i := range 3 {
		choice.place.Store(int64(max(i-1, 0) * ownNotices)) // the first tells the newest anyway
		text := fmt.Sprintf("text %d", i)
		pn.send(na, from, "to", text)
		pn.gets(nb, to, text)
	}
	if pn.statements(nb).accepts(1, gone) {
		t.Fatal("beta still takes gamma")
	}
	if !pn.knows(nb, own) {
		t.Fatal("beta was not told every remove")
	}
	// A new one goes first in the next text.
	x := newSigner(t)
	pn.learn(na, pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}))
	na.d.projMu.Lock()
	err := na.d.signRemovals(pn.stored(na), project.MemberIDOf(x.PublicKey()))
	na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	st := pn.statements(na)
	tell := projectNotices(pn.stored(na), st, pn.members(na)[pn.self(nb)], na.d.now(), randomPick)
	if !sameRecord(&tell.first[0], st.stored[len(st.stored)-1].Record) {
		t.Fatal("the new remove is not the first")
	}
	mine := 0
	for _, r := range tell.first {
		if s, _ := project.PeekStatement(r); s.By == self && s.Kind == project.KindRemove {
			mine++
		}
	}
	if mine != 16 || len(tell.first) != project.MaxNotices {
		t.Fatalf("%d own removes of %d statements", mine, len(tell.first))
	}
}

// TestOtherStatementsTakeTurns: texts alone tell every statement of others, and
// adds before those that only add up to a crowd.
func TestOtherStatementsTakeTurns(t *testing.T) {
	var choice picker
	pn := projectOf(t, choice.with, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from, to := pn.session(nb, "from"), pn.session(na, "to")
	pn.sees(nb, "to")
	pn.loseControl()
	gamma := pn.signer(ng)
	var all []project.Record
	for range 50 {
		nobody := project.MemberIDOf(newSigner(t).PublicKey())
		for i := range project.MaxRepeats {
			all = append(all, pn.sign(gamma, project.Statement{Kind: project.KindBlock, Member: nobody, Time: at(i)}))
		}
	}
	for range 40 {
		all = append(all, pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: newSigner(t).PublicKey()}))
	}
	hidden := pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: newSigner(t).PublicKey()})
	all = append(all, hidden)
	pn.learn(nb, all...)
	for i := range len(all) / groupNotices {
		choice.place.Store(int64(i * groupNotices))
		text := fmt.Sprintf("text %d", i)
		pn.send(nb, from, "to", text)
		pn.gets(na, to, text)
		if i == 2 && !pn.knows(na, []project.Record{hidden}) {
			t.Fatal("alpha was not told the add the relay hides")
		}
	}
	if !pn.knows(na, all) {
		t.Fatal("alpha was not told everything")
	}
}

// TestLostAcknowledgementIsNoText: an own remove stays a new one until a text
// had room for it.
func TestLostAcknowledgementIsNoText(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from, to := pn.session(nb, "from"), pn.session(na, "to")
	pn.sees(nb, "to")
	pn.sees(na, "from")
	pn.hide(nb, func(s project.Statement) bool { return s.Kind == project.KindRemove })
	pn.loseControl()
	x := newSigner(t)
	pn.learn(na, pn.sign(pn.signer(ng), project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}))
	na.d.projMu.Lock()
	err := na.d.signRemovals(pn.stored(na), project.MemberIDOf(x.PublicKey()))
	na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	told := func() int64 { return pn.members(na)[pn.self(nb)].OwnTold }
	was, before := told(), pn.envelopes()
	pn.send(nb, from, "to", "hello")
	pn.gets(na, to, "hello")
	eventually(t, "an acknowledgement", func() bool { return pn.envelopes() >= before+2 })
	if told() != was {
		t.Fatal("an acknowledgement counts as a text")
	}
	pn.send(na, to, "from", "hi")
	pn.gets(nb, from, "hi")
	if told() == was {
		t.Fatal("a text does not count")
	}
}

// TestOneBatchOfNoticesWaits: control envelopes that the relay does not take do
// not pile up in the outbox.
func TestOneBatchOfNoticesWaits(t *testing.T) {
	clock := &testClock{}
	pn := projectOf(t, withClock(clock), []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from := pn.session(na, "from")
	pn.session(nb, "to")
	pn.sees(na, "to")
	var recs []project.Record
	for i := range 100 {
		recs = append(recs, pn.sign(pn.signer(ng), project.Statement{Kind: project.KindBlock, Member: project.MemberIDOf(newSigner(t).PublicKey()), Time: at(i % 60)}))
	}
	pn.learn(na, recs[:60]...)
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev == na.id && step == api.ProjectStepMessages {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
	})
	db := openRaw(t, na)
	queued := func(lane string) (n int) {
		if err := db.QueryRow("SELECT count(*) FROM project_outbox WHERE lane = ?", lane).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pn.send(na, from, "to", "one")
	eventually(t, "the first text to be sealed", func() bool { return queued(store.LaneText) == 1 })
	batch := queued(store.LaneControl)
	if batch == 0 {
		t.Fatal("no batch")
	}
	clock.add(tellAgain + time.Minute)
	pn.send(na, from, "to", "two")
	eventually(t, "the second text to be sealed", func() bool { return queued(store.LaneText) == 2 })
	if n := queued(store.LaneControl); n != batch {
		t.Fatalf("%d control envelopes wait, were %d", n, batch)
	}
}

// TestRestGoesOnWhereItStopped: a batch of control envelopes has a limit, and
// the next ones tell what it left out.
func TestRestGoesOnWhereItStopped(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	nb := pn.b.nodes[0]
	pn.learn(nb, pn.manyStatements(1900)...)
	p, st, now := pn.stored(nb), pn.statements(nb), nb.d.now()
	row := store.ProjectMember{}
	told := map[string]bool{}
	batches := 0
	for ; batches == 0 || row.ToldSeq != st.top; batches++ {
		tell := projectNotices(p, st, row, now, randomPick)
		if len(tell.rest) > maxRest || batches > 5 {
			t.Fatalf("batch %d has %d envelopes", batches, len(tell.rest))
		}
		for _, part := range append(tell.rest, tell.first) {
			for _, r := range part {
				told[string(r.Sig)] = true
			}
		}
		row.ToldSeq = tell.told
		if tell.all {
			row.ToldAt = now
		}
	}
	if batches < 2 || len(told) != len(st.stored) {
		t.Fatalf("%d batches told %d of %d statements", batches, len(told), len(st.stored))
	}
	if tell := projectNotices(p, st, row, now.Add(time.Minute), randomPick); len(tell.rest) != 0 {
		t.Fatalf("%d envelopes after everything was told", len(tell.rest))
	}
}

// TestJoinListedSeveralTimes: the relay lists one join six times, and gets one
// add for it.
func TestJoinListedSeveralTimes(t *testing.T) {
	var moving atomic.Bool
	var moved atomic.Int64
	pn := projectOf(t, func(cfg *config) {
		cfg.now = func() time.Time {
			if moving.Load() {
				moved.Add(int64(time.Second))
			}
			return time.Now().Add(time.Duration(moved.Load()))
		}
	}, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	ng := pn.a.addNode("gamma")
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				if js := st.Sides[i].Joins; dev == na.id && len(js) == 1 {
					st.Sides[i].Joins = slices.Repeat(js, 6)
				}
			}
		}
	})
	moving.Store(true)
	pn.add(ng)
	id := pn.self(ng)
	eventually(t, "alpha to add gamma", func() bool { return len(pn.adds(na, 0, id)) > 0 })
	moving.Store(false)
	if n := len(pn.adds(na, 0, id)); n != 1 {
		t.Fatalf("%d adds", n)
	}
}

// TestKeyOfOtherSideAddedToOwn: a machine of this side adds the only key of the
// other one. The project ends, and nobody says that the other person broke a rule.
func TestKeyOfOtherSideAddedToOwn(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	add := pn.sign(pn.signer(ng), project.Statement{Kind: project.KindAdd, Sign: pn.signer(nb).PublicKey()})
	na.d.projMu.Lock()
	goes, err := na.d.takeNotices(pn.stored(na), []project.Record{add})
	na.d.projMu.Unlock()
	if err != nil || goes {
		t.Fatalf("goes on, %v", err)
	}
	ws := na.warnings(warnProjectEnded)
	if p := pn.stored(na); p.State != store.ProjectEnded || p.EndReason != endSharedKey || len(ws) != 1 || !strings.Contains(ws[0].Detail, projectEndTexts[endSharedKey]) {
		t.Fatalf("%+v %+v", p, ws)
	}
	if p := pn.state(nb, store.ProjectEnded); p.EndReason != endPeer {
		t.Fatalf("beta ended as %q", p.EndReason)
	}
}

// TestFloodCannotHoldTheTurn: beta learns an add that the relay hides from
// alpha, and after each of its texts more statements of a made-up machine with
// lower IDs than any before. Alpha knows the add after the first texts.
func TestFloodCannotHoldTheTurn(t *testing.T) {
	// The worst choice: every text begins behind the two adds.
	pn := projectOf(t, func(cfg *config) { cfg.noticePick = func(n int) int { return min(2, n-1) } }, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	from, to := pn.session(nb, "from"), pn.session(na, "to")
	pn.sees(nb, "to")
	pn.loseControl()
	gamma, x, y := pn.signer(ng), newSigner(t), newSigner(t)
	// The made-up machine's statements, the ones with the highest IDs first.
	var flood []project.Record
	for i := range 6 * 35 {
		var who project.MemberID
		copy(who[:], fmt.Sprintf("nobody %d", i/project.MaxRepeats))
		flood = append(flood, pn.sign(x, project.Statement{Kind: project.KindBlock, Member: who, Time: at(i % project.MaxRepeats)}))
	}
	slices.SortFunc(flood, func(a, b project.Record) int {
		ia, ib := project.StatementIDOf(a), project.StatementIDOf(b)
		return bytes.Compare(ib[:], ia[:])
	})
	hidden := pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: y.PublicKey()})
	pn.learn(nb, append([]project.Record{pn.sign(gamma, project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}), hidden}, flood[:35]...)...)
	for i := 1; i < 6; i++ {
		text := fmt.Sprintf("text %d", i)
		pn.send(nb, from, "to", text)
		pn.gets(na, to, text)
		if pn.statements(na).sets[0].Live[project.MemberIDOf(y.PublicKey())] != nil {
			if i > 1 {
				t.Fatalf("alpha knows the machine only after %d texts", i)
			}
			return
		}
		pn.learn(nb, flood[35*i:35*(i+1)]...)
	}
	t.Fatal("alpha never knows the machine")
}

// crowd returns a state of beta with more to tell alpha than fits, in every
// group, and n made-up machines of alpha's side that count. Each is added by the
// one parent names, of those before it, -1 for alpha.
func (pn *projNet) crowd(n int, parent func(i int) int) (store.Project, *projectStatements, []project.Record) {
	pn.t.Helper()
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	alpha, beta := pn.signer(na), pn.signer(nb)
	var signers []*devicekey.Signer
	var adds []project.Record
	for i := range n {
		by := alpha
		if j := parent(i); j >= 0 {
			by = signers[j]
		}
		x := newSigner(pn.t)
		signers = append(signers, x)
		adds = append(adds, pn.sign(by, project.Statement{Kind: project.KindAdd, Sign: x.PublicKey()}))
	}
	recs := [2][]project.Record{slices.Clone(adds), nil}
	for i := range 60 {
		var who project.MemberID
		copy(who[:], fmt.Sprintf("nobody %d", i))
		recs[0] = append(recs[0], pn.sign(alpha, project.Statement{Kind: project.KindBlock, Member: who}))
		recs[1] = append(recs[1], pn.sign(beta, project.Statement{Side: 1, Kind: project.KindBlock, Member: who}))
	}
	p := pn.stored(nb)
	st := &projectStatements{}
	for side, rs := range recs {
		st.recs[side] = rs
		st.ledgers[side] = project.NewLedger(p.Roots[side], p.PID(), project.Side(side), rs, nil)
		st.sets[side] = st.ledgers[side].Set()
		for _, r := range rs {
			b, err := project.PeekStatement(r)
			if err != nil {
				pn.t.Fatal(err)
			}
			st.top++
			st.stored = append(st.stored, store.ProjectStatement{Seq: st.top, ID: project.StatementIDOf(r), Side: project.Side(side), Record: r})
			st.bodies = append(st.bodies, b)
		}
	}
	if len(st.sets[0].Live) != n+1 {
		pn.t.Fatalf("%d live", len(st.sets[0].Live))
	}
	return p, st, adds
}

// textsUntil returns how many texts it takes until a receiver that knows only
// the roots counts all of them in, when it gets nothing else.
func textsUntil(p store.Project, st *projectStatements, pick func(int) int) int {
	row := store.ProjectMember{}
	have := project.NewLedger(p.Roots[0], p.PID(), 0, nil, nil)
	for texts := 1; ; texts++ {
		first := textNotices(p, st, row, map[int]bool{}, pick)
		row.OwnTold = st.top
		have = project.NewLedger(p.Roots[0], p.PID(), 0, append(have.Valid(), first...), have)
		if len(have.Set().Live) == len(st.sets[0].Live) || texts == 10000 {
			return texts
		}
	}
}

// TestLiveMachinesHaveRoom: whatever the random choice, every text has room for
// 8 of the adds that lead to live machines, no other statement takes it, and
// each of them is in the texts of some choice.
func TestLiveMachinesHaveRoom(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	star := func(int) int { return -1 }
	chain := func(i int) int { return i - 1 }
	for _, tc := range []struct {
		name   string
		n      int
		parent func(int) int
		most   float64 // texts, on average
	}{
		{"few", 8, star, 1}, {"ten machines", 9, star, 3.5}, {"ten in a row", 9, chain, 3.5},
		{"most", project.MaxAdded, star, 30}, {"most in a row", project.MaxAdded, chain, 100},
	} {
		p, st, adds := pn.crowd(tc.n, tc.parent)
		seen := map[string]bool{}
		for choice := range 120 { // each of the starts there are, for every group
			first := textNotices(p, st, store.ProjectMember{}, map[int]bool{}, func(n int) int { return choice % n })
			size, lead, own := 0, 0, 0
			for _, r := range first {
				size += recordSize(r)
				if slices.ContainsFunc(adds, func(a project.Record) bool { return sameRecord(&a, r) }) {
					lead, seen[string(r.Sig)] = lead+1, true
				} else if s, _ := project.PeekStatement(r); s.By == p.Self() {
					own++
				}
			}
			if lead < min(tc.n, groupNotices) || own < groupNotices || len(first)-lead-own < groupNotices || len(first) > project.MaxNotices || size > noticeLimit {
				t.Fatalf("%s: %d adds, %d own, %d in all, %d bytes", tc.name, lead, own, len(first), size)
			}
		}
		if len(seen) != tc.n {
			t.Fatalf("%s: %d of %d adds are ever told", tc.name, len(seen), tc.n)
		}
		// What the others leave is there for the own ones.
		alone := store.ProjectMember{EqualSeq: int64(len(st.recs[0]))}
		if n := len(textNotices(p, st, alone, map[int]bool{}, randomPick)); n != project.MaxNotices {
			t.Fatalf("%s: %d own statements alone", tc.name, n)
		}
		rnd := mathrand.New(mathrand.NewPCG(1, 2))
		const runs = 60
		sum, worst := 0, 0
		for range runs {
			n := textsUntil(p, st, rnd.IntN)
			sum, worst = sum+n, max(worst, n)
		}
		mean := float64(sum) / runs
		t.Logf("%s: %.1f texts on average, %d at most", tc.name, mean, worst)
		if mean > tc.most {
			t.Fatalf("%s: %.1f texts on average", tc.name, mean)
		}
	}
}
