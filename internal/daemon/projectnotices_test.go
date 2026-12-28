package daemon

import (
	"fmt"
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
	pn.send(na, from, "to", "hello")
	pn.gets(nb, to, "hello")
	pn.settledOf(na, nb)
	last := -1
	eventually(t, "the envelopes to stop", func() bool {
		n := pn.envelopes()
		still := n == last
		last = n
		time.Sleep(500 * time.Millisecond)
		return still
	})
	// The text, one envelope with the rest, and the acknowledgements that beta
	// has it and that its session read it.
	if n := last - before; n < 3 || n > 4 {
		t.Fatalf("%d envelopes", n)
	}
	rows := pn.members(na)
	if tell := projectNotices(pn.stored(na), pn.statements(na), rows[pn.self(nb)], na.d.now()); len(tell.first) != 0 {
		t.Fatalf("still tells %d", len(tell.first))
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
	tell := projectNotices(p, st, row, now)
	if len(tell.first) == 0 || len(tell.rest) != 1 || !tell.all {
		t.Fatalf("%d first, %d envelopes, all %v", len(tell.first), len(tell.rest), tell.all)
	}
	row.ToldSeq, row.ToldAt = st.top, now
	if again := projectNotices(p, st, row, now.Add(tellAgain-time.Second)); len(again.first) != len(tell.first) || len(again.rest) != 0 {
		t.Fatalf("%d first, %d envelopes", len(again.first), len(again.rest))
	}
	pn.learn(na, block(51))
	st = pn.statements(na)
	if news := projectNotices(p, st, row, now.Add(time.Minute)); len(news.rest) != 1 || news.all || !sameRecord(&news.rest[0][len(news.rest[0])-1], st.stored[len(st.stored)-1].Record) {
		t.Fatalf("%d envelopes, all %v", len(news.rest), news.all)
	}
	for _, later := range []time.Duration{tellAgain, -time.Hour} {
		if again := projectNotices(p, st, row, now.Add(later)); len(again.rest) != 1 || !again.all {
			t.Fatalf("after %v: %d envelopes, all %v", later, len(again.rest), again.all)
		}
	}
	row.EqualSeq = st.top
	if none := projectNotices(p, st, row, now.Add(time.Hour)); len(none.first)+len(none.rest) != 0 {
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
	read := projectRead{known: projectKnown{conn, na.d.chain.Head()}, state: ps}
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
	tell := projectNotices(pn.stored(nb), st, store.ProjectMember{}, nb.d.now())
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
