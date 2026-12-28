package daemon

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

// thief is a project of alpha, gamma, which is revoked, and delta, which is off,
// with beta. Delta added a second machine for gamma's device, which beta takes.
// The relay hides alpha's removes of it from beta. The fields say how it answers
// alpha's reads.
type thief struct {
	*projNet
	na, nb   *node
	from, to LocalSession
	add      project.Record
	id       project.MemberID
	hidden   atomic.Bool  // that machine is missing in the state alpha reads
	refuse   atomic.Bool  // alpha's reads are refused
	serve    atomic.Int32 // how many are served all the same
	reads    atomic.Int32
}

func newThief(t *testing.T, tweak func(*config), hidden, proof bool) *thief {
	t.Helper()
	pn := projectOf(t, tweak, []string{"alpha", "gamma", "delta"}, []string{"beta"})
	na, ng, nd, nb := pn.a.nodes[0], pn.a.nodes[1], pn.a.nodes[2], pn.b.nodes[0]
	x := &thief{projNet: pn, na: na, nb: nb, from: pn.session(na, "from"), to: pn.session(nb, "to")}
	pn.sees(na, "to")
	pn.sees(nb, "from")
	delta := pn.signer(nd)
	nd.stop()
	pn.a.revoke(ng)
	gone := pn.self(ng)
	eventually(t, "alpha to have removed gamma", func() bool { return len(pn.removes(na, 0, gone)) > 0 })

	key := newSigner(t)
	x.id = project.MemberIDOf(key.PublicKey())
	x.hidden.Store(hidden)
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			if dev != na.id || step != stepState {
				return nil
			}
			x.reads.Add(1)
			if x.refuse.Load() && x.serve.Add(-1) < 0 {
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		}
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				s := &st.Sides[i]
				s.Statements = slices.DeleteFunc(slices.Clone(s.Statements), func(r project.Record) bool {
					b, err := project.PeekStatement(r)
					return err == nil && b.Member == x.id && (dev == na.id && x.hidden.Load() || dev == nb.id && b.Kind == project.KindRemove)
				})
				if dev == na.id && x.hidden.Load() {
					s.Members = slices.DeleteFunc(slices.Clone(s.Members), func(m api.ProjectMember) bool { return m.ID == x.id })
				}
			}
		}
	})
	join, err := ng.d.signProjectJoin(key, pn.keyOf(nb), project.Join{Project: pn.stored(na).PID(), Side: 0, Time: na.d.nowSecond()})
	if err != nil {
		t.Fatal(err)
	}
	pn.addKey(delta, key)
	x.add = pn.lastRecord(0)
	if proof {
		pn.ps.set(func() {
			ms := pn.ps.all[pn.id].members
			ms[slices.IndexFunc(ms, func(m *fakeMember) bool { return m.id == x.id })].join = &join
		})
	}
	if err := nb.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if !x.takes() {
		t.Fatal("beta does not take the machine")
	}
	x.rests()
	return x
}

// lastRecord is the newest statement of side the relay holds.
func (pn *projNet) lastRecord(side project.Side) (r project.Record) {
	pn.ps.set(func() { rs := pn.ps.all[pn.id].recs[side]; r = rs[len(rs)-1] })
	return r
}

func (x *thief) takes() bool { return x.statements(x.nb).accepts(1, x.id) }

func (x *thief) rests() {
	x.t.Helper()
	eventually(x.t, "alpha to come to rest", func() bool { return x.na.d.knownNow(x.projNet.id) && x.quietFor(300*time.Millisecond) })
}

// only has the relay refuse alpha's reads but for the next served, with no sync
// of alpha under way that began before. The caller releases what holds the next.
func (x *thief) only(served int32) (release func()) {
	x.t.Helper()
	release, err := x.na.d.holdRequests(bg, x.projNet.id)
	if err != nil {
		x.t.Fatal(err)
	}
	x.serve.Store(served)
	x.refuse.Store(true)
	return release
}

// holds checks that alpha sends nothing while the relay refuses its reads, and
// that its text brings the remove once one is served.
func (x *thief) holds() {
	x.t.Helper()
	x.send(x.na, x.from, "to", "next")
	time.Sleep(500 * time.Millisecond)
	if x.unread(x.nb, x.to) != 0 {
		x.t.Fatal("alpha sent without a read")
	}
	if n := len(x.removes(x.na, 0, x.id)); n != 0 {
		x.t.Fatalf("alpha signed %d removes without a read", n)
	}
	x.hidden.Store(false)
	x.refuse.Store(false)
	x.gets(x.nb, x.to, "next")
	if x.takes() {
		x.t.Fatal("beta still takes the machine")
	}
}

// TestNewsNeedARead: beta's text tells alpha of a machine the relay hid, and
// from then on the relay refuses alpha's reads.
func TestNewsNeedARead(t *testing.T) {
	x := newThief(t, nil, true, true)
	x.only(0)()
	x.send(x.nb, x.to, "from", "hello")
	x.gets(x.na, x.from, "hello")
	if len(x.adds(x.na, 0, x.id)) == 0 {
		t.Fatal("the text did not tell of the machine")
	}
	x.holds()
}

// TestEndedWaitNeedsARead: the relay shows the machine without a proof and
// refuses all reads after that, also once the time for the proof is up.
func TestEndedWaitNeedsARead(t *testing.T) {
	var clk testClock
	x := newThief(t, withClock(&clk), true, false)
	x.hidden.Store(false)
	if err := x.na.d.syncProject(bg, x.projNet.id); err != nil {
		t.Fatal(err)
	}
	x.rests()
	x.only(0)()
	clk.add(proofWait + time.Minute)
	x.holds()
}

// begunBefore has reason come up while a read of alpha is under way, which is
// the last the relay serves, and checks that it does not count.
func (x *thief) begunBefore(reason func()) {
	x.t.Helper()
	unlock := x.only(1)
	held, release := x.hang(x.na, stepState)
	done := make(chan error, 1)
	go func() { done <- x.na.d.syncProjectHeld(bg, x.projNet.id) }()
	eventually(x.t, "the read to begin", func() bool { return held.Load() == 1 })
	reason()
	release()
	err := <-done
	unlock()
	if err != nil {
		x.t.Fatal(err)
	}
	if x.na.d.knownNow(x.projNet.id) {
		x.t.Fatal("the read counts")
	}
}

// TestReadBegunBeforeText: a text brings the machine while a read is under way.
func TestReadBegunBeforeText(t *testing.T) {
	x := newThief(t, nil, true, true)
	x.begunBefore(func() {
		x.send(x.nb, x.to, "from", "hello")
		x.gets(x.na, x.from, "hello")
	})
	x.holds()
}

// TestReadWithOtherNews: the answer itself brings the machine, but this machine
// learned something else since the read began, so nothing is signed on it.
func TestReadWithOtherNews(t *testing.T) {
	x := newThief(t, nil, true, true)
	x.begunBefore(func() {
		x.learn(x.na, x.sign(x.signer(x.nb), project.Statement{Side: 1, Kind: project.KindBlock, Member: project.MemberIDOf(newSigner(t).PublicKey())}))
		x.hidden.Store(false)
	})
	x.holds()
}

// TestReadBegunBeforeWaitEnds: the wait for a proof ends while a read is under
// way.
func TestReadBegunBeforeWaitEnds(t *testing.T) {
	var mu sync.Mutex
	var waits []func()
	x := newThief(t, func(c *config) {
		c.afterFunc = func(d time.Duration, f func()) {
			if d < proofWait/2 {
				time.AfterFunc(d, f)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			waits = append(waits, f)
		}
	}, false, false)
	if err := x.na.d.syncProject(bg, x.projNet.id); err != nil {
		t.Fatal(err)
	}
	x.rests()
	x.begunBefore(func() {
		mu.Lock()
		over := slices.Clone(waits)
		mu.Unlock()
		if len(over) == 0 {
			t.Error("nothing waits for the proof")
		}
		for _, f := range over {
			f()
		}
	})
}

// TestReadForRefusedRemoveDoesNotCount: the answer from which a refused remove
// is signed again brings the machine, and the relay refuses the reads after it.
func TestReadForRefusedRemoveDoesNotCount(t *testing.T) {
	x := newThief(t, nil, true, true)
	release := x.only(1)
	x.hidden.Store(false)
	p := x.stored(x.na)
	err := x.na.d.signAgain(bg, p, nil)
	release()
	if err != nil {
		t.Fatal(err)
	}
	if len(x.adds(x.na, 0, x.id)) == 0 {
		t.Fatal("the answer did not bring the machine")
	}
	x.holds()
}

// TestAddOfAnotherNeedsARead: the relay answers an add with one that another
// machine signed for the same key.
func TestAddOfAnotherNeedsARead(t *testing.T) {
	x := newThief(t, nil, true, true)
	x.only(0)()
	x.na.d.projMu.Lock()
	err := x.na.d.keepBothAdds(x.stored(x.na), store.ProjectStatement{}, x.add)
	x.na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	x.holds()
}

// TestNewsCostOneRead: alpha and beta each know many statements the other one
// lacks, and write at the same time. Neither holds the other up, and an honest
// relay is asked once for a batch, not once for a statement.
func TestNewsCostOneRead(t *testing.T) {
	pn := projectOf(t, func(c *config) { c.projectSyncGap = 500 * time.Millisecond }, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	sa, sb := pn.session(na, "one"), pn.session(nb, "two")
	pn.sees(na, "two")
	pn.sees(nb, "one")
	const each = 100
	for i, n := range []*node{na, nb} {
		var recs []project.Record
		for j := range each {
			// Each knows statements of the other's machine that this machine has lost.
			recs = append(recs, pn.sign(pn.signer([]*node{nb, na}[i]), project.Statement{Side: project.Side(1 - i), Kind: project.KindBlock,
				Member: project.MemberIDOf(newSigner(t).PublicKey()), Time: at(j % 60)}))
		}
		// No more than a side can name.
		pn.learn(n, recs[:project.MaxTargets]...)
	}
	eventually(t, "both to come to rest", func() bool { return na.d.knownNow(pn.id) && nb.d.knownNow(pn.id) && pn.quietFor(700*time.Millisecond) })
	var reads [2]atomic.Int32
	pn.ps.set(func() {
		pn.ps.hook = func(step string, dev devicekey.ID) *linkAnswer {
			for i, n := range []*node{na, nb} {
				if step == stepState && dev == n.id {
					reads[i].Add(1)
				}
			}
			return nil
		}
	})
	var wg sync.WaitGroup
	wg.Go(func() { pn.send(na, sa, "two", "from alpha") })
	wg.Go(func() { pn.send(nb, sb, "one", "from beta") })
	wg.Wait()
	pn.gets(nb, sb, "from alpha")
	pn.gets(na, sa, "from beta")
	pn.sameViews(na, nb)
	eventually(t, "both to come to rest", func() bool { return na.d.knownNow(pn.id) && nb.d.knownNow(pn.id) && pn.quietFor(700*time.Millisecond) })
	for i := range reads {
		// The text and the envelopes with the rest are a few batches at most.
		if n := reads[i].Load(); n < 1 || n > 5 {
			t.Fatalf("%d reads", n)
		}
	}
}

// TestFailedTakingDoesNotCount: a read brings the machine, and signing its
// remove fails. The read before that one counts no more.
func TestFailedTakingDoesNotCount(t *testing.T) {
	x := newThief(t, nil, true, true)
	release := x.only(1)
	defer release()
	x.hidden.Store(false)
	x.na.d.dropProjectKeys(x.projNet.id)
	if err := x.na.d.syncProjectHeld(bg, x.projNet.id); err == nil {
		t.Fatal("signed without a key")
	}
	if x.na.d.knownNow(x.projNet.id) {
		t.Fatal("the read before counts")
	}
}

// TestEarlierWaitCounts: of two waits for a proof the first to run out has the
// project read again, whichever was noted first.
func TestEarlierWaitCounts(t *testing.T) {
	var clk testClock
	pn := projectOf(t, withClock(&clk), []string{"alpha"}, []string{"beta"})
	d := pn.a.nodes[0].d
	now := d.now()
	for _, wait := range []time.Duration{2 * time.Hour, time.Hour, 3 * time.Hour} {
		d.syncWhenDue(pn.id, now.Add(wait))
	}
	if !d.knownNow(pn.id) {
		t.Fatal("not known before")
	}
	clk.add(time.Hour + time.Minute)
	if d.knownNow(pn.id) {
		t.Fatal("known after the first wait")
	}
	if err := d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	if !d.knownNow(pn.id) {
		t.Fatal("not known after a read")
	}
}
