package daemon

import (
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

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
