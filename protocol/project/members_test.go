package project

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
)

// op is a statement between machines named by numbers; 0 is the root.
type op struct {
	id     int
	kind   string
	by, on int
	keep   []int
}

// outcome is a Set in numbers.
type outcome struct{ live, removed, blocks map[int]bool }

func (o outcome) equal(p outcome) bool {
	return maps.Equal(o.live, p.live) && maps.Equal(o.removed, p.removed) && maps.Equal(o.blocks, p.blocks)
}

// reachOps walks adds from the root until nothing changes.
func reachOps(ops []op, counts func(op) bool) map[int]bool {
	in := map[int]bool{0: true}
	for changed := true; changed; {
		changed = false
		for _, o := range ops {
			if o.kind == KindAdd && in[o.by] && !in[o.on] && counts(o) {
				in[o.on], changed = true, true
			}
		}
	}
	return in
}

// evaluate is the rule of section 17.3 written the plain way. With strict,
// a removed machine's remove counts only if every remove of that machine
// keeps it, the variant that must not be used.
func evaluate(ops []op, strict bool) outcome {
	ever := reachOps(ops, func(op) bool { return true })
	names := func(o op, k int) bool { return o.kind == KindRemove && o.on == k }
	var removes []op
	blocks := map[int]bool{}
	for _, o := range ops {
		if o.kind == KindAdd || !ever[o.by] {
			continue
		}
		if strict && slices.ContainsFunc(ops, func(r op) bool {
			return names(r, o.by) && r.by != o.by && !slices.Contains(r.keep, o.id)
		}) {
			continue
		}
		if o.kind == KindBlock {
			blocks[o.on] = true
		} else {
			removes = append(removes, o)
		}
	}
	live := reachOps(ops, func(a op) bool {
		return !slices.ContainsFunc(removes, func(r op) bool { return names(r, a.by) && !slices.Contains(r.keep, a.id) })
	})
	removed := map[int]bool{}
	for _, r := range removes {
		removed[r.on] = true
		delete(live, r.on)
	}
	return outcome{live, removed, blocks}
}

// Stand-ins for keys and statement IDs, so that a random history costs no
// signature. An ID is a hash, so its order says nothing about its age.
func fakeKey(k int) ed25519.PublicKey {
	b := bytes.Repeat([]byte{0x55}, 32)
	binary.BigEndian.PutUint32(b, uint32(k))
	return b
}

func fakeID(id int) StatementID {
	return sha256.Sum256(binary.BigEndian.AppendUint32(nil, uint32(id)))
}

var fakeMembers = func() (ids []MemberID) {
	for k := range 1100 {
		ids = append(ids, MemberIDOf(fakeKey(k)))
	}
	return ids
}()

var fakeNumbers = func() map[MemberID]int {
	m := map[MemberID]int{}
	for k, id := range fakeMembers {
		m[id] = k
	}
	return m
}()

func fakeStatement(o op) *statement {
	s := &statement{id: fakeID(o.id), Statement: Statement{Kind: o.kind, By: fakeMembers[o.by], Member: fakeMembers[o.on]}}
	if o.kind == KindAdd {
		s.Sign = fakeKey(o.on)
	}
	for _, k := range o.keep {
		s.Keep = append(s.Keep, fakeID(k))
	}
	return s
}

// apply runs the package's rule on ops in the order given.
func apply(ops []op) outcome {
	sts := make([]*statement, len(ops))
	for i, o := range ops {
		sts[i] = fakeStatement(o)
	}
	return numbers(newLedger(fakeKey(0), sts, func(*statement, ed25519.PublicKey) bool { return true }).set())
}

func numbers(s Set) outcome {
	o := outcome{map[int]bool{}, map[int]bool{}, map[int]bool{}}
	for m := range s.Live {
		o.live[fakeNumbers[m]] = true
	}
	for m := range s.Removed {
		o.removed[fakeNumbers[m]] = true
	}
	for m := range s.Blocks {
		o.blocks[fakeNumbers[m]] = true
	}
	return o
}

func sorted(m map[int]bool) []int { return slices.Sorted(maps.Keys(m)) }

func pick(rnd *rand.Rand, from []int) int { return from[rnd.IntN(len(from))] }

// history is what machines signed that did their work honestly, often
// without each other's news.
type history struct {
	rnd  *rand.Rand
	ops  []op
	last int // statement IDs given out
}

func (h *history) next() int { h.last++; return h.last }

func addsBy(ops []op, k int) (ids []int) {
	for _, o := range ops {
		if o.kind == KindAdd && o.by == k {
			ids = append(ids, o.id)
		}
	}
	return ids
}

func newHistory(rnd *rand.Rand, rule func([]op) outcome) *history {
	h := &history{rnd: rnd}
	views := []map[int]op{{}} // by machine: the statements it knows
	known := func(k int) []op {
		ops := make([]op, 0, len(views[k]))
		for _, id := range slices.Sorted(maps.Keys(views[k])) {
			ops = append(ops, views[k][id])
		}
		return ops
	}
	for range 2 + rnd.IntN(8) {
		k := rnd.IntN(len(views))
		ops := known(k)
		live := rule(ops).live
		if !live[k] {
			continue
		}
		o := op{id: h.next(), by: k}
		switch p := rnd.Float64(); {
		case p < .65:
			o.kind, o.on = KindAdd, len(views)
			views[k][o.id] = o
			views = append(views, maps.Clone(views[k]))
		case p < .95:
			o.kind, o.on = KindRemove, pick(rnd, sorted(live))
			o.keep = addsBy(ops, o.on)
		default:
			o.kind, o.on = KindBlock, 1050+rnd.IntN(5)
		}
		views[k][o.id] = o
		h.ops = append(h.ops, o)
		for a := range views {
			for b := range views {
				if rnd.Float64() < .3 {
					maps.Copy(views[b], views[a])
				}
			}
		}
	}
	return h
}

func TestMembersOnlyTheSetCounts(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 1))
	for n := range 20000 {
		h := newHistory(rnd, apply)
		want := apply(h.ops)
		if plain := evaluate(h.ops, false); !want.equal(plain) {
			t.Fatalf("history %d %+v:\n got %+v\nwant %+v", n, h.ops, want, plain)
		}
		for range 5 {
			ops := slices.Clone(h.ops)
			for range rnd.IntN(4) {
				if len(ops) > 0 {
					ops = append(ops, ops[rnd.IntN(len(ops))])
				}
			}
			rnd.Shuffle(len(ops), func(i, j int) { ops[i], ops[j] = ops[j], ops[i] })
			if got := apply(ops); !got.equal(want) {
				t.Fatalf("history %d in the order %+v:\n got %+v\nwant %+v", n, ops, got, want)
			}
		}
	}
}

// theft replays one history in which a member is stolen, removed by an
// honest one and then signs on with a relay that helps it. It reports what
// the rule let happen.
func theft(rnd *rand.Rand, rule func([]op) outcome) (returned, bothStay, lost, ran bool) {
	h := newHistory(rnd, rule)
	live := rule(h.ops).live
	if len(live) < 2 {
		return false, false, false, false
	}
	thief := pick(rnd, sorted(live))
	delete(live, thief)
	owner := pick(rnd, sorted(live))
	cut := op{h.next(), KindRemove, owner, thief, addsBy(h.ops, thief)}
	after := append(slices.Clone(h.ops), cut)
	lost = !maps.Equal(rule(after).live, live)

	evil, own := slices.Clone(after), []int{thief}
	for range 1 + rnd.IntN(5) {
		who := pick(rnd, own)
		switch rnd.IntN(5) {
		case 0, 1, 2:
			k := 999 + len(own)
			evil = append(evil, op{h.next(), KindAdd, who, k, nil})
			own = append(own, k)
		case 3:
			evil = append(evil, op{h.next(), KindRemove, who, pick(rnd, sorted(live)), nil})
		default:
			evil = append(evil, op{h.next(), KindBlock, who, 1050, nil})
		}
	}
	got := rule(evil).live
	returned = slices.ContainsFunc(own, func(k int) bool { return got[k] })

	mutual := rule(append(after, op{h.next(), KindRemove, thief, owner, addsBy(h.ops, owner)})).live
	return returned, mutual[owner] || mutual[thief], lost, true
}

func TestRemovedMachineCannotReturn(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 2))
	ran := 0
	for n := range 20000 {
		returned, stay, lost, ok := theft(rnd, apply)
		if returned || stay || lost {
			t.Fatalf("history %d: a machine added after the removal is live %v, a mutual remove leaves one in %v, the removal costs an honest machine %v", n, returned, stay, lost)
		}
		if ok {
			ran++
		}
	}
	if ran < 5000 {
		t.Errorf("only %d histories had someone to steal", ran)
	}
}

// TestStrictVariantIsUnsafe shows that the histories above find the hole of
// the variant that lets a remove lapse with its signer.
func TestStrictVariantIsUnsafe(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 2))
	returned, stayed := 0, 0
	for range 5000 {
		r, s, _, _ := theft(rnd, func(ops []op) outcome { return evaluate(ops, true) })
		if r {
			returned++
		}
		if s {
			stayed++
		}
	}
	if returned == 0 || stayed == 0 {
		t.Errorf("the strict variant let %d thieves return and left %d mutual removes undone, want some of both", returned, stayed)
	}
}

// team is a side with real keys.
type team struct {
	t    testing.TB
	side Side
	s    []*devicekey.Signer
	recs []Record
}

func newTeam(t testing.TB, side Side, n int) *team {
	t.Helper()
	g := &team{t: t, side: side}
	for i := range n {
		seed := devicekey.Seed(fill(byte(side + 1)))
		binary.BigEndian.PutUint32(seed[:], uint32(i))
		g.s = append(g.s, devicekey.NewSigner(seed))
	}
	return g
}

func (g *team) id(k int) MemberID { return MemberIDOf(g.s[k].PublicKey()) }

func (g *team) root() ed25519.PublicKey { return g.s[0].PublicKey() }

func (g *team) sign(by int, st Statement) Record {
	g.t.Helper()
	st.Project, st.Side = projectA, g.side
	if st.Time.IsZero() {
		st.Time = t0
	}
	r, err := SignStatement(g.s[by], st)
	if err != nil {
		g.t.Fatal(err)
	}
	g.recs = append(g.recs, r)
	return r
}

func (g *team) add(by, k int) Record {
	g.t.Helper()
	return g.sign(by, Statement{Kind: KindAdd, Sign: g.s[k].PublicKey()})
}

func (g *team) remove(by, k int, keep ...StatementID) Record {
	g.t.Helper()
	return g.sign(by, Statement{Kind: KindRemove, Member: g.id(k), Keep: keep})
}

// signAll signs ops in order; blocked is who a block names.
func (g *team) signAll(ops []op, blocked func(op) MemberID) []Record {
	g.t.Helper()
	ids := map[int]StatementID{}
	for _, o := range ops {
		st := Statement{Kind: o.kind, Time: t0.Add(time.Duration(o.id) * time.Second)}
		switch o.kind {
		case KindAdd:
			st.Sign = g.s[o.on].PublicKey()
		case KindBlock:
			st.Member = blocked(o)
		default:
			st.Member = g.id(o.on)
		}
		for _, k := range o.keep {
			st.Keep = append(st.Keep, ids[k])
		}
		ids[o.id] = StatementIDOf(g.sign(o.by, st))
	}
	return g.recs
}

func (g *team) members(recs []Record) Set { return Members(g.root(), projectA, g.side, recs) }

// live returns the numbers of the live members and checks their keys.
func (g *team) live(recs []Record) []int {
	g.t.Helper()
	var out []int
	for k, s := range g.s {
		if key, ok := g.members(recs).Live[g.id(k)]; ok {
			if !bytes.Equal(key, s.PublicKey()) {
				g.t.Errorf("member %d is live under another key", k)
			}
			out = append(out, k)
		}
	}
	return out
}

func (g *team) wantLive(what string, want ...int) {
	g.t.Helper()
	if got := g.live(g.recs); !slices.Equal(got, want) {
		g.t.Errorf("%s: live %v, want %v", what, got, want)
	}
}

// TestMembersOfRecords runs histories through signed records, mixed with
// records that must change nothing.
func TestMembersOfRecords(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 3))
	for n := range 200 {
		h := newHistory(rnd, apply)
		g := newTeam(t, SideInviter, 12)
		honest := g.signAll(h.ops, func(o op) MemberID { return fakeMembers[o.on] })

		// Each of these would end or admit someone if it counted.
		cut := Statement{V: Version, Project: projectA, Kind: KindRemove, By: g.id(0), Member: g.id(0), Time: t0}
		raw := func(s *devicekey.Signer, st Statement) Record {
			b := mustJSON(t, st)
			return Record{Body: b, Sig: s.Sign(statementDomain, b)}
		}
		junk := []Record{{}, raw(g.s[11], cut)}
		other := cut
		other.Project[0] ^= 1
		junk = append(junk, raw(g.s[0], other))
		other = cut
		other.Side = SideRedeemer
		junk = append(junk, raw(g.s[0], other))
		good := raw(g.s[0], cut)
		junk = append(junk, Record{Body: append(bytes.Clone(good.Body), ' '), Sig: good.Sig}, Record{Body: good.Body, Sig: good.Sig[:63]},
			Record{Body: good.Body, Sig: g.s[0].Sign(endDomain, good.Body)})
		late := cut
		late.Time = t0.Add(time.Millisecond)
		junk = append(junk, raw(g.s[0], late))
		stranger := Statement{V: Version, Project: projectA, Kind: KindAdd, By: g.id(11), Sign: g.s[11].PublicKey(), Member: g.id(11), Time: t0}
		junk = append(junk, raw(g.s[11], stranger))

		recs := slices.Concat(honest, junk, honest[:len(honest)/2])
		rnd.Shuffle(len(recs), func(i, j int) { recs[i], recs[j] = recs[j], recs[i] })
		want := evaluate(h.ops, false)
		got := g.members(recs)
		for k := range g.s {
			if _, live := got.Live[g.id(k)]; live != want.live[k] || got.Removed[g.id(k)] != want.removed[k] {
				t.Fatalf("history %d: machine %d live %v removed %v, want %v and %v", n, k, live, got.Removed[g.id(k)], want.live[k], want.removed[k])
			}
		}
		if len(got.Live) != len(want.live) || len(got.Removed) != len(want.removed) || len(got.Blocks) != len(want.blocks) || got.TooMany {
			t.Fatalf("history %d: %+v, want %+v", n, got, want)
		}
		if v := Valid(g.root(), projectA, g.side, recs); len(v) != len(honest) || !bytes.Equal(View(v, nil), View(nil, honest)) {
			t.Fatalf("history %d: %d valid statements, want the %d honest ones", n, len(v), len(honest))
		}
	}
}

func TestMutualRemoveRemovesBoth(t *testing.T) {
	g := newTeam(t, SideInviter, 3)
	g.add(0, 1)
	g.add(0, 2)
	g.remove(1, 2)
	g.remove(2, 1)
	g.wantLive("1 and 2 remove each other", 0)

	g = newTeam(t, SideInviter, 2)
	a := g.add(0, 1)
	g.remove(0, 1)
	g.remove(1, 0, StatementIDOf(a))
	g.wantLive("root and 1 remove each other")
	if s := g.members(g.recs); !s.Removed[g.id(0)] || !s.Removed[g.id(1)] {
		t.Errorf("removed %v", s.Removed)
	}
}

func TestKeepListsIntersect(t *testing.T) {
	g := newTeam(t, SideInviter, 6)
	g.add(0, 1)
	g.add(0, 2)
	a3, a4, a5 := g.add(1, 3), g.add(1, 4), g.add(1, 5)
	g.remove(0, 1, StatementIDOf(a3), StatementIDOf(a4))
	g.wantLive("one remove keeps 3 and 4", 0, 2, 3, 4)
	g.remove(2, 1, StatementIDOf(a4), StatementIDOf(a5))
	g.wantLive("the other keeps 4 and 5", 0, 2, 4)
	g.remove(3, 1, StatementIDOf(a3), StatementIDOf(a4), StatementIDOf(a5))
	g.wantLive("a third keeps all", 0, 2, 4)
}

func TestKeepHoldsAddsOfRemovedMachines(t *testing.T) {
	g := newTeam(t, SideInviter, 4)
	g.add(0, 1)
	g.add(1, 2)
	g.add(2, 3)
	keep := func(k int) []StatementID {
		return Removals(g.root(), projectA, g.side, g.recs, g.id(0), g.id(k))[0].Keep
	}
	g.remove(0, 2, keep(2)...)
	g.wantLive("2 is out", 0, 1, 3)
	before := slices.Clone(g.recs)
	k1 := keep(1)
	if len(k1) != 1 {
		t.Fatalf("a remove of 1 keeps %d adds, want the one of 2", len(k1))
	}
	g.remove(0, 1, k1...)
	g.wantLive("2 is out, then 1", 0, 3)

	// Without the add of the machine removed since, 3 falls with it.
	g.recs = before
	g.remove(0, 1)
	g.wantLive("1 without keep", 0)
}

func TestKeepIsBounded(t *testing.T) {
	g := newTeam(t, SideInviter, 3)
	g.add(0, 1)
	for i := range MaxRepeats {
		g.sign(1, Statement{Kind: KindAdd, Sign: g.s[2].PublicKey(), Time: t0.Add(time.Duration(i) * time.Second)})
	}
	g.add(1, 0)
	r := g.removals(0, 1)
	if len(r) != 1 || len(r[0].Keep) != 1 {
		t.Fatalf("removals %v, want one that keeps one add", r)
	}
	g.remove(0, 1, r[0].Keep...)
	g.wantLive("the kept add holds 2", 0, 2)
}

func TestBlockNamesOtherSideOnly(t *testing.T) {
	g := newTeam(t, SideInviter, 3)
	peer := newTeam(t, SideRedeemer, 1)
	g.add(0, 1)
	g.sign(1, Statement{Kind: KindBlock, Member: peer.id(0)})
	// A block with the ID of a member of the own side removes nobody.
	g.sign(1, Statement{Kind: KindBlock, Member: g.id(0)})
	g.wantLive("after blocks", 0, 1)
	s := g.members(g.recs)
	if len(s.Removed) != 0 || !s.Blocks[peer.id(0)] {
		t.Errorf("removed %v, blocks %v", s.Removed, s.Blocks)
	}
	// It counts for the side that signed it only.
	if p := Members(peer.root(), projectA, SideRedeemer, g.recs); len(p.Blocks) != 0 || len(p.Live) != 1 {
		t.Errorf("the other side: %+v", p)
	}
	// It outlives its signer, and an add of its target does not undo it.
	g.remove(0, 1)
	g.sign(0, Statement{Kind: KindAdd, Sign: peer.root()})
	if s := g.members(g.recs); !s.Blocks[peer.id(0)] {
		t.Error("the block lapsed")
	}
}

func TestTooManyMachines(t *testing.T) {
	g := newTeam(t, SideInviter, MaxAdded+2)
	for k := 1; k <= MaxAdded; k++ {
		g.add((k-1)/2, k)
	}
	// Further adds for known keys, the root's included, count nothing.
	g.add(3, 1)
	g.add(3, 0)
	if s := g.members(g.recs); s.TooMany || len(s.Live) != MaxAdded+1 {
		t.Fatalf("%d adds: too many %v, %d live", MaxAdded, s.TooMany, len(s.Live))
	}
	// A removed machine still uses up its place.
	g.remove(0, MaxAdded)
	g.add(MaxAdded, MaxAdded+1)
	for range 5 {
		rand.Shuffle(len(g.recs), func(i, j int) { g.recs[i], g.recs[j] = g.recs[j], g.recs[i] })
		s := g.members(g.recs)
		if !s.TooMany || len(s.Live)+len(s.Removed)+len(s.Blocks) != 0 || s.Live == nil {
			t.Fatalf("%d keys: %+v", MaxAdded+1, s)
		}
	}
}

func TestMembersRefusesBadRoot(t *testing.T) {
	g := newTeam(t, SideInviter, 2)
	g.add(0, 1)
	for _, root := range []ed25519.PublicKey{nil, make([]byte, 32), g.root()[:31]} {
		if s := Members(root, projectA, g.side, g.recs); len(s.Live) != 0 {
			t.Errorf("root %x: %v", root, s.Live)
		}
	}
}

func TestPathTo(t *testing.T) {
	g := newTeam(t, SideInviter, 5)
	a1 := g.add(0, 1)
	g.add(0, 4)
	a2 := g.add(1, 2)
	a3 := g.add(2, 3)
	g.remove(0, 2)
	path, ok := PathTo(g.root(), projectA, g.side, g.recs, g.id(3))
	if !ok || len(path) != 3 || StatementIDOf(path[0]) != StatementIDOf(a1) || StatementIDOf(path[1]) != StatementIDOf(a2) || StatementIDOf(path[2]) != StatementIDOf(a3) {
		t.Errorf("path to 3: %d adds, %v", len(path), ok)
	}
	if path, ok := PathTo(g.root(), projectA, g.side, g.recs, g.id(0)); !ok || len(path) != 0 {
		t.Errorf("path to the root: %d adds, %v", len(path), ok)
	}
	if _, ok := PathTo(g.root(), projectA, g.side, g.recs, fakeMembers[7]); ok {
		t.Error("a path to a stranger")
	}
}

func TestView(t *testing.T) {
	g, p := newTeam(t, SideInviter, 3), newTeam(t, SideRedeemer, 2)
	g.add(0, 1)
	g.add(1, 2)
	p.add(0, 1)
	v := View(g.recs, p.recs)
	if len(v) != 32 || !bytes.Equal(v, View(p.recs, append(slices.Clone(g.recs), g.recs[0]))) {
		t.Error("the view depends on the order of the sides or on repetition")
	}
	for i := range g.recs {
		if bytes.Equal(v, View(slices.Delete(slices.Clone(g.recs), i, i+1), p.recs)) {
			t.Errorf("the view misses statement %d", i)
		}
	}
	ids := []StatementID{StatementIDOf(g.recs[0]), StatementIDOf(g.recs[1]), StatementIDOf(p.recs[0])}
	slices.SortFunc(ids, compareIDs)
	in := []byte("falar-project-view-v1\x00")
	for _, id := range ids {
		in = append(in, id[:]...)
	}
	if want := sha256.Sum256(in); !bytes.Equal(v, want[:]) {
		t.Error("view layout")
	}
}

// fullSide signs everything one side's machines can: the adds, and a remove
// and a block by each machine for each.
func fullSide(t testing.TB, side Side) *team {
	g, peer := newTeam(t, side, MaxAdded+1), newTeam(t, side.Other(), MaxAdded+1)
	keep := map[int][]StatementID{}
	for k := 1; k <= MaxAdded; k++ {
		by := (k - 1) / 2
		keep[by] = append(keep[by], StatementIDOf(g.add(by, k)))
	}
	for by := range g.s {
		for k := range g.s {
			g.remove(by, k, keep[k]...)
			g.sign(by, Statement{Kind: KindBlock, Member: peer.id(k)})
		}
	}
	return g
}

// TestMembersWorstCase bounds the work by counting signature checks and
// gives the time room for a loaded machine.
func TestMembersWorstCase(t *testing.T) {
	g := fullSide(t, SideInviter)
	recs := g.recs
	// Unsigned copies in the name of the root cost a check each and no more.
	for i := range len(g.recs) / 2 {
		b := mustJSON(t, Statement{V: Version, Project: projectA, Kind: KindRemove, By: g.id(0), Member: g.id(1), Time: t0.Add(time.Duration(i) * time.Second)})
		recs = append(recs, Record{Body: b, Sig: bytes.Repeat([]byte{7}, 64)})
	}
	checks := 0
	l := newLedger(g.root(), parse(projectA, g.side, append(recs, recs...)), func(s *statement, key ed25519.PublicKey) bool {
		checks++
		return verifyParsed(s, key)
	})
	if s := l.set(); len(s.Live) != 0 || len(s.Removed) != MaxAdded+1 || len(s.Blocks) != MaxAdded+1 {
		t.Errorf("live %d, removed %d, blocks %d", len(s.Live), len(s.Removed), len(s.Blocks))
	}
	if checks > len(recs) {
		t.Errorf("%d signature checks for %d records", checks, len(recs))
	}
	start := time.Now()
	g.members(recs)
	took := time.Since(start)
	t.Logf("%d records, %d checks, %v", len(recs), checks, took)
	if took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

func BenchmarkMembersWorstCase(b *testing.B) {
	g := fullSide(b, SideInviter)
	for b.Loop() {
		g.members(g.recs)
	}
	b.ReportMetric(float64(len(g.recs)), "records")
}

func ExampleMembers() {
	root, next := devicekey.NewSigner(fill(1)), devicekey.NewSigner(fill(2))
	add, _ := SignStatement(root, Statement{Project: projectA, Kind: KindAdd, Sign: next.PublicKey(), Time: t0})
	fmt.Println(len(Members(root.PublicKey(), projectA, SideInviter, []Record{add}).Live))
	// Output: 2
}

func (g *team) removals(by int, on ...int) []Removal {
	var ids []MemberID
	for _, k := range on {
		ids = append(ids, g.id(k))
	}
	return Removals(g.root(), projectA, g.side, g.recs, g.id(by), ids...)
}

func TestRemovals(t *testing.T) {
	g := newTeam(t, SideInviter, 7)
	g.add(0, 1)
	g.add(0, 2)
	g.add(2, 3)
	a4 := StatementIDOf(g.add(1, 4))
	a5 := StatementIDOf(g.add(4, 5))
	g.remove(1, 4, a5)
	members := func(r []Removal) (ks []int) {
		for _, x := range r {
			ks = append(ks, slices.IndexFunc(g.s, func(s *devicekey.Signer) bool { return MemberIDOf(s.PublicKey()) == x.Member }))
		}
		return ks
	}
	r := g.removals(0, 1, 1, 6)
	if !slices.Equal(members(r), []int{1, 4}) || !slices.Equal(r[0].Keep, []StatementID{a4}) || !slices.Equal(r[1].Keep, []StatementID{a5}) {
		t.Fatalf("removals of 1, given twice, and a stranger: %v of %v", r, members(r))
	}
	if own := g.removals(1, 2); !slices.Equal(members(own), []int{2}) {
		t.Errorf("1 signs for %v, want 2 alone: it removed 4 itself", members(own))
	}
	if none := g.removals(6, 1); len(none) != 2 {
		t.Errorf("a signer nobody knows yet gets %v", members(none))
	}
	for _, x := range r {
		g.sign(0, Statement{Kind: KindRemove, Member: x.Member, Keep: x.Keep})
	}
	g.wantLive("1 and 4 are out", 0, 2, 3, 5)
	if again := g.removals(0, 1, 4); len(again) != 0 {
		t.Errorf("signed again for no reason: %v", members(again))
	}

	// After another machine cut a list, a new remove keeps less, until the
	// signer would look like one that floods.
	for i := range 11 {
		g.s = append(g.s, newSigner(t))
		g.sign(3, Statement{Kind: KindAdd, Sign: g.s[len(g.s)-1].PublicKey(), Time: t0.Add(time.Duration(i) * time.Second)})
	}
	signed := 0
	for range 10 {
		for _, x := range g.removals(0, 3) {
			g.sign(0, Statement{Kind: KindRemove, Member: x.Member, Keep: x.Keep})
			g.sign(2, Statement{Kind: KindRemove, Member: x.Member, Keep: x.Keep[1:], Time: t0.Add(time.Duration(signed) * time.Second)})
			signed++
		}
	}
	if s := g.members(g.recs); signed != MaxRepeats || s.Flooding[g.id(0)] {
		t.Errorf("%d removes of one member signed, want %d; flooding %v", signed, MaxRepeats, s.Flooding[g.id(0)])
	}
}

// signRemovals adds the removes that by has to sign for the machines on.
// With single it signs what the user asked for alone, the way that is not
// enough.
func signRemovals(rnd *rand.Rand, ops []op, by int, on []int, next func() int, single bool) []op {
	sts := make([]*statement, len(ops))
	for i, o := range ops {
		sts[i] = fakeStatement(o)
	}
	slices.SortFunc(sts, func(a, b *statement) int { return compareIDs(a.id, b.id) })
	var ids []MemberID
	for _, k := range on {
		ids = append(ids, fakeMembers[k])
	}
	l := newLedger(fakeKey(0), sts, func(*statement, ed25519.PublicKey) bool { return true })
	numbers := map[StatementID]int{}
	for _, o := range ops {
		numbers[fakeID(o.id)] = o.id
	}
	var signed []op
	for i, r := range l.removals(fakeMembers[by], ids) {
		if single && i >= len(on) {
			break
		}
		o := op{id: next(), kind: KindRemove, by: by, on: fakeNumbers[r.Member]}
		for _, id := range r.Keep {
			o.keep = append(o.keep, numbers[id])
		}
		signed = append(signed, o)
	}
	rnd.Shuffle(len(signed), func(i, j int) { signed[i], signed[j] = signed[j], signed[i] })
	return append(slices.Clone(ops), signed...)
}

// hiddenTheft replays a history in which the thief acts before it is found
// too, the relay hides some of what it signs until the end, and its removes
// keep adds nobody has seen. It reports whether a machine of the thief is
// live at the end and whether the owner's removes cost an honest one.
func hiddenTheft(rnd *rand.Rand, single bool) (back, lost, ran bool) {
	last, nxt := 0, 1
	next := func() int { last++; return last }
	var pub, hidden []op
	for range 2 + rnd.IntN(5) {
		live := sorted(apply(pub).live)
		k := pick(rnd, live)
		if rnd.Float64() < .75 || len(live) < 3 {
			pub = append(pub, op{next(), KindAdd, k, nxt, nil})
			nxt++
		} else if on := pick(rnd, live); on != k {
			pub = signRemovals(rnd, pub, k, []int{on}, next, single)
		}
	}
	honest := apply(pub).live
	if len(honest) < 2 {
		return false, false, false
	}
	members := sorted(honest)
	thief := pick(rnd, members)
	delete(honest, thief)
	owner := pick(rnd, sorted(honest))
	mine, k := []int{thief}, 1000
	act := func(seen float64) {
		o := op{id: next(), by: pick(rnd, mine)}
		if rnd.Float64() < .55 {
			o.kind, o.on = KindAdd, k
			mine = append(mine, k)
			k++
		} else {
			o.kind, o.on = KindRemove, pick(rnd, slices.Concat(mine, members))
			for _, id := range addsBy(slices.Concat(pub, hidden), o.on) {
				if rnd.Float64() < .8 {
					o.keep = append(o.keep, id)
				}
			}
		}
		if rnd.Float64() < seen {
			pub = append(pub, o)
		} else {
			hidden = append(hidden, o)
		}
	}
	for range 1 + rnd.IntN(7) {
		act(.6)
	}
	before := apply(pub).live
	if !before[owner] {
		return false, false, false // the thief ended the owner first
	}
	var found []int
	for _, m := range mine {
		if before[m] {
			found = append(found, m)
			delete(before, m)
		}
	}
	pub = signRemovals(rnd, pub, owner, found, next, single)
	lost = !maps.Equal(apply(pub).live, before)
	for range rnd.IntN(5) {
		act(0)
	}
	got := apply(slices.Concat(hidden, pub)).live
	return slices.ContainsFunc(mine, func(m int) bool { return got[m] }), lost, true
}

func TestHiddenAddDoesNotReturn(t *testing.T) {
	rnd := rand.New(rand.NewPCG(11, 1))
	ran, back := 0, 0
	for n := range 20000 {
		b, lost, ok := hiddenTheft(rnd, false)
		if b || lost {
			t.Fatalf("history %d: a machine of the thief is live %v, the owner's removes cost an honest one %v", n, b, lost)
		}
		if ok {
			ran++
		}
	}
	// The removes the user asked for are not enough, or this proves nothing.
	for range 5000 {
		if b, _, _ := hiddenTheft(rnd, true); b {
			back++
		}
	}
	if ran < 5000 || back == 0 {
		t.Errorf("%d histories ran; with single removes the thief came back in %d", ran, back)
	}

	// The case itself, with records: 1 is stolen and adds 2, 2 adds 3 in
	// secret, 1 removes 2 and keeps that add, 0 removes 1.
	for _, single := range []bool{true, false} {
		g := newTeam(t, SideInviter, 4)
		g.add(0, 1)
		g.add(1, 2)
		public := g.recs
		hidden := g.add(2, 3)
		g.recs = public
		g.remove(1, 2, StatementIDOf(hidden))
		removals := g.removals(0, 1)
		if len(removals) != 2 {
			t.Fatalf("%d removes to sign, want those of 1 and 2", len(removals))
		}
		if single {
			removals = removals[:1]
		}
		for _, r := range removals {
			g.sign(0, Statement{Kind: KindRemove, Member: r.Member, Keep: r.Keep})
		}
		g.wantLive("before the hidden add shows up", 0)
		g.recs = append(g.recs, hidden)
		if single {
			g.wantLive("with the remove of 1 alone", 0, 3)
		} else {
			g.wantLive("with every remove", 0)
		}
	}
}

func TestFloodOfRemovesIsBounded(t *testing.T) {
	g, peer := newTeam(t, SideInviter, 5), newTeam(t, SideRedeemer, 2)
	g.add(0, 1)
	g.add(0, 2)
	a3, a4 := StatementIDOf(g.add(2, 3)), StatementIDOf(g.add(2, 4))
	base := slices.Clone(g.recs)
	var removes, blocks []Record
	for i := range 60 {
		at := t0.Add(time.Duration(i) * time.Second)
		keep := [][]StatementID{{a3, a4}, {a3}, {a4}}[i%3]
		removes = append(removes, g.sign(1, Statement{Kind: KindRemove, Member: g.id(2), Keep: keep, Time: at}))
		blocks = append(blocks, g.sign(1, Statement{Kind: KindBlock, Member: peer.id(1), Time: at}))
	}
	valid := func(recs []Record) []Record { return Valid(g.root(), projectA, g.side, recs) }
	all := g.recs
	want, view := g.members(all), View(valid(all), nil)
	if !want.Flooding[g.id(1)] || len(want.Flooding) != 1 || !want.Removed[g.id(2)] || !want.Blocks[peer.id(1)] || !slices.Equal(g.live(all), []int{0, 1}) {
		t.Fatalf("all of them: %+v", want)
	}
	stored := valid(all)
	if len(stored) != len(base)+2*(MaxRepeats+1) || len(valid(stored)) != len(stored) {
		t.Errorf("%d statements stored", len(stored))
	}
	byID := func(a, b Record) int { return compareIDs(StatementIDOf(a), StatementIDOf(b)) }
	lowest := slices.SortedFunc(slices.Values(removes), byID)[:MaxRepeats+1]
	for _, r := range lowest {
		if !slices.ContainsFunc(stored, func(s Record) bool { return byID(r, s) == 0 }) {
			t.Error("one of the lowest IDs is not stored")
		}
	}

	rnd := rand.New(rand.NewPCG(7, 4))
	some := func(from []Record, n int) []Record {
		from = slices.Clone(from)
		rnd.Shuffle(len(from), func(i, j int) { from[i], from[j] = from[j], from[i] })
		return from[:n]
	}
	for range 50 {
		n := MaxRepeats + 1 + rnd.IntN(5)
		recs := some(slices.Concat(base, some(removes, n), some(blocks, MaxRepeats+1)), len(base)+n+MaxRepeats+1)
		got := g.members(recs)
		if !maps.Equal(got.Removed, want.Removed) || got.TooMany || !maps.Equal(got.Blocks, want.Blocks) || !maps.Equal(got.Flooding, want.Flooding) ||
			!slices.Equal(g.live(recs), g.live(all)) {
			t.Fatalf("with %d of the removes: %+v, want %+v", n, got, want)
		}
		if !bytes.Equal(View(valid(recs), nil), view) || !bytes.Equal(View(nil, recs), view) {
			t.Fatalf("with %d of the removes: another view", n)
		}
	}

	// The layout of a view with a flood, on a side other than 0 as well.
	for _, side := range []Side{SideInviter, SideRedeemer} {
		f := newTeam(t, side, 2)
		var entries []StatementID
		for _, kind := range []string{KindRemove, KindBlock} {
			for i := range MaxRepeats + 1 {
				f.sign(0, Statement{Kind: kind, Member: f.id(1), Time: t0.Add(time.Duration(i) * time.Second)})
			}
			by, on := f.id(0), f.id(1)
			entries = append(entries, sha256.Sum256(slices.Concat([]byte("falar-project-repeats-v1\x00"), projectA[:], []byte{byte(side)}, by[:], on[:], []byte(kind))))
		}
		slices.SortFunc(entries, compareIDs)
		h := sha256.Sum256(slices.Concat([]byte("falar-project-view-v1\x00"), entries[0][:], entries[1][:]))
		if !bytes.Equal(View(f.recs, nil), h[:]) {
			t.Errorf("side %d: view layout with a flood", side)
		}
	}

	// As many as an honest machine may sign count as they are.
	same := []Record{removes[0], removes[3], removes[6], removes[9]}
	g.recs = slices.Concat(base, same, blocks[:MaxRepeats])
	g.wantLive("at the limit", 0, 1, 3, 4)
	if s := g.members(g.recs); len(s.Flooding) != 0 || len(valid(g.recs)) != len(g.recs) || bytes.Equal(View(g.recs, nil), view) {
		t.Errorf("at the limit: %+v", s)
	}
	// Removes and blocks are counted apart, and so are copies.
	g.recs = append(g.recs, same...)
	if s := g.members(g.recs); len(s.Flooding) != 0 {
		t.Error("copies count as a flood")
	}
	// Records in 1's name that it did not sign do not make it one.
	for i := range 5 {
		r := removes[20+i]
		g.recs = append(g.recs, Record{Body: r.Body, Sig: g.s[2].Sign(statementDomain, r.Body)})
	}
	if s := g.members(g.recs); len(s.Flooding) != 0 || !slices.Equal(g.live(g.recs), []int{0, 1, 3, 4}) {
		t.Errorf("after forgeries: %+v", s)
	}
	// Two views that differ in who floods are not equal.
	other := g.sign(2, Statement{Kind: KindRemove, Member: g.id(1)})
	if bytes.Equal(View(append(slices.Clone(all), other), nil), view) {
		t.Error("the view misses a statement beside a flood")
	}
}

func TestFloodOfAddsDoesNotCount(t *testing.T) {
	g := newTeam(t, SideInviter, 5)
	g.add(0, 1)
	g.add(2, 3)
	base := slices.Clone(g.recs)
	var adds []Record
	for i := range 40 {
		adds = append(adds, g.sign(1, Statement{Kind: KindAdd, Sign: g.s[2].PublicKey(), Time: t0.Add(time.Duration(i) * time.Second)}))
	}
	all := slices.Concat(base, adds)
	valid := func(recs []Record) []Record { return Valid(g.root(), projectA, g.side, recs) }
	view := View(valid(all), nil)

	g.recs = slices.Concat(base, adds[:MaxRepeats])
	g.wantLive("at the limit", 0, 1, 2, 3)
	if s := g.members(g.recs); len(s.Flooding) != 0 {
		t.Errorf("at the limit: flooding %v", s.Flooding)
	}
	if len(valid(all)) != len(base)+MaxRepeats+1 {
		t.Errorf("%d statements stored", len(valid(all)))
	}
	rnd := rand.New(rand.NewPCG(7, 5))
	for range 50 {
		rnd.Shuffle(len(adds), func(i, j int) { adds[i], adds[j] = adds[j], adds[i] })
		g.recs = slices.Concat(adds[:MaxRepeats+1+rnd.IntN(10)], base)
		g.wantLive("a flood", 0, 1)
		if s := g.members(g.recs); !s.Flooding[g.id(1)] || len(s.Flooding) != 1 || s.TooMany || !bytes.Equal(View(valid(g.recs), nil), view) {
			t.Fatalf("with other adds of the flood: %+v, or another view", s)
		}
	}
	// 2 was a member once, so its remove counts, and it has a path.
	g.recs = slices.Clone(all)
	g.remove(2, 1)
	if s := g.members(g.recs); !s.Removed[g.id(1)] {
		t.Error("the flood hides a remove by the machine it added")
	}
	if _, ok := PathTo(g.root(), projectA, g.side, valid(g.recs), g.id(2)); !ok {
		t.Error("no path to the machine the flood added")
	}
	// The add of another signer counts as before.
	g.recs = slices.Clone(all)
	g.add(0, 2)
	g.wantLive("another machine's add", 0, 1, 2, 3)
}

func TestTooManyTargets(t *testing.T) {
	for _, kind := range []string{KindRemove, KindBlock} {
		g := newTeam(t, SideInviter, 2)
		g.add(0, 1)
		name := func(i int) { g.sign(1, Statement{Kind: kind, Member: fakeMembers[i]}) }
		for i := range MaxTargets {
			name(i)
		}
		for i := range MaxRepeats {
			g.sign(1, Statement{Kind: kind, Member: fakeMembers[0], Time: t0.Add(time.Duration(i+1) * time.Second)})
		}
		if s := g.members(g.recs); s.TooMany || len(s.Live) != 2 {
			t.Fatalf("%s of %d members: %+v", kind, MaxTargets, s)
		}
		forged := Statement{V: Version, Project: projectA, Kind: kind, By: g.id(1), Member: fakeMembers[MaxTargets], Time: t0}
		b := mustJSON(t, forged)
		if s := g.members(append(slices.Clone(g.recs), Record{Body: b, Sig: g.s[0].Sign(statementDomain, b)})); s.TooMany {
			t.Fatalf("%s: a forgery counts", kind)
		}
		name(MaxTargets)
		if s := g.members(g.recs); !s.TooMany || len(s.Live)+len(s.Removed)+len(s.Blocks)+len(s.Flooding) != 0 || len(Valid(g.root(), projectA, g.side, g.recs)) != 0 {
			t.Errorf("%s of %d members: %+v", kind, MaxTargets+1, s)
		}
	}
}

// TestValidIsBounded pins the numbers in the comment of Valid: a side whose
// every machine floods with every kind on as many members as it can.
func TestValidIsBounded(t *testing.T) {
	const wantRecords, wantBytes = 63375, 107991000
	var ops []op
	id := 0
	for k := 1; k <= MaxAdded; k++ {
		id++
		ops = append(ops, op{id, KindAdd, (k - 1) / 2, k, nil})
	}
	for by := range MaxAdded + 1 {
		for on := range MaxAdded + 1 {
			for _, kind := range []string{KindAdd, KindRemove, KindBlock} {
				for range MaxRepeats + 2 {
					id++
					ops = append(ops, op{id, kind, by, on, nil})
				}
			}
		}
	}
	sts := make([]*statement, len(ops))
	for i, o := range ops {
		sts[i] = fakeStatement(o)
	}
	slices.SortFunc(sts, func(a, b *statement) int { return compareIDs(a.id, b.id) })
	l := newLedger(fakeKey(0), sts, func(*statement, ed25519.PublicKey) bool { return true })
	if n := len(l.kept()); l.tooMany || n != wantRecords {
		t.Errorf("%d of %d records kept, want %d", n, len(ops), wantRecords)
	}

	// Every record of a kind at its largest.
	s := newSigner(t)
	keep := make([]StatementID, MaxAdded)
	for i := range keep {
		keep[i][0] = byte(i)
	}
	largest := 0
	for _, st := range []Statement{{Kind: KindAdd, Sign: s.PublicKey()}, {Kind: KindRemove, Keep: keep}, {Kind: KindBlock}} {
		st.Project, st.Side, st.Time = projectA, SideRedeemer, lastTime
		r, err := SignStatement(s, st)
		if err != nil {
			t.Fatal(err)
		}
		largest += len(r.Body) + len(r.Sig)
	}
	if n := largest * wantRecords / 3; n != wantBytes {
		t.Errorf("at most %d bytes, the comment says %d", n, wantBytes)
	}
}

// TestLedgerChecksOnce: no signature is checked twice, neither for one question
// after the other nor by a ledger that is built on another.
func TestLedgerChecksOnce(t *testing.T) {
	g := newTeam(t, SideInviter, 12)
	var recs []Record
	for k := 1; k < 12; k++ {
		recs = append(recs, g.add(k-1, k))
	}
	for i := range 2000 - len(recs) {
		recs = append(recs, g.sign(i%12, Statement{Kind: KindBlock, Member: fakeMembers[i/48], Time: t0.Add(time.Duration(i/12%4) * time.Second)}))
	}
	checks := 0
	count := func(s *statement, key ed25519.PublicKey) bool { checks++; return verifyParsed(s, key) }
	inner := newLedger(g.root(), parse(projectA, g.side, recs), count)
	l := &Ledger{inner, inner.set()}
	for k := range 12 {
		if path, ok := l.PathTo(g.id(k)); !ok || len(path) != k {
			t.Fatalf("path to %d: %d, %v", k, len(path), ok)
		}
		l.Removals(g.id(0), g.id(k))
		l.KeepIn(l, g.id(k))
	}
	if n := len(l.Valid()); n != len(recs) || checks > n {
		t.Fatalf("%d checks of %d statements, %d valid", checks, len(recs), n)
	}
	// What the first ledger found counts for the second: here, that nothing
	// verifies.
	for _, s := range inner.byID {
		s.ok = false
	}
	if n := len(NewLedger(g.root(), projectA, g.side, recs, l).Valid()); n != 0 {
		t.Fatalf("%d statements were checked again", n)
	}
	if n := len(NewLedger(g.root(), projectA, g.side, recs, nil).Valid()); n != len(recs) {
		t.Fatalf("%d of %d statements", n, len(recs))
	}
}

// TestKeepIn: a remove for a relay that lacks an add keeps the others.
func TestKeepIn(t *testing.T) {
	g := newTeam(t, SideInviter, 4)
	a1, a2, a3 := g.add(0, 1), g.add(1, 2), g.add(1, 3)
	all := NewLedger(g.root(), projectA, g.side, []Record{a1, a2, a3}, nil)
	there := NewLedger(g.root(), projectA, g.side, []Record{a1, a3}, all)
	if keep := all.KeepIn(there, g.id(1)); !slices.Equal(keep, []StatementID{StatementIDOf(a3)}) {
		t.Fatalf("keeps %v", keep)
	}
	if keep := all.KeepIn(all, g.id(1)); len(keep) != 2 {
		t.Fatalf("keeps %d", len(keep))
	}
}
