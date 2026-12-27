package project

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"
)

// both returns the stored records of both sides.
func both(g, p *team) (sides [2]SideRecords) {
	sides[g.side] = SideRecords{g.root(), g.recs}
	sides[p.side] = SideRecords{p.root(), p.recs}
	return sides
}

func TestAdmit(t *testing.T) {
	g, p := newTeam(t, SideInviter, 6), newTeam(t, SideRedeemer, 3)
	a1, a2, a3 := g.add(0, 1), g.add(0, 2), g.add(1, 3)
	p.add(0, 1)
	remove := g.remove(0, 1, StatementIDOf(a3))
	block := g.sign(2, Statement{Kind: KindBlock, Member: p.id(1)})
	sides := both(g, p)

	// signed signs without storing.
	signed := func(tm *team, by int, st Statement) Record {
		stored := tm.recs
		defer func() { tm.recs = stored }()
		return tm.sign(by, st)
	}
	later := t0.Add(time.Minute)
	otherProject := Statement{V: Version, Kind: KindRemove, By: g.id(0), Member: g.id(2), Time: t0}
	body := mustJSON(t, otherProject)
	badSig := signed(g, 2, Statement{Kind: KindRemove, Member: g.id(1)})
	badSig.Sig = a1.Sig
	keepOf := func(ids ...StatementID) Statement { return Statement{Kind: KindRemove, Member: g.id(1), Keep: ids} }

	for _, c := range []struct {
		name   string
		r      Record
		stored *Record // nil: r itself, as new
		err    error
	}{
		{"a new add", signed(g, 2, Statement{Kind: KindAdd, Sign: g.s[4].PublicKey()}), nil, nil},
		{"the same add", a2, &a2, nil},
		{"another add of a key", signed(g, 2, Statement{Kind: KindAdd, Sign: g.s[1].PublicKey(), Time: later}), &a1, nil},
		{"an add of the root", signed(g, 2, Statement{Kind: KindAdd, Sign: g.root()}), nil, ErrUnknownTarget},
		{"an add by a stranger", signed(g, 5, Statement{Kind: KindAdd, Sign: g.s[4].PublicKey()}), nil, ErrUnknownSigner},
		{"a new remove", signed(g, 2, keepOf(StatementIDOf(a3))), nil, nil},
		{"a remove without keep", signed(g, 2, keepOf()), nil, nil},
		{"the same remove", remove, &remove, nil},
		{"a second remove by one signer", signed(g, 0, keepOf()), &remove, nil},
		{"a remove by a removed machine", signed(g, 1, Statement{Kind: KindRemove, Member: g.id(0), Keep: []StatementID{StatementIDOf(a1)}}), nil, nil},
		{"a remove of the other side's", signed(g, 2, Statement{Kind: KindRemove, Member: p.id(1)}), nil, ErrUnknownTarget},
		{"a made-up keep", signed(g, 2, keepOf(StatementID{1})), nil, ErrUnknownKeep},
		{"a made-up keep beside a good one", signed(g, 2, keepOf(StatementIDOf(a3), StatementID{1})), nil, ErrUnknownKeep},
		{"keep of another signer's add", signed(g, 2, keepOf(StatementIDOf(a2))), nil, ErrUnknownKeep},
		{"keep of a remove", signed(g, 2, Statement{Kind: KindRemove, Member: g.id(0), Keep: []StatementID{StatementIDOf(remove)}}), nil, ErrUnknownKeep},
		{"a new block", signed(g, 2, Statement{Kind: KindBlock, Member: p.id(0)}), nil, nil},
		{"a second block", signed(g, 2, Statement{Kind: KindBlock, Member: p.id(1), Time: later}), &block, nil},
		{"a block of the own side's", signed(g, 2, Statement{Kind: KindBlock, Member: g.id(1)}), nil, ErrUnknownTarget},
		{"a bad signature", badSig, nil, ErrBadSignature},
		{"another project", Record{Body: body, Sig: g.s[0].Sign(statementDomain, body)}, nil, ErrWrongProject},
		{"malformed", Record{Body: []byte("{}")}, nil, ErrMalformed},
	} {
		got, isNew, _, err := Admit(projectA, sides, c.r)
		want := c.r
		if c.stored != nil {
			want = *c.stored
		}
		if !errors.Is(err, c.err) || err == nil && (isNew != (c.stored == nil) || StatementIDOf(got) != StatementIDOf(want)) || err != nil && isNew {
			t.Errorf("%s: new %v, %v, want %v", c.name, isNew, err, c.err)
		}
	}
}

// TestAdmitTrustsWhatIsStored: the relay verified what it stored, so only the
// new statement is verified, and malformed records are skipped.
func TestAdmitTrustsWhatIsStored(t *testing.T) {
	g, p := newTeam(t, SideInviter, 4), newTeam(t, SideRedeemer, 1)
	add := g.add(0, 1)
	broken := Record{Body: add.Body, Sig: bytes.Repeat([]byte{7}, len(add.Sig))}
	g.recs = []Record{broken, {}, {Body: []byte("{}"), Sig: add.Sig}, {Body: add.Body, Sig: add.Sig[1:]}}
	sides := both(g, p)
	next := g.add(1, 2)
	_, isNew, set, err := Admit(projectA, sides, next)
	if err != nil || !isNew || len(set.Live) != 3 {
		t.Errorf("an add by a machine whose stored add has a broken signature: new %v, %d live, %v", isNew, len(set.Live), err)
	}
	if s := g.members(g.recs); len(s.Live) != 1 {
		t.Errorf("Members counts a broken signature: %d live", len(s.Live))
	}
	next.Sig = broken.Sig
	if _, _, _, err := Admit(projectA, sides, next); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a new statement with a broken signature: %v", err)
	}
}

// TestAdmitReturnsTheMembers: statement by statement, the set that Admit
// returns is what Members makes of the same list.
func TestAdmitReturnsTheMembers(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 6))
	p := newTeam(t, SideRedeemer, 6)
	for k := 1; k < 6; k++ {
		p.add(0, k)
	}
	for n := range 200 {
		ops := newHistory(rnd, apply).ops
		g := newTeam(t, SideInviter, 12)
		for i, r := range g.signAll(ops, func(o op) MemberID { return p.id(o.on - 1050) }) {
			before := both(g, p)
			before[g.side].Statements = slices.Clone(g.recs[:i])
			rnd.Shuffle(i, func(a, b int) {
				recs := before[g.side].Statements
				recs[a], recs[b] = recs[b], recs[a]
			})
			_, isNew, set, err := Admit(projectA, before, r)
			if err != nil || !isNew {
				t.Fatalf("history %d %+v: statement %d: new %v, %v", n, ops, i, isNew, err)
			}
			if want := g.members(g.recs[:i+1]); !reflect.DeepEqual(set, want) {
				t.Fatalf("history %d %+v: statement %d:\n got %+v\nwant %+v", n, ops, i, set, want)
			}
		}
	}
}

// BenchmarkAdmitFullProject is a last block with both sides full, the most
// one statement costs the relay.
func BenchmarkAdmitFullProject(b *testing.B) {
	g, p := fullSide(b, SideInviter), fullSide(b, SideRedeemer)
	sides := both(g, p)
	last := len(g.recs) - 1
	sides[g.side].Statements = g.recs[:last]
	b.ReportAllocs()
	for b.Loop() {
		if _, isNew, _, err := Admit(projectA, sides, g.recs[last]); err != nil || !isNew {
			b.Fatal(isNew, err)
		}
	}
	b.ReportMetric(float64(last+len(p.recs)), "records")
}

func TestAdmitBoundsASide(t *testing.T) {
	g, p := fullSide(t, SideInviter), newTeam(t, SideRedeemer, MaxAdded+1)
	for k := 1; k <= MaxAdded; k++ {
		p.add(0, k)
	}
	sides := both(g, p)
	// Everything a full side holds was admissible: a remove and a block of
	// the fullest kind are new when they are missing.
	for _, i := range []int{MaxAdded, MaxAdded + 1, len(g.recs) - 1} {
		without := sides
		without[g.side].Statements = slices.Delete(slices.Clone(g.recs), i, i+1)
		if _, isNew, _, err := Admit(projectA, without, g.recs[i]); err != nil || !isNew {
			t.Errorf("statement %d: new %v, %v", i, isNew, err)
		}
	}
	extra := newSigner(t)
	r, err := SignStatement(g.s[0], Statement{Project: projectA, Side: g.side, Kind: KindAdd, Sign: extra.PublicKey(), Time: t0})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Admit(projectA, sides, r); !errors.Is(err, ErrTooMany) {
		t.Errorf("add %d: %v, want ErrTooMany", MaxAdded+1, err)
	}
}

// TestWithheldAddKeepsNobody: a remove whose Keep names an add the receiver
// lacks is refused for storing and still counts for whoever receives it.
func TestWithheldAddKeepsNobody(t *testing.T) {
	g, p := newTeam(t, SideInviter, 3), newTeam(t, SideRedeemer, 1)
	g.add(0, 1)
	known := slices.Clone(g.recs)
	withheld := g.add(1, 2)
	remove := g.remove(0, 1, StatementIDOf(withheld))
	g.recs = known
	if _, _, _, err := Admit(projectA, both(g, p), remove); !errors.Is(err, ErrUnknownKeep) {
		t.Errorf("Admit: %v", err)
	}
	got := append(known, remove)
	if s := g.members(got); !s.Removed[g.id(1)] || s.Live[g.id(1)] != nil {
		t.Errorf("the remove does not count: %+v", s)
	}
	if v := Valid(g.root(), projectA, g.side, got); len(v) != 2 {
		t.Errorf("%d statements kept, want 2", len(v))
	}
}
