package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

var t0 = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

func relayErr(code string) error {
	return &relay.APIError{Status: api.HTTPStatus(code), Code: code}
}

type appendMode int

const (
	appendOK            appendMode = iota
	appendLost                     // the link is stored, its answer is lost
	appendFail                     // a transient failure, nothing stored
	appendConflict                 // chain_conflict without storing anything
	appendBadRequest               // a definitive refusal: the link does not apply
	appendLimit                    // a definitive refusal: the machine limit
	appendRefusedStored            // answers bad_request, yet stores the link
)

// fakeChainRelay serves a chain the way the relay does: pages from a seq,
// and appends only at the chain's length.
type fakeChainRelay struct {
	mu       sync.Mutex
	links    []chain.Link
	pageSize int
	modes    []appendMode
	before   func(*fakeChainRelay) // runs once, at the start of the next Append
	posted   []chain.Link
	chains   []uint64 // the from of every Chain call
}

func (f *fakeChainRelay) Chain(_ context.Context, from uint64) (api.ChainPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chains = append(f.chains, from)
	var p api.ChainPage
	n := uint64(len(f.links))
	if n > 0 {
		p.Seq, p.Head = n-1, f.links[n-1].Hash()
	}
	if from >= n {
		return p, nil
	}
	end := min(from+uint64(f.pageSize), n)
	p.Links = slices.Clone(f.links[from:end])
	p.More = end < n
	return p, nil
}

func (f *fakeChainRelay) Append(_ context.Context, l chain.Link, seq uint64) (api.Appended, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.before != nil {
		hook := f.before
		f.before = nil
		hook(f)
	}
	f.posted = append(f.posted, l)
	mode := appendOK
	if len(f.modes) > 0 {
		mode, f.modes = f.modes[0], f.modes[1:]
	}
	switch mode {
	case appendFail:
		return api.Appended{}, errors.New("connection reset")
	case appendConflict:
		return api.Appended{}, relayErr(api.CodeChainConflict)
	case appendBadRequest:
		return api.Appended{}, relayErr(api.CodeBadRequest)
	case appendLimit:
		return api.Appended{}, relayErr(api.CodeLimitReached)
	}
	if seq != uint64(len(f.links)) {
		return api.Appended{}, relayErr(api.CodeChainConflict)
	}
	f.links = append(f.links, l)
	if mode == appendRefusedStored {
		return api.Appended{}, relayErr(api.CodeBadRequest)
	}
	if mode == appendLost {
		return api.Appended{}, relayErr(api.CodeUnavailable)
	}
	return api.Appended{Seq: seq, Head: l.Hash()}, nil
}

func (f *fakeChainRelay) add(ls ...chain.Link) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links = append(f.links, ls...)
}

func (f *fakeChainRelay) set(ls []chain.Link) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links = slices.Clone(ls)
}

func (f *fakeChainRelay) postedLinks() []chain.Link {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.posted)
}

func newSigner(t *testing.T) *devicekey.Signer {
	t.Helper()
	seed, err := devicekey.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	return devicekey.NewSigner(seed)
}

func newEnc(t *testing.T) devicekey.EncPublic {
	t.Helper()
	k, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func addBody(t *testing.T, d *devicekey.Signer, name string) chain.Body {
	return chain.Body{Type: chain.TypeAdd, Device: &chain.Device{Sign: d.PublicKey(), Enc: newEnc(t), Name: name, Kind: chain.KindDevice}}
}

func revokeBody(id devicekey.ID) chain.Body {
	return chain.Body{Type: chain.TypeRevoke, Target: &id}
}

// world is an account whose chain starts with a genesis by a, the device
// under test, and a's add of b.
type world struct {
	t     *testing.T
	now   time.Time
	a, b  *devicekey.Signer
	links []chain.Link
	st    *chain.State
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: t0, a: newSigner(t), b: newSigner(t), st: new(chain.State)}
	g, err := chain.NewGenesis("acct", w.a, newEnc(t), "alpha", newSigner(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	w.apply(g)
	w.next(w.a, addBody(t, w.b, "beta"), t0)
	return w
}

func (w *world) apply(l chain.Link) {
	w.t.Helper()
	if err := w.st.Apply(l, worldClock(w)); err != nil {
		w.t.Fatal(err)
	}
	w.links = append(w.links, l)
}

// worldClock lets the world build on links timed ahead of the manager's clock.
func worldClock(w *world) time.Time { return w.now.Add(time.Hour) }

// build returns the next link after the world's head without applying it.
func (w *world) build(by *devicekey.Signer, b chain.Body, at time.Time) chain.Link {
	w.t.Helper()
	l, err := chain.Append(w.st, by, b, at)
	if err != nil {
		w.t.Fatal(err)
	}
	return l
}

func (w *world) next(by *devicekey.Signer, b chain.Body, at time.Time) chain.Link {
	w.t.Helper()
	l, err := chain.Append(w.st, by, b, at)
	if err != nil {
		w.t.Fatal(err)
	}
	w.apply(l)
	return l
}

func pinOf(links []chain.Link) chain.Pin {
	return chain.Pin{Genesis: links[0].Hash(), Seq: uint64(len(links) - 1), Head: links[len(links)-1].Hash()}
}

// setup stores the first pinned links of the world as a's verified chain,
// with a's own links recorded as accepted, and starts a manager against a
// relay serving relayLinks.
func (w *world) setup(pinned int, relayLinks []chain.Link) (*ChainMgr, *fakeChainRelay, *store.Store) {
	w.t.Helper()
	path := filepath.Join(w.t.TempDir(), "state.db")
	st, err := store.Open(path)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = st.Close() })
	if err := st.AppendLinks(0, w.links[:pinned], pinOf(w.links[:pinned])); err != nil {
		w.t.Fatal(err)
	}
	for i, l := range w.links[:2] { // the genesis and the add of b are a's
		if err := st.RecordOwnLink(uint64(i), l); err != nil {
			w.t.Fatal(err)
		}
		if err := st.SetOwnLinkStatus(l.Hash(), store.OwnAccepted); err != nil {
			w.t.Fatal(err)
		}
	}
	r := &fakeChainRelay{links: slices.Clone(relayLinks), pageSize: 1000}
	return w.reopen(st, r), r, st
}

func (w *world) reopen(st *store.Store, r chainRelay) *ChainMgr {
	w.t.Helper()
	m, err := newChainMgr(st, r, w.a.ID(), func() time.Time { return w.now })
	if err != nil {
		w.t.Fatal(err)
	}
	return m
}

func mustSync(t *testing.T, m *ChainMgr) {
	t.Helper()
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func appendLink(l chain.Link) func(*chain.State) (chain.Link, error) {
	return func(*chain.State) (chain.Link, error) { return l, nil }
}

func noStops(t *testing.T, m *ChainMgr) {
	t.Helper()
	if s := m.Stops(); s.Any() {
		t.Fatalf("unexpected stops: %+v", s)
	}
}

func ownStatus(t *testing.T, st *store.Store, l chain.Link) (pending bool) {
	t.Helper()
	own, err := st.IsOwnLink(l.Hash())
	if err != nil || !own {
		t.Fatalf("link not in the own record: %v %v", own, err)
	}
	_, p, ok, err := st.PendingOwnLink()
	if err != nil {
		t.Fatal(err)
	}
	return ok && p.Hash() == l.Hash()
}

func TestSyncAppliesAndPins(t *testing.T) {
	w := newWorld(t)
	c := newSigner(t)
	w.next(w.b, addBody(t, c, "gamma"), t0)
	w.next(w.b, revokeBody(c.ID()), t0)
	w.next(w.b, addBody(t, newSigner(t), "delta"), t0)
	m, r, st := w.setup(2, w.links)
	r.pageSize = 2
	mustSync(t, m)
	if s := m.State(); s.Seq() != 4 || s.Head() != w.st.Head() {
		t.Fatalf("state at %d", s.Seq())
	}
	if !slices.Equal(r.chains, []uint64{1, 3}) {
		t.Fatalf("fetched from %v, want the pinned seq then the next page", r.chains)
	}
	if pin, ok, err := st.Pin(); err != nil || !ok || pin != pinOf(w.links) {
		t.Fatalf("pin %+v %v %v", pin, ok, err)
	}
	if links, err := st.Links(); err != nil || len(links) != 5 {
		t.Fatalf("stored %d links: %v", len(links), err)
	}
	noStops(t, m)
	if m2 := w.reopen(st, r); m2.State().Head() != w.st.Head() {
		t.Fatal("a reopened manager lost the synced links")
	}
}

func TestSyncGenesisMismatchStops(t *testing.T) {
	for _, pinned := range []int{1, 2} {
		w := newWorld(t)
		other := newWorld(t)
		m, r, st := w.setup(pinned, other.links)
		mustSync(t, m)
		s := m.Stops()
		if !s.Genesis || s.Fork || s.Relay != "" || !s.Any() {
			t.Fatalf("pinned %d: stops %+v, want Genesis only", pinned, s)
		}
		if m.State().Seq() != uint64(pinned-1) {
			t.Fatal("the served chain was followed")
		}
		if pin, _, _ := st.Pin(); pin != pinOf(w.links[:pinned]) {
			t.Fatal("the pin moved")
		}
		if !w.reopen(st, r).Stops().Genesis {
			t.Fatal("the genesis stop did not survive a restart")
		}
	}
}

func TestGenesisMismatchClearsWhenRelayRecovers(t *testing.T) {
	w := newWorld(t)
	m, r, _ := w.setup(2, newWorld(t).links)
	mustSync(t, m)
	if !m.Stops().Genesis {
		t.Fatal("no genesis stop")
	}
	r.set(w.links)
	mustSync(t, m)
	noStops(t, m)
}

func TestSyncDetectsProvenFork(t *testing.T) {
	w := newWorld(t)
	base := w.st.Clone()
	ours := w.next(w.b, addBody(t, newSigner(t), "gamma"), t0)
	theirs, err := chain.Append(base, w.b, addBody(t, newSigner(t), "delta"), t0)
	if err != nil {
		t.Fatal(err)
	}
	m, r, st := w.setup(3, append(slices.Clone(w.links[:2]), theirs))
	mustSync(t, m)
	s := m.Stops()
	if !s.Fork || s.Relay != "" || s.Genesis {
		t.Fatalf("stops %+v, want Fork", s)
	}
	if m.State().Head() != ours.Hash() {
		t.Fatal("the local chain changed")
	}
	// A proven fork is not cleared by a relay that serves the local chain again.
	r.set(w.links)
	mustSync(t, m)
	if !m.Stops().Fork || !w.reopen(st, r).Stops().Fork {
		t.Fatal("the fork stop cleared")
	}
}

func TestUnprovenMismatchClearable(t *testing.T) {
	w := newWorld(t)
	w.next(w.b, addBody(t, newSigner(t), "gamma"), t0)
	m, r, _ := w.setup(3, w.links[:2]) // the relay rolled back
	mustSync(t, m)
	s := m.Stops()
	if s.Relay == "" || s.Fork || s.Genesis {
		t.Fatalf("rollback: stops %+v, want Relay", s)
	}
	r.set(w.links)
	mustSync(t, m)
	noStops(t, m)

	// A link at the pinned seq that does not verify proves nothing either.
	bad := w.links[2]
	bad.Sig = bytes.Clone(bad.Sig)
	bad.Sig[0] ^= 1
	r.set(append(slices.Clone(w.links[:2]), bad))
	mustSync(t, m)
	if s := m.Stops(); s.Relay == "" || s.Fork {
		t.Fatalf("bad link: stops %+v, want Relay", s)
	}
	r.set(w.links)
	mustSync(t, m)
	noStops(t, m)
}

func TestPendingLinkAcceptedWhenServed(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	own := w.next(w.a, addBody(t, newSigner(t), "gamma"), t0)
	if err := st.RecordOwnLink(2, own); err != nil {
		t.Fatal(err)
	}
	r.add(own)
	mustSync(t, m)
	if ownStatus(t, st, own) {
		t.Fatal("the served own link is still pending")
	}
	if m.State().Head() != own.Hash() {
		t.Fatal("the own link was not applied")
	}
	noStops(t, m)
}

func TestAppendLostAnswerLinkLanded(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	first := w.build(w.a, addBody(t, newSigner(t), "gamma"), t0)
	r.modes = []appendMode{appendLost}
	if _, err := m.Append(context.Background(), appendLink(first)); !errors.Is(err, ErrPending) {
		t.Fatalf("lost answer: %v, want ErrPending", err)
	}
	if !ownStatus(t, st, first) || m.State().Seq() != 1 {
		t.Fatal("a link whose answer was lost is not pending, or was applied")
	}

	var builtOn uint64
	s, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		builtOn = s.Seq()
		return chain.Append(s, w.a, revokeBody(w.b.ID()), t0)
	})
	if err != nil {
		t.Fatal(err)
	}
	if builtOn != 2 || s.Seq() != 3 {
		t.Fatalf("built on %d, now at %d; want the landed link first", builtOn, s.Seq())
	}
	if ownStatus(t, st, first) {
		t.Fatal("the landed link is still pending")
	}
	if p := r.postedLinks(); len(p) != 3 || p[1].Hash() != first.Hash() {
		t.Fatalf("posted %d links, want the first resent before the second", len(p))
	}
	noStops(t, m)
}

func TestAppendResendsIdenticalLinkAfterLostAnswer(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	l := w.build(w.a, addBody(t, newSigner(t), "gamma"), t0)
	r.modes = []appendMode{appendFail, appendFail}
	if _, err := m.Append(context.Background(), appendLink(l)); !errors.Is(err, ErrPending) {
		t.Fatalf("first: %v", err)
	}
	built := false
	never := func(*chain.State) (chain.Link, error) { built = true; return chain.Link{}, errors.New("built") }
	if _, err := m.Append(context.Background(), never); !errors.Is(err, ErrPending) || built {
		t.Fatalf("second: %v, built %v; want ErrPending without building", err, built)
	}
	if _, err := m.Append(context.Background(), nil); err != nil {
		t.Fatalf("third: %v", err)
	}
	p := r.postedLinks()
	if len(p) != 3 {
		t.Fatalf("posted %d times", len(p))
	}
	for _, x := range p {
		if !bytes.Equal(x.Payload, l.Payload) || !bytes.Equal(x.Sig, l.Sig) || !bytes.Equal(x.CoSig, l.CoSig) {
			t.Fatal("a resend differs from the recorded link")
		}
	}
	if ownStatus(t, st, l) || m.State().Head() != l.Hash() {
		t.Fatal("the resent link was not accepted")
	}
}

func TestConflictWithoutNewLinkDoesNotResign(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	l := w.build(w.a, addBody(t, newSigner(t), "gamma"), t0)
	r.modes = []appendMode{appendConflict}
	builds := 0
	build := func(*chain.State) (chain.Link, error) { builds++; return l, nil }
	if _, err := m.Append(context.Background(), build); !errors.Is(err, ErrPending) {
		t.Fatalf("conflict below the seq: %v, want ErrPending", err)
	}
	if !ownStatus(t, st, l) {
		t.Fatal("the link is no longer pending")
	}
	if _, err := m.Append(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if builds != 1 {
		t.Fatalf("built %d times", builds)
	}
	if p := r.postedLinks(); len(p) != 2 || p[1].Hash() != l.Hash() {
		t.Fatal("the retry did not resend the recorded link")
	}
}

func TestConflictWithNewLinkSupersedes(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	theirs := w.build(w.b, addBody(t, newSigner(t), "delta"), t0)
	r.before = func(f *fakeChainRelay) { f.links = append(f.links, theirs) }
	var ours chain.Link
	_, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		var err error
		ours, err = chain.Append(s, w.a, addBody(t, newSigner(t), "gamma"), t0)
		return ours, err
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
	if ownStatus(t, st, ours) {
		t.Fatal("the superseded link is still pending")
	}
	if m.State().Head() != theirs.Hash() {
		t.Fatal("the relay's link at that seq was not applied")
	}
	s, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, addBody(t, newSigner(t), "gamma"), t0)
	})
	if err != nil || s.Seq() != 3 {
		t.Fatalf("the next append: %v", err)
	}
	for _, p := range r.postedLinks()[1:] {
		if p.Hash() == ours.Hash() {
			t.Fatal("the superseded link was resent")
		}
	}
	noStops(t, m)
}

func TestJudgeAheadSyncs(t *testing.T) {
	w := newWorld(t)
	m, r, _ := w.setup(2, w.links)
	l := w.next(w.b, addBody(t, newSigner(t), "gamma"), t0)
	r.add(l)
	if v := m.Judge(1, w.links[1].Hash(), w.b.ID()); v != Pass {
		t.Fatalf("equal head: %v", v)
	}
	if v := m.Judge(2, l.Hash(), w.b.ID()); v != NeedSync {
		t.Fatalf("ahead: %v, want NeedSync", v)
	}
	mustSync(t, m)
	if v := m.Judge(2, l.Hash(), w.b.ID()); v != Pass {
		t.Fatalf("after sync: %v, want Pass", v)
	}
	noStops(t, m)
}

func TestJudgeUnresolvedClaimStops(t *testing.T) {
	w := newWorld(t)
	m, _, _ := w.setup(2, w.links)
	head := chain.Hash{1}
	if v := m.Judge(5, head, w.b.ID()); v != NeedSync {
		t.Fatalf("ahead: %v", v)
	}
	if m.Stops().Any() {
		t.Fatal("stopped before syncing")
	}
	mustSync(t, m)
	if v := m.Judge(5, head, w.b.ID()); v != Stop {
		t.Fatalf("still ahead after sync: %v, want Stop", v)
	}
	s := m.Stops()
	if _, ok := s.Claims[w.b.ID()]; !ok || !s.Any() || s.Fork {
		t.Fatalf("stops %+v, want a claim by b", s)
	}

	w2 := newWorld(t)
	m2, _, _ := w2.setup(2, w2.links)
	if v := m2.Judge(1, head, w2.b.ID()); v != Stop {
		t.Fatalf("fork claim: %v, want Stop", v)
	}
	if s := m2.Stops(); s.Claims[w2.b.ID()] == "" || s.Fork {
		t.Fatalf("fork claim stops %+v, want a claim and no Fork", s)
	}
}

func TestClaimsKeyedByDevice(t *testing.T) {
	w := newWorld(t)
	c := newSigner(t)
	w.next(w.a, addBody(t, c, "gamma"), t0)
	m, r, _ := w.setup(3, w.links)

	ahead := w.next(w.b, addBody(t, newSigner(t), "delta"), t0) // seq 3, not yet on the relay
	for _, d := range []devicekey.ID{w.b.ID(), c.ID()} {
		m.Judge(3, ahead.Hash(), d)
	}
	mustSync(t, m)
	m.Judge(3, ahead.Hash(), w.b.ID())
	if v := m.Judge(1, chain.Hash{9}, c.ID()); v != Stop {
		t.Fatalf("c's fork claim: %v", v)
	}
	if s := m.Stops(); len(s.Claims) != 2 {
		t.Fatalf("claims %+v, want b and c", s.Claims)
	}

	// The relay serves b's head and a revoke of c: both claims clear, each
	// for its own reason.
	r.add(ahead)
	mustSync(t, m)
	if s := m.Stops(); len(s.Claims) != 1 || s.Claims[c.ID()] == "" {
		t.Fatalf("claims %+v, want only c's", s.Claims)
	}
	r.add(w.next(w.b, revokeBody(c.ID()), t0))
	mustSync(t, m)
	noStops(t, m)
}

func TestClaimDoesNotClearSelfStop(t *testing.T) {
	w := newWorld(t)
	m, r, _ := w.setup(2, w.links)
	r.add(w.next(w.a, addBody(t, newSigner(t), "rogue"), t0))
	mustSync(t, m)
	if v := m.Judge(9, chain.Hash{1}, w.b.ID()); v != NeedSync {
		t.Fatalf("ahead: %v", v)
	}
	mustSync(t, m)
	if v := m.Judge(9, chain.Hash{1}, w.b.ID()); v != Stop {
		t.Fatalf("claim: %v", v)
	}
	r.add(w.next(w.a, revokeBody(w.b.ID()), t0)) // b revoked: its claim clears
	mustSync(t, m)
	s := m.Stops()
	if len(s.Claims) != 0 || !s.Self || !s.Any() {
		t.Fatalf("stops %+v, want Self alone", s)
	}
}

func TestFutureLinkWaitsWithoutStop(t *testing.T) {
	w := newWorld(t)
	m, r, _ := w.setup(2, w.links)
	ok := w.next(w.b, addBody(t, newSigner(t), "gamma"), t0)
	late := w.next(w.b, addBody(t, newSigner(t), "delta"), t0.Add(10*time.Minute))
	r.add(ok, late)
	mustSync(t, m)
	if m.State().Head() != ok.Hash() {
		t.Fatal("the links before the future one were not applied")
	}
	noStops(t, m)
	w.now = t0.Add(6 * time.Minute)
	mustSync(t, m)
	if m.State().Head() != late.Hash() {
		t.Fatal("the held-back link was not applied once its time came")
	}
	noStops(t, m)
}

func TestHeldBackLinkClaimWaits(t *testing.T) {
	w := newWorld(t)
	m, r, _ := w.setup(2, w.links)
	late := w.next(w.b, addBody(t, newSigner(t), "gamma"), t0.Add(10*time.Minute))
	r.add(late)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != NeedSync {
		t.Fatalf("ahead: %v", v)
	}
	mustSync(t, m)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != Wait {
		t.Fatalf("claim covered by a held-back link: %v, want Wait", v)
	}
	noStops(t, m)
	w.now = t0.Add(6 * time.Minute)
	mustSync(t, m)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != Pass {
		t.Fatalf("after the link applied: %v", v)
	}
	noStops(t, m)
}

func TestEnrollLinkWarns(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	key := newSigner(t)
	r.add(w.next(w.b, chain.Body{Type: chain.TypeEnroll, Enroll: &chain.Enrollment{
		Key: key.PublicKey(), ExpiresAt: t0.Add(24 * time.Hour), MaxDevices: 1,
	}}, t0))
	mustSync(t, m)
	ws, err := st.Warnings(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 1 || ws[0].Kind != warnEnrollLink || ws[0].Subject != w.b.ID().String() {
		t.Fatalf("warnings %+v, want one enroll warning naming b", ws)
	}
	noStops(t, m)
}

func TestOwnKeyLinkNotRecordedAlarms(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	r.add(w.next(w.a, addBody(t, newSigner(t), "rogue"), t0))
	mustSync(t, m)
	s := m.Stops()
	if !s.Self || s.Fork || len(s.Claims) != 0 {
		t.Fatalf("stops %+v, want Self", s)
	}
	if !w.reopen(st, r).Stops().Self {
		t.Fatal("the self stop did not survive a restart")
	}
}

func TestRevokeAllowedWhileStopped(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	r.add(w.next(w.a, addBody(t, newSigner(t), "rogue"), t0))
	mustSync(t, m)
	if !m.Stops().Self {
		t.Fatal("no stop")
	}
	_, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, addBody(t, newSigner(t), "gamma"), t0)
	})
	if !errors.Is(err, ErrStopped) {
		t.Fatalf("add while stopped: %v, want ErrStopped", err)
	}
	if _, _, ok, _ := st.PendingOwnLink(); ok || len(r.postedLinks()) != 0 {
		t.Fatal("a refused link was recorded or posted")
	}
	s, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, revokeBody(w.b.ID()), t0)
	})
	if err != nil {
		t.Fatalf("revoke while stopped: %v", err)
	}
	if _, active := s.Device(w.b.ID()); active {
		t.Fatal("the revoke was not applied")
	}
}

func TestHeldBackWaitBounded(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	late := w.build(w.b, addBody(t, newSigner(t), "gamma"), t0.Add(3*time.Hour))
	r.add(late)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != NeedSync {
		t.Fatalf("ahead: %v", v)
	}
	mustSync(t, m)
	w.now = t0.Add(59 * time.Minute)
	mustSync(t, m)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != Wait {
		t.Fatalf("within the hour: %v, want Wait", v)
	}
	if ws, _ := st.Warnings(10); len(ws) != 0 {
		t.Fatalf("warned within the hour: %+v", ws)
	}
	w.now = t0.Add(61 * time.Minute)
	mustSync(t, m)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != Stop {
		t.Fatalf("held over an hour: %v, want Stop", v)
	}
	if s := m.Stops(); s.Claims[w.b.ID()] == "" {
		t.Fatalf("stops %+v, want a claim by b", s)
	}
	ws, err := st.Warnings(10)
	if err != nil || len(ws) != 1 || ws[0].Kind != warnHeldLink || ws[0].Subject != "2" ||
		!strings.Contains(ws[0].Detail, t0.Format(time.RFC3339)) {
		t.Fatalf("warnings %+v %v, want one naming the seq and when the hold began", ws, err)
	}
	// The payload is not verified, so nothing read from it is shown.
	if d := ws[0].Detail; strings.Contains(d, w.b.ID().String()) || strings.Contains(d, t0.Add(3*time.Hour).Format(time.RFC3339)) {
		t.Fatalf("warning names the signer or the link's time: %q", d)
	}
}

// refuse appends one link of a that the relay refuses with mode.
func refuse(t *testing.T, w *world, m *ChainMgr, r *fakeChainRelay, mode appendMode) chain.Link {
	t.Helper()
	r.modes = []appendMode{mode}
	var l chain.Link
	_, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		var err error
		l, err = chain.Append(s, w.a, addBody(t, newSigner(t), "gamma"), t0)
		return l, err
	})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v, want ErrRefused", err)
	}
	return l
}

func TestRefusedLinkBlocksUntilOtherLinkServed(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	refused := refuse(t, w, m, r, appendBadRequest)
	if ErrRefused.Error() != "the relay refused this change; this device cannot change the device list until another device does" {
		t.Fatalf("text %q", ErrRefused.Error())
	}
	built := false
	build := func(s *chain.State) (chain.Link, error) {
		built = true
		return chain.Append(s, w.a, revokeBody(w.b.ID()), t0)
	}
	r.modes = []appendMode{appendBadRequest}
	if _, err := m.Append(context.Background(), build); !errors.Is(err, ErrRefused) || built {
		t.Fatalf("append after a refusal: %v, built %v; want ErrRefused without building", err, built)
	}

	r.add(w.build(w.b, addBody(t, newSigner(t), "delta"), t0))
	s, err := m.Append(context.Background(), build)
	if err != nil || !built || s.Seq() != 3 {
		t.Fatalf("append after another link took the seq: %v", err)
	}
	if _, _, ok, _ := st.RefusedOwnLink(); ok {
		t.Fatal("the refused link was not superseded")
	}
	p := r.postedLinks()
	for _, l := range p[:len(p)-1] {
		if l.Hash() != refused.Hash() {
			t.Fatal("a link other than the refused one was posted before it was superseded")
		}
	}
	if len(p) != 4 || p[len(p)-1].Hash() == refused.Hash() {
		t.Fatalf("posted %d links, want the refused one three times and then the new one", len(p))
	}
	noStops(t, m)
}

func TestRefusedLinkLaterServedAccepted(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	refused := refuse(t, w, m, r, appendRefusedStored)
	mustSync(t, m)
	if m.State().Head() != refused.Hash() {
		t.Fatal("the served link was not applied")
	}
	if _, _, ok, _ := st.RefusedOwnLink(); ok {
		t.Fatal("the served link is still refused")
	}
	ws, err := st.Warnings(10)
	if err != nil || len(ws) != 1 || ws[0].Kind != warnRefusedAccepted {
		t.Fatalf("warnings %+v %v", ws, err)
	}
	noStops(t, m)
	if _, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, revokeBody(w.b.ID()), t0)
	}); err != nil {
		t.Fatalf("append after the misreported refusal: %v", err)
	}
}

func TestRefusedNeverResignsSameSeq(t *testing.T) {
	for _, mode := range []appendMode{appendBadRequest, appendLimit} {
		w := newWorld(t)
		m, r, st := w.setup(2, w.links)
		refused := refuse(t, w, m, r, mode)
		r.modes = slices.Repeat([]appendMode{mode}, 6)
		for range 3 {
			_, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
				t.Fatal("built a link while the refused one holds its seq")
				return chain.Link{}, nil
			})
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("mode %d: %v", mode, err)
			}
			if _, err := m.Append(context.Background(), nil); !errors.Is(err, ErrRefused) {
				t.Fatalf("mode %d, nil build: %v", mode, err)
			}
		}
		for _, l := range r.postedLinks() {
			if l.Hash() != refused.Hash() {
				t.Fatalf("mode %d: a link other than the refused one was posted", mode)
			}
		}
		if err := st.RecordOwnLink(2, w.build(w.a, revokeBody(w.b.ID()), t0)); err == nil {
			t.Fatal("the store took a second link at the refused seq")
		}
		if own, _ := st.IsOwnLink(refused.Hash()); !own {
			t.Fatal("the refused link no longer counts as own")
		}
	}
}

func TestRefusedLinkResentIdentical(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	refused := refuse(t, w, m, r, appendBadRequest)
	s, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, revokeBody(w.b.ID()), t0)
	})
	if err != nil || s.Seq() != 3 {
		t.Fatalf("append after the resent link was accepted: %v", err)
	}
	p := r.postedLinks()
	if len(p) != 3 {
		t.Fatalf("posted %d links", len(p))
	}
	first, _ := json.Marshal(p[0])
	again, _ := json.Marshal(p[1])
	if !bytes.Equal(first, again) || p[0].Hash() != refused.Hash() {
		t.Fatal("the refused link was not resent byte for byte")
	}
	if h, _ := m.State().HashAt(2); h != refused.Hash() {
		t.Fatal("the resent link is not at its seq")
	}
	if pending := ownStatus(t, st, refused); pending {
		t.Fatal("the resent link is still pending")
	}
	if ws, _ := st.Warnings(10); len(ws) != 0 {
		t.Fatalf("warnings %+v", ws)
	}

	// The maintenance run resends it too.
	refused = refuse(t, w, m, r, appendBadRequest)
	if err := m.ResendRefused(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h, _ := m.State().HashAt(4); h != refused.Hash() {
		t.Fatal("the maintenance resend did not land")
	}
	if _, _, ok, _ := st.RefusedOwnLink(); ok {
		t.Fatal("still refused after the maintenance resend")
	}
}

func TestHeldBackTimerNotResetByNewContent(t *testing.T) {
	w := newWorld(t)
	m, r, _ := w.setup(2, w.links)
	late := w.build(w.b, addBody(t, newSigner(t), "gamma"), t0.Add(3*time.Hour))
	r.add(late)
	m.Judge(2, late.Hash(), w.b.ID())
	mustSync(t, m)
	w.now = t0.Add(59 * time.Minute)
	r.set(append(slices.Clone(w.links), w.build(w.b, addBody(t, newSigner(t), "delta"), t0.Add(3*time.Hour))))
	mustSync(t, m)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != Wait {
		t.Fatalf("within the hour: %v, want Wait", v)
	}
	w.now = t0.Add(61 * time.Minute)
	mustSync(t, m)
	if v := m.Judge(2, late.Hash(), w.b.ID()); v != Stop {
		t.Fatalf("an hour after the seq was first held: %v, want Stop", v)
	}
}

func TestHeldBackTimerSurvivesRestart(t *testing.T) {
	w := newWorld(t)
	m, r, st := w.setup(2, w.links)
	late := w.build(w.b, addBody(t, newSigner(t), "gamma"), t0.Add(3*time.Hour))
	r.add(late)
	mustSync(t, m)
	w.now = t0.Add(61 * time.Minute)
	m2 := w.reopen(st, r)
	if v := m2.Judge(2, late.Hash(), w.b.ID()); v != NeedSync {
		t.Fatalf("ahead: %v", v)
	}
	mustSync(t, m2)
	if v := m2.Judge(2, late.Hash(), w.b.ID()); v != Stop {
		t.Fatalf("after a restart past the hour: %v, want Stop", v)
	}
}
