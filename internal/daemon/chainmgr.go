// Package daemon is the per-machine falar daemon.
package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

var (
	// ErrNoPin means the device has no verified chain yet.
	ErrNoPin = errors.New("daemon: no pinned chain")
	// ErrPending means an own link is recorded but not known to be in the
	// relay's chain. It stays recorded and is resent byte for byte by the
	// next Append; no other link is built until it is settled.
	ErrPending = errors.New("daemon: own link not yet accepted")
	// ErrConflict means the relay's chain holds another link at the seq of
	// the link this call built. That link is superseded; a new Append
	// builds on the relay's chain.
	ErrConflict = errors.New("daemon: the relay's chain holds another link at this seq")
	// ErrRefused means the relay definitively refused an own link. The link
	// keeps its seq and is resent byte for byte by every Append: no other
	// link is built until the relay accepts it or its chain holds a link at
	// that seq.
	ErrRefused = errors.New("the relay refused this change; this device cannot change the device list until another device does")
	// ErrRotateRefused is ErrRefused for a rotate link.
	ErrRotateRefused error = rotateRefused{}
	// ErrStopped means a stop state allows only revoke links.
	ErrStopped = errors.New("daemon: chain stopped, only revokes may be appended")

	// errRelayChainCut means relayChain did not read the relay's whole
	// chain: it is over the caps, or the last full read is too recent.
	errRelayChainCut = errors.New("daemon: the relay's chain was not read in full")

	errClockBehind = errors.New("the stored device chain has a link timed after this machine's clock; correct the clock, then start falar again")
)

const (
	metaStops           = "chain_stops"
	metaClaims          = "chain_claims"
	metaHeld            = "chain_held"
	warnEnrollLink      = "enroll_link"
	warnRefusedAccepted = "refused_link_accepted"
	warnHeldLink        = "held_link"

	// maxHeldBack bounds how long a link held back for its future time
	// keeps claims at or above it waiting instead of stopping.
	maxHeldBack = time.Hour

	// relayChainEvery and relayChainPages bound the full chain reads a relay
	// serving a mismatching chain can cause (docs/protocol.md section 10.4).
	relayChainEvery = 10 * time.Minute
	relayChainPages = 64
)

// Client-side reasons for the stop states; nothing the relay sends is shown.
const (
	reasonNoLink     = "the relay serves no link at the pinned position"
	reasonMismatch   = "the relay serves a chain that conflicts with the pinned head, without proof of a fork"
	reasonBadLink    = "the relay served a link that does not verify"
	reasonClaimAhead = "advertised a chain head the relay does not serve"
	reasonClaimFork  = "advertised a chain head that conflicts with the verified chain"
)

type rotateRefused struct{}

func (rotateRefused) Error() string {
	return "the relay refused this device's key rotation; this device cannot change the device list, revokes included, " +
		"until the relay accepts the rotation or another device changes the list"
}

func (rotateRefused) Is(target error) bool { return target == ErrRefused }

// refusedErr is the error for the refused own link l.
func refusedErr(l chain.Link) error {
	if b, err := l.Body(); err == nil && b.Type == chain.TypeRotate {
		return ErrRotateRefused
	}
	return ErrRefused
}

// chainRelay is the part of the relay client the chain manager uses.
type chainRelay interface {
	Chain(ctx context.Context, from uint64) (api.ChainPage, error)
	Append(ctx context.Context, l chain.Link, seq uint64) (api.Appended, error)
}

// Verdict is what to do with an envelope given its chain position claim.
type Verdict int

const (
	// Pass: the claim equals the verified chain.
	Pass Verdict = iota
	// NeedSync: the claim is ahead or conflicts; sync, then judge again.
	NeedSync
	// Wait: the claim is ahead only by a link held back for its future
	// time, for less than maxHeldBack so far. Leave the envelope unconsumed
	// and judge it after a later sync.
	Wait
	// Stop: the claim cannot be verified; a stop state is set.
	Stop
)

// Stops are the states in which no incoming message reaches an agent and
// only revoke links are appended (docs/protocol.md section 10.4).
type Stops struct {
	// Genesis: the relay serves another genesis, shown as an account reset.
	Genesis bool `json:"genesis"`
	// Fork: a fork is proven over links the relay served.
	Fork bool `json:"fork"`
	// Self: a link signed by this device's key is not in its own record.
	Self bool `json:"self"`
	// Claims names each device whose advertised head cannot be verified.
	Claims map[devicekey.ID]string `json:"claims,omitempty"`
	// Relay is set while the relay serves a chain that conflicts with the
	// pin without proof.
	Relay string `json:"relay,omitempty"`
}

func (s Stops) Any() bool {
	return s.Genesis || s.Fork || s.Self || len(s.Claims) > 0 || s.Relay != ""
}

// persistedStops are the stop states other than claims. Claims are kept
// under their own key, written under ChainMgr.mu, since Judge sets them
// outside a sync.
type persistedStops struct {
	Genesis bool   `json:"genesis"`
	Fork    bool   `json:"fork"`
	Self    bool   `json:"self"`
	Relay   string `json:"relay"`
}

type claim struct {
	seq    uint64
	head   chain.Hash
	reason string
}

// persistedClaim is a claim as kept across restarts: a relay that stops
// serving the envelope behind a claim must not clear it by a restart.
type persistedClaim struct {
	Device devicekey.ID `json:"device"`
	Seq    uint64       `json:"seq"`
	Head   chain.Hash   `json:"head"`
	Reason string       `json:"reason"`
}

// heldLink is the seq of the first link a sync held back for its future
// time, kept across restarts.
type heldLink struct {
	Seq   uint64    `json:"seq"`   // 0 when none
	Since time.Time `json:"since"` // when this seq was first held back
}

type aheadAsk struct {
	seq  uint64
	head chain.Hash
	gen  uint64 // syncs completed when the claim was first judged
}

// relayRead is a full read of the relay's chain, keyed by the head the
// relay reported for it.
type relayRead struct {
	seq   uint64
	head  chain.Hash
	links []chain.Link
	cut   bool
}

// ChainMgr keeps the device's verified chain, syncs it from the relay,
// appends this device's links and judges the chain positions envelopes
// claim.
type ChainMgr struct {
	store *store.Store
	relay chainRelay
	self  devicekey.ID
	now   func() time.Time
	// beforeResend runs before a recorded own link is sent again; a rotate
	// needs its key uploaded again, since the relay deletes unnamed keys.
	beforeResend func(context.Context, chain.Link) error
	// onAccepted runs after a commit that marked an own link accepted.
	onAccepted func()

	// prove is chain.ProveFork, replaced in tests.
	prove func(local, branch []chain.Link, now time.Time) (uint64, error)

	op       sync.Mutex // serialises Sync and Append
	readAt   time.Time  // the last full read of the relay's chain; guarded by op
	lastRead *relayRead // guarded by op
	failedAt time.Time  // the last fork proof attempt that failed; guarded by op

	mu       sync.Mutex // guards everything below
	state    *chain.State
	stops    persistedStops
	claims   map[devicekey.ID]claim
	asked    map[devicekey.ID]aheadAsk
	heldBack heldLink
	gen      uint64 // completed syncs
}

// NewChainMgr loads the stored chain, verifies it against the stored pin and
// restores the stop states.
func NewChainMgr(st *store.Store, r chainRelay, self devicekey.ID) (*ChainMgr, error) {
	return newChainMgr(st, r, self, time.Now)
}

func newChainMgr(st *store.Store, r chainRelay, self devicekey.ID, now func() time.Time) (*ChainMgr, error) {
	pin, ok, err := st.Pin()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoPin
	}
	links, err := st.Links()
	if err != nil {
		return nil, err
	}
	state, err := chain.Verify(links, pin, now())
	if errors.Is(err, chain.ErrFutureLink) {
		return nil, errClockBehind
	}
	if err != nil {
		return nil, fmt.Errorf("daemon: stored chain: %w", err)
	}
	if state.Seq() != pin.Seq || state.Head() != pin.Head {
		return nil, errors.New("daemon: stored chain does not end at the pin")
	}
	m := &ChainMgr{
		store: st, relay: r, self: self, now: now, state: state, prove: chain.ProveFork,
		claims: map[devicekey.ID]claim{}, asked: map[devicekey.ID]aheadAsk{},
	}
	if err := loadMetaJSON(st, metaStops, "stop states", &m.stops); err != nil {
		return nil, err
	}
	if err := loadMetaJSON(st, metaHeld, "held-back link", &m.heldBack); err != nil {
		return nil, err
	}
	var claims []persistedClaim
	if err := loadMetaJSON(st, metaClaims, "claim stops", &claims); err != nil {
		return nil, err
	}
	for _, c := range claims {
		m.claims[c.Device] = claim{seq: c.Seq, head: c.Head, reason: c.Reason}
	}
	return m, nil
}

// saveClaimsLocked stores the claims. Callers hold m.mu.
func (m *ChainMgr) saveClaimsLocked() error {
	if len(m.claims) == 0 {
		return m.store.DeleteMeta(metaClaims)
	}
	list := make([]persistedClaim, 0, len(m.claims))
	for id, c := range m.claims {
		list = append(list, persistedClaim{Device: id, Seq: c.seq, Head: c.head, Reason: c.reason})
	}
	slices.SortFunc(list, func(a, b persistedClaim) int { return bytes.Compare(a.Device[:], b.Device[:]) })
	return saveMetaJSON(m.store, metaClaims, list)
}

// setClaimLocked records a claim stop. Callers hold m.mu. A failed write
// leaves the claim in memory; every commit writes the claims again.
func (m *ChainMgr) setClaimLocked(from devicekey.ID, c claim) {
	m.claims[from] = c
	_ = m.saveClaimsLocked()
}

// State returns a copy of the verified chain state.
func (m *ChainMgr) State() *chain.State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.Clone()
}

// Head is the hash of the newest link of the verified chain.
func (m *ChainMgr) Head() chain.Hash {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.Head()
}

// Stops returns the current stop states.
func (m *ChainMgr) Stops() Stops {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopsLocked()
}

func (m *ChainMgr) stopsLocked() Stops {
	s := Stops{Genesis: m.stops.Genesis, Fork: m.stops.Fork, Self: m.stops.Self, Relay: m.stops.Relay}
	if len(m.claims) > 0 {
		s.Claims = make(map[devicekey.ID]string, len(m.claims))
		for id, c := range m.claims {
			s.Claims[id] = c.reason
		}
	}
	return s
}

func (m *ChainMgr) saveHeld(h heldLink) error {
	m.mu.Lock()
	same := m.heldBack.Seq == h.Seq && m.heldBack.Since.Equal(h.Since)
	m.mu.Unlock()
	switch {
	case same:
		return nil
	case h.Seq == 0:
		return m.store.DeleteMeta(metaHeld)
	}
	return saveMetaJSON(m.store, metaHeld, h)
}

// Judge relates the chain position (seq, head) an envelope from device from
// claims to the verified chain. Callers judge only envelopes whose
// signature verified, so a claim always names the device that made it.
func (m *ChainMgr) Judge(seq uint64, head chain.Hash, from devicekey.ID) Verdict {
	m.mu.Lock()
	defer m.mu.Unlock()
	rel := m.state.CheckHead(seq, head)
	if rel == chain.HeadEqual {
		delete(m.asked, from)
		return Pass
	}
	// A Fork claim, like an Ahead one, waits for a sync, which proves the
	// fork when the relay serves the claimed branch.
	a, asked := m.asked[from]
	same := asked && a.seq == seq && a.head == head
	if same && a.gen < m.gen {
		reason := reasonClaimFork
		if rel == chain.HeadAhead {
			if h := m.heldBack; h.Seq != 0 && seq >= h.Seq && m.now().Sub(h.Since) < maxHeldBack {
				return Wait
			}
			reason = reasonClaimAhead
		}
		delete(m.asked, from)
		m.setClaimLocked(from, claim{seq: seq, head: head, reason: reason})
		return Stop
	}
	if !same {
		m.asked[from] = aheadAsk{seq: seq, head: head, gen: m.gen}
	}
	return NeedSync
}

// Sync fetches the relay's chain from the pinned seq, the pinned link
// included, and applies the links after it. A stop state it enters is not
// an error; errors are failures to reach the relay or the store.
func (m *ChainMgr) Sync(ctx context.Context) error {
	m.op.Lock()
	defer m.op.Unlock()
	return m.sync(ctx)
}

func (m *ChainMgr) sync(ctx context.Context) error {
	now := m.now()
	st := m.State()
	m.mu.Lock()
	stops := m.stops
	m.mu.Unlock()

	page, err := m.relay.Chain(ctx, st.Seq())
	if err != nil {
		return err
	}
	if pinned, _ := st.HashAt(st.Seq()); len(page.Links) == 0 || page.Links[0].Hash() != pinned {
		return m.mismatch(ctx, st, page.Links, stops, now)
	}
	stops.Genesis, stops.Relay = false, ""

	var added []chain.Link
	var heldBack heldLink
	var fetchErr error
	links := page.Links[1:]
pages:
	for {
		for _, l := range links {
			err := st.Apply(l, now)
			if errors.Is(err, chain.ErrFutureLink) {
				if heldBack, err = m.holdBack(st.Seq()+1, now); err != nil {
					return err
				}
				break pages
			}
			if err != nil {
				stops.Relay = reasonBadLink
				break pages
			}
			added = append(added, l)
			if err := m.inspect(l, &stops, now); err != nil {
				return err
			}
		}
		if !page.More {
			break
		}
		if page, fetchErr = m.relay.Chain(ctx, st.Seq()+1); fetchErr != nil {
			break
		}
		if len(page.Links) == 0 {
			fetchErr = errors.New("daemon: the relay announced more links and served none")
			break
		}
		links = page.Links
	}
	if err := m.commit(st, added, stops, heldBack, fetchErr == nil); err != nil {
		return err
	}
	return fetchErr
}

// mismatch handles a relay whose link at the pinned seq differs from the
// pin or is missing. The served chain is never followed.
func (m *ChainMgr) mismatch(ctx context.Context, st *chain.State, served []chain.Link, stops persistedStops, now time.Time) error {
	switch {
	case st.Seq() == 0 && len(served) > 0:
		stops.Genesis = true
	case st.Seq() == 0:
		stops.Relay = reasonNoLink
	case stops.Fork:
		// A proven fork stands until the device pairs again, so nothing
		// more is read from a relay that keeps mismatching.
	default:
		relayLinks, err := m.relayChain(ctx)
		cut := errors.Is(err, errRelayChainCut)
		if err != nil && !cut {
			return err
		}
		switch {
		case len(relayLinks) > 0 && relayLinks[0].Hash() != st.Genesis():
			stops.Genesis = true
		case len(served) == 0:
			stops.Relay = reasonNoLink
		default:
			proven, err := m.tryProof(relayLinks, cut, served, now)
			if err != nil {
				return err
			}
			if proven {
				stops.Fork, m.lastRead = true, nil
			} else {
				stops.Relay = reasonMismatch
			}
		}
	}
	m.mu.Lock()
	held := m.heldBack
	m.mu.Unlock()
	return m.commit(st, nil, stops, held, true)
}

// tryProof runs proveFork unless an attempt failed within relayChainEvery,
// whatever its inputs, so a relay serving a changed mismatch on every sync
// does not have the whole local chain verified each time. A failure can
// depend on the time, such as a link timed ahead, so it is tried again
// after relayChainEvery. Callers hold m.op.
func (m *ChainMgr) tryProof(relayLinks []chain.Link, cut bool, served []chain.Link, now time.Time) (bool, error) {
	if !m.failedAt.IsZero() && now.Sub(m.failedAt) < relayChainEvery {
		return false, nil
	}
	proven, err := m.proveFork(relayLinks, cut, served, now)
	if err != nil || proven {
		return proven, err
	}
	m.failedAt = now
	return false, nil
}

// proveFork tries a fork proof (docs/protocol.md section 5.8) with the
// relay's links from the first seq k >= 1 where they differ from the local
// chain, and, when that fails or the relay's chain was cut, with the links
// served from the pinned seq, which prove a fork at that seq alone.
func (m *ChainMgr) proveFork(relayLinks []chain.Link, cut bool, served []chain.Link, now time.Time) (bool, error) {
	local, err := m.store.Links()
	if err != nil {
		return false, err
	}
	for k := 1; !cut && k < min(len(local), len(relayLinks)); k++ {
		if relayLinks[k].Hash() != local[k].Hash() {
			if _, err := m.prove(local, relayLinks[k:], now); err == nil {
				return true, nil
			}
			break
		}
	}
	_, err = m.prove(local, served, now)
	return err == nil, nil
}

// relayChain reads the relay's chain from seq 0 for a fork proof. The
// first page is read on every call. The rest is read only when the relay
// reports another head than at the last full read and that read is
// relayChainEvery old, and only within chain.MaxLinks, chain.MaxChainBytes
// and relayChainPages. When the chain is not read in full it returns the
// first page with errRelayChainCut. Callers hold m.op.
func (m *ChainMgr) relayChain(ctx context.Context) ([]chain.Link, error) {
	page, err := m.relay.Chain(ctx, 0)
	if err != nil {
		return nil, err
	}
	first := page.Links
	if page.More {
		if r := m.lastRead; r != nil && r.seq == page.Seq && r.head == page.Head {
			if r.cut {
				return first, errRelayChainCut
			}
			return r.links, nil
		}
		now := m.now()
		if now.Sub(m.readAt) < relayChainEvery {
			return first, errRelayChainCut
		}
		m.readAt = now
	}
	read := &relayRead{seq: page.Seq, head: page.Head}
	links, size := page.Links, 0
	for pages := 1; ; pages++ {
		for _, l := range page.Links {
			size += len(l.Payload) + len(l.Sig) + len(l.CoSig)
		}
		if len(links) > chain.MaxLinks || size > chain.MaxChainBytes ||
			page.More && (pages == relayChainPages || len(page.Links) == 0) {
			read.cut = true
			break
		}
		if !page.More {
			break
		}
		if page, err = m.relay.Chain(ctx, uint64(len(links))); err != nil {
			return nil, err
		}
		links = append(links, page.Links...)
	}
	m.lastRead = read
	if read.cut {
		return first, errRelayChainCut
	}
	read.links = links
	return links, nil
}

// holdBack records seq as held back for its time. The timer is keyed by
// seq alone: the held link's signature is not checked yet, so new content
// at the same seq must not restart it. A seq held back for maxHeldBack or
// longer adds a warning that names only the seq and when the hold began.
func (m *ChainMgr) holdBack(seq uint64, now time.Time) (heldLink, error) {
	h := heldLink{Seq: seq, Since: now.UTC().Truncate(time.Second)}
	m.mu.Lock()
	if prev := m.heldBack; prev.Seq == seq {
		h.Since = prev.Since
	}
	m.mu.Unlock()
	if now.Sub(h.Since) < maxHeldBack {
		return h, nil
	}
	detail := fmt.Sprintf("the link at seq %d has been held back for its future time since %s", seq, h.Since.Format(time.RFC3339))
	return h, m.store.AddWarning(warnHeldLink, strconv.FormatUint(seq, 10), detail, now)
}

// inspect runs the checks on a link applied from the relay: the self-check
// (docs/protocol.md section 10.3) and the enroll warning (section 10.9).
func (m *ChainMgr) inspect(l chain.Link, stops *persistedStops, now time.Time) error {
	b, err := l.Body()
	if err != nil {
		return err
	}
	if b.Signer == m.self {
		own, err := m.store.IsOwnLink(l.Hash())
		if err != nil {
			return err
		}
		if !own {
			stops.Self = true
		}
	}
	if b.Type == chain.TypeEnroll {
		detail := fmt.Sprintf("enroll link at seq %d signed by %s", b.Seq, b.Signer)
		if err := m.store.AddWarning(warnEnrollLink, b.Signer.String(), detail, now); err != nil {
			return err
		}
	}
	return nil
}

// commit stores the outcome of a sync or an own append: own link status
// and stop states first, so a crash before the links are stored only
// repeats the sync, then the new links with the moved pin.
func (m *ChainMgr) commit(st *chain.State, added []chain.Link, stops persistedStops, heldBack heldLink, synced bool) error {
	accepted, err := m.settleOwn(st, m.now())
	if err != nil {
		return err
	}
	if err := saveMetaJSON(m.store, metaStops, stops); err != nil {
		return err
	}
	if err := m.saveHeld(heldBack); err != nil {
		return err
	}
	if err := m.notePeerLinks(st, added); err != nil {
		return err
	}
	if len(added) > 0 {
		pin := chain.Pin{Genesis: st.Genesis(), Seq: st.Seq(), Head: st.Head()}
		if err := m.store.AppendLinks(st.Seq()+1-uint64(len(added)), added, pin); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.state, m.stops, m.heldBack = st, stops, heldBack
	if synced {
		m.gen++
	}
	for id, c := range m.claims {
		_, active := st.MessageSender(id)
		if !active || st.CheckHead(c.seq, c.head) == chain.HeadEqual {
			delete(m.claims, id)
		}
	}
	err = m.saveClaimsLocked()
	m.mu.Unlock()
	if accepted && m.onAccepted != nil {
		m.onAccepted()
	}
	return err
}

// notePeerLinks starts the silent-peer clock for each added link that an
// active device entry other than this device signed.
func (m *ChainMgr) notePeerLinks(st *chain.State, added []chain.Link) error {
	for _, l := range added {
		b, err := l.Body()
		if err != nil {
			return err
		}
		if e, ok := st.Device(b.Signer); !ok || e.Kind != chain.KindDevice || b.Signer == m.self {
			continue
		}
		if err := m.store.NotePeerLink(b.Signer, b.Seq); err != nil {
			return err
		}
	}
	return nil
}

// settleOwn marks the pending or refused own link accepted when st holds
// it, and superseded when st holds another link at its seq. A refused link
// the chain holds was this device's only link at that seq, so it is
// accepted, with a warning that the relay misreported the refusal. It
// reports whether it accepted a link.
func (m *ChainMgr) settleOwn(st *chain.State, now time.Time) (bool, error) {
	pending, err := m.settleOne(st, m.store.PendingOwnLink, false, now)
	if err != nil {
		return false, err
	}
	refused, err := m.settleOne(st, m.store.RefusedOwnLink, true, now)
	return pending || refused, err
}

func (m *ChainMgr) settleOne(st *chain.State, get func() (uint64, chain.Link, bool, error), refused bool, now time.Time) (bool, error) {
	seq, l, ok, err := get()
	if err != nil || !ok {
		return false, err
	}
	h, reached := st.HashAt(seq)
	switch {
	case !reached:
		return false, nil
	case h != l.Hash():
		return false, m.store.SetOwnLinkStatus(l.Hash(), store.OwnSuperseded)
	}
	if err := m.store.AcceptOwnLink(l.Hash()); err != nil {
		return false, err
	}
	if !refused {
		return true, nil
	}
	detail := fmt.Sprintf("the relay refused this device's link at seq %d and then accepted it", seq)
	return true, m.store.AddWarning(warnRefusedAccepted, strconv.FormatUint(seq, 10), detail, now)
}

// Append appends a link of this device. A pending or refused own link is
// resent first, byte for byte; only when none is left does Append sync and
// call build on the synced state. The built link is recorded before it is
// uploaded and applied only after the relay accepted it. While a stop state
// is set only revoke links are accepted from build. A refused own link the
// relay still does not take blocks every Append with ErrRefused until a
// sync settles it. With a nil build, Append only settles a pending or
// refused link and syncs.
func (m *ChainMgr) Append(ctx context.Context, build func(*chain.State) (chain.Link, error)) (*chain.State, error) {
	m.op.Lock()
	defer m.op.Unlock()
	seq, l, pending, err := m.store.PendingOwnLink()
	if err != nil {
		return nil, err
	}
	if pending {
		if err := m.prepareResend(ctx, l); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrPending, err)
		}
		// A superseded earlier link does not stop a new one: the relay's
		// chain is past its seq, so the new link takes a later one.
		if err := m.post(ctx, seq, l); err != nil && (build == nil || !errors.Is(err, ErrConflict)) {
			return nil, err
		}
	}
	if err := m.resendRefused(ctx); err != nil {
		return nil, err
	}
	if err := m.sync(ctx); err != nil {
		return nil, err
	}
	if _, rl, refused, err := m.store.RefusedOwnLink(); err != nil {
		return nil, err
	} else if refused {
		return nil, refusedErr(rl)
	}
	if build == nil {
		return m.State(), nil
	}
	st := m.State()
	l, err = build(st)
	if err != nil {
		return nil, err
	}
	if err := st.Clone().Apply(l, m.now()); err != nil {
		return nil, fmt.Errorf("daemon: built link: %w", err)
	}
	b, err := l.Body()
	if err != nil {
		return nil, err
	}
	if b.Signer != m.self {
		return nil, errors.New("daemon: built link is not signed by this device")
	}
	if m.Stops().Any() && b.Type != chain.TypeRevoke {
		return nil, ErrStopped
	}
	if err := m.store.RecordOwnLink(b.Seq, l); err != nil {
		return nil, err
	}
	if err := m.post(ctx, b.Seq, l); err != nil {
		return nil, err
	}
	return m.State(), nil
}

// ResendRefused sends the refused own link again, byte for byte. It stays
// refused unless the relay accepts it.
func (m *ChainMgr) ResendRefused(ctx context.Context) error {
	m.op.Lock()
	defer m.op.Unlock()
	return m.resendRefused(ctx)
}

// resendRefused resends the refused own link. An acceptance makes it
// pending and settles it as any posted link; any other answer leaves it
// refused, and a sync settles it once the relay's chain holds a link at
// its seq.
func (m *ChainMgr) resendRefused(ctx context.Context) error {
	seq, l, refused, err := m.store.RefusedOwnLink()
	if err != nil || !refused {
		return err
	}
	if m.prepareResend(ctx, l) != nil {
		return nil
	}
	ans, err := m.relay.Append(ctx, l, seq)
	if err != nil {
		return nil
	}
	if err := m.store.SetOwnLinkStatus(l.Hash(), store.OwnPending); err != nil {
		return err
	}
	if err := m.settle(ctx, seq, l, ans, nil); err != nil && !errors.Is(err, ErrPending) && !errors.Is(err, ErrConflict) {
		return err
	}
	return nil
}

func (m *ChainMgr) prepareResend(ctx context.Context, l chain.Link) error {
	if m.beforeResend == nil {
		return nil
	}
	return m.beforeResend(ctx, l)
}

// post uploads the recorded own link l at seq and settles it from the
// answer, or from the relay's chain when the answer is a conflict.
func (m *ChainMgr) post(ctx context.Context, seq uint64, l chain.Link) error {
	ans, err := m.relay.Append(ctx, l, seq)
	return m.settle(ctx, seq, l, ans, err)
}

func (m *ChainMgr) settle(ctx context.Context, seq uint64, l chain.Link, ans api.Appended, err error) error {
	if err == nil && ans.Seq == seq && ans.Head == l.Hash() {
		st := m.State()
		if st.Apply(l, m.now()) == nil {
			m.mu.Lock()
			stops, heldBack := m.stops, m.heldBack
			m.mu.Unlock()
			return m.commit(st, []chain.Link{l}, stops, heldBack, false)
		}
		// Accepted at a position the local state cannot take it: read the
		// chain instead.
	} else if err != nil {
		switch relay.ErrorCode(err) {
		case api.CodeChainConflict:
		case api.CodeBadRequest, api.CodeForbidden, api.CodeLimitReached, api.CodeDevicePaused:
			if err := m.store.SetOwnLinkStatus(l.Hash(), store.OwnRefused); err != nil {
				return err
			}
			return refusedErr(l)
		default:
			return fmt.Errorf("%w: %w", ErrPending, err)
		}
	}
	if err := m.sync(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrPending, err)
	}
	h, reached := m.State().HashAt(seq)
	switch {
	case !reached:
		return fmt.Errorf("%w: the relay's chain has not reached seq %d", ErrPending, seq)
	case h != l.Hash():
		return ErrConflict
	}
	return nil
}
