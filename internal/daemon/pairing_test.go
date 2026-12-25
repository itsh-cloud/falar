package daemon

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/pairing"
)

// approved runs approve for pairing id and confirms the SAS as the joiner.
func approved(t *testing.T, tn *testNet, a *node, jn *pairing.Joiner, id string) {
	t.Helper()
	revealWhenOffered(t, tn, jn, id)
	ap, err := a.d.approve(bg, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := jn.Confirm(ap.SAS); err != nil {
		t.Fatal(err)
	}
}

// sas is the code the approval of pairing id under way at n has shown, or "".
func (n *node) sas(id string) string {
	n.d.mu.Lock()
	defer n.d.mu.Unlock()
	if a := n.d.approvals[id]; a != nil {
		return a.sas
	}
	return ""
}

// yes confirms the approval of pairing id under way at n with its code.
func (n *node) yes(id string) (Approved, error) {
	return n.d.confirm(bg, id, PairingConfirm{SAS: n.sas(id)})
}

func TestConfirmNearExpiryAppendsNothing(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	tn.relay.setExpiry(id, time.Now().Add(20*time.Second))
	approved(t, tn, a, jn, id)
	seq, _ := tn.head()
	_, err := a.yes(id)
	if err == nil || !strings.Contains(err.Error(), "about to end") {
		t.Fatalf("confirm near expiry: %v", err)
	}
	if s, _ := tn.head(); s != seq {
		t.Fatal("an add link was appended")
	}
	if _, ok := a.d.chain.State().Device(j.id); ok {
		t.Fatal("the joiner was added")
	}
	if fs, _ := a.d.failures(); len(fs) != 1 {
		t.Fatalf("%d failures counted", len(fs))
	}
	if st := tn.relay.pairing(id); st.State != api.PairingAborted {
		t.Fatalf("pairing %s, want aborted", st.State)
	}
}

func TestGrantRetriedAfterTransientError(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	first := true
	tn.relay.mu.Lock()
	tn.relay.grantHook = func() *sendAnswer {
		if first {
			first = false
			return &sendAnswer{code: api.CodeUnavailable, retryAfter: 1}
		}
		return nil
	}
	tn.relay.mu.Unlock()
	approved(t, tn, a, jn, id)
	done, err := a.yes(id)
	if err != nil || done.DeviceID != j.id {
		t.Fatalf("confirm %+v %v", done, err)
	}
	tn.relay.mu.Lock()
	grants := tn.relay.grants
	tn.relay.mu.Unlock()
	if st := tn.relay.pairing(id); st.State != api.PairingGranted || grants != 2 {
		t.Fatalf("pairing %s after %d grants", st.State, grants)
	}
}

func TestGrantUndeliveredWarns(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	tn.relay.mu.Lock()
	tn.relay.grantHook = func() *sendAnswer { return &sendAnswer{code: api.CodeForbidden} }
	tn.relay.mu.Unlock()
	approved(t, tn, a, jn, id)
	_, err := a.yes(id)
	want := "device " + j.id.String() + " was added but did not receive its access; revoke it with falar devices revoke " + j.id.String()
	if err == nil || err.Error() != want {
		t.Fatalf("confirm: %v", err)
	}
	if _, ok := a.d.chain.State().Device(j.id); !ok {
		t.Fatal("the joiner is not in the chain")
	}
	if ws := a.warnings(warnGrantUndelivered); len(ws) != 1 || ws[0].Subject != j.id.String() {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestPairingExpiryCapped(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	_, jn, id := joinerFor(t, tn, "delta")
	tn.relay.setExpiry(id, time.Now().Add(2*time.Hour))
	approved(t, tn, a, jn, id)
	a.d.mu.Lock()
	exp := a.d.approvals[id].expires
	a.d.mu.Unlock()
	if exp.After(time.Now().Add(maxSlot)) {
		t.Fatalf("expiry %v is past the 10-minute slot", exp)
	}
}

func TestPairingReadsPaced(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	_, _, id := joinerFor(t, tn, "delta")
	tn.relay.mu.Lock()
	tn.relay.pairingNow = true
	tn.relay.mu.Unlock()
	ctx, cancel := context.WithTimeout(bg, 2500*time.Millisecond)
	defer cancel()
	if _, err := a.d.approve(ctx, id); err == nil {
		t.Fatal("approved without a reveal")
	}
	tn.relay.mu.Lock()
	gets := tn.relay.pairingGets
	tn.relay.mu.Unlock()
	if gets > 4 {
		t.Fatalf("%d pairing reads in 2.5 seconds", gets)
	}
}

func TestApproverReadsUnderSmallCap(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	_, jn, id := joinerFor(t, tn, "delta")
	// A revealed state padded with a grant the size of a whole chain: before
	// the reveal no answer may be that large.
	tn.relay.mu.Lock()
	tn.relay.pairings[id].state.Grant = &pairing.Grant{Sealed: make([]byte, 200<<10), Sig: make([]byte, 64)}
	tn.relay.mu.Unlock()
	revealWhenOffered(t, tn, jn, id)
	ctx, cancel := context.WithTimeout(bg, 3*time.Second)
	defer cancel()
	if _, err := a.d.approve(ctx, id); err == nil {
		t.Fatal("approve read an answer over the pre-reveal cap")
	}
}

// TestRotationNotHeldWhileApproving checks that a due rotation runs while
// a pairing is approved, and the add then lands on top of it.
func TestRotationNotHeldWhileApproving(t *testing.T) {
	clk := &testClock{}
	tn := newNetWith(t, withClock(clk), "alpha", "beta")
	tn.relay.setClock(clk.now)
	a := tn.nodes[0]
	tn.nodes[1].stop()
	clk.add(7*day - 5*time.Minute)
	j, jn, id := joinerFor(t, tn, "delta")
	tn.relay.setExpiry(id, clk.now().Add(maxSlot))
	approved(t, tn, a, jn, id)
	clk.add(5 * time.Minute)
	a.d.rotationTick(bg)
	rotatedOnce(t, tn, a)
	if _, err := a.yes(id); err != nil {
		t.Fatal(err)
	}
	joinerAccepts(t, tn, j, jn, id, clk.now())
}

// joinerAccepts checks that the grant of pairing id opens for the joiner
// and pins the chain ending with its add.
func joinerAccepts(t *testing.T, tn *testNet, j *node, jn *pairing.Joiner, id string, now time.Time) {
	t.Helper()
	g := tn.relay.pairing(id).Grant
	if g == nil {
		t.Fatal("no grant")
	}
	st, _, err := jn.Accept(*g, j.enc, now)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := st.Device(j.id); !ok || e.AddedSeq != st.Seq() {
		t.Fatal("the accepted chain does not end with the joiner's add")
	}
}

func TestConfirmBuildsOnCurrentHead(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j, jn, id := joinerFor(t, tn, "delta")
	approved(t, tn, a, jn, id)
	offered := tn.relay.pairing(id).Offer.HeadSeq
	if err := b.d.rotate(bg); err != nil {
		t.Fatal(err)
	}
	done, err := a.yes(id)
	if err != nil || done.DeviceID != j.id {
		t.Fatalf("confirm %+v %v", done, err)
	}
	if e, ok := tn.relay.chainState().Device(j.id); !ok || e.AddedSeq != offered+2 {
		t.Fatalf("joiner entry %+v", e)
	}
	joinerAccepts(t, tn, j, jn, id, time.Now())
}

func TestConfirmAfterPendingRotate(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	approved(t, tn, a, jn, id)
	var down atomic.Bool
	down.Store(true)
	tn.relay.setAppendHook(func() *sendAnswer {
		if down.Load() {
			return &sendAnswer{code: api.CodeUnavailable}
		}
		return nil
	})
	if err := a.d.rotate(bg); !errors.Is(err, ErrPending) {
		t.Fatalf("rotate: %v", err)
	}
	seq, _, pending, err := a.d.store.PendingOwnLink()
	if err != nil || !pending {
		t.Fatalf("no pending rotate: %v", err)
	}
	down.Store(false)
	if _, err := a.yes(id); err != nil {
		t.Fatal(err)
	}
	st := tn.relay.chainState()
	if r := st.Rotations(a.id); len(r) != 1 || r[0].Seq != seq {
		t.Fatalf("rotations %+v, want one at %d", r, seq)
	}
	if e, ok := st.Device(j.id); !ok || e.AddedSeq != seq+1 {
		t.Fatalf("joiner entry %+v, want added at %d", e, seq+1)
	}
	joinerAccepts(t, tn, j, jn, id, time.Now())
}

func TestConfirmAddAnswerLost(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	approved(t, tn, a, jn, id)
	var lost atomic.Bool
	tn.relay.setAppendHook(func() *sendAnswer {
		if !lost.Swap(true) {
			return &sendAnswer{code: api.CodeUnavailable, store: true}
		}
		return nil
	})
	done, err := a.yes(id)
	if err != nil || done.DeviceID != j.id {
		t.Fatalf("confirm %+v %v", done, err)
	}
	adds := 0
	tn.relay.mu.Lock()
	for _, l := range tn.relay.links {
		if b, err := l.Body(); err == nil && b.Type == chain.TypeAdd {
			adds++
		}
	}
	tn.relay.mu.Unlock()
	if adds != 2 {
		t.Fatalf("%d add links, want beta's and the joiner's", adds)
	}
	joinerAccepts(t, tn, j, jn, id, time.Now())
}

// openWith starts a pairing for the joiner identity id, as a device with
// those keys would.
func openWith(t *testing.T, tn *testNet, id pairing.Identity) (*pairing.Joiner, string) {
	t.Helper()
	jn, commit, err := pairing.NewJoiner(id)
	if err != nil {
		t.Fatal(err)
	}
	return jn, tn.relay.openPairing(devicekey.IDFromSignKey(id.Sign), commit)
}

const (
	textKeyReserved = "the new device's encryption key is already in the device list; run falar login on the new device again"
	textIDReserved  = "the new device's ID is already in the device list; run falar login on the new device again. " +
		"It continues under a new ID and revokes the old one once it has joined"
)

func TestRevealedReservedNoAlarm(t *testing.T) {
	for _, c := range []struct {
		name string
		id   func(fresh *node, b *node) pairing.Identity
		want string
	}{
		{"key", func(fresh, b *node) pairing.Identity {
			return pairing.Identity{Sign: fresh.signer.PublicKey(), Enc: b.enc.Public(), Name: "delta"}
		}, textKeyReserved},
		{"id", func(fresh, b *node) pairing.Identity {
			return pairing.Identity{Sign: b.signer.PublicKey(), Enc: fresh.enc.Public(), Name: "delta"}
		}, textIDReserved},
	} {
		t.Run(c.name, func(t *testing.T) {
			tn := newNet(t, "alpha", "beta")
			a := tn.nodes[0]
			jn, id := openWith(t, tn, c.id(newNodeKeys(t, "delta"), tn.nodes[1]))
			revealWhenOffered(t, tn, jn, id)
			ap, err := a.d.approve(bg, id)
			var ue *userError
			if !errors.As(err, &ue) || ue.text != c.want || ap.SAS != "" {
				t.Fatalf("approve %+v: %v", ap, err)
			}
			if strings.Contains(ue.text, "devices revoke") {
				t.Fatalf("the text names a revoke command: %s", ue.text)
			}
			if ws, err := a.d.store.Warnings(100); err != nil || len(ws) != 0 {
				t.Fatalf("warnings %+v %v", ws, err)
			}
			if st := tn.relay.pairing(id); st.State != api.PairingAborted {
				t.Fatalf("pairing %s, want aborted", st.State)
			}
		})
	}
}

func TestKeyReservedAfterRevealSquatted(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j, jn, id := joinerFor(t, tn, "delta")
	approved(t, tn, a, jn, id)
	// The joiner's key, passed on by the relay, lands in beta's rotate.
	if err := b.d.relay.PutKey(bg, j.enc.Public()); err != nil {
		t.Fatal(err)
	}
	h := j.enc.Public().Hash()
	rot, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeRotate, EncHash: &h}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(rot, true)
	_, err = a.yes(id)
	var ue *userError
	if !errors.As(err, &ue) || ue.text != textKeyReserved {
		t.Fatalf("confirm: %v", err)
	}
	if ws := a.warnings(warnKeySquatted); len(ws) != 1 || ws[0].Subject != b.id.String() {
		t.Fatalf("warnings %+v", ws)
	}
	if _, ok := tn.relay.chainState().Device(j.id); ok {
		t.Fatal("the joiner was added")
	}
}

func TestEarlierAttemptAddNoAlarm(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j := newNodeKeys(t, "delta")
	earlier := newEncKey(t)
	jn, id := openWith(t, tn, pairing.Identity{Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: "delta"})
	approved(t, tn, a, jn, id)
	// beta's add from an earlier attempt, with that attempt's key, lands
	// after this attempt's reveal.
	late, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: j.signer.PublicKey(), Enc: earlier.Public(), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(late, true)
	_, err = a.yes(id)
	var ue *userError
	if !errors.As(err, &ue) || ue.text != textIDReserved {
		t.Fatalf("confirm: %v", err)
	}
	if ws, err := a.d.store.Warnings(100); err != nil || len(ws) != 0 {
		t.Fatalf("warnings %+v %v", ws, err)
	}
	tn.relay.mu.Lock()
	grants := tn.relay.grants
	tn.relay.mu.Unlock()
	if grants != 0 {
		t.Fatalf("%d grants attempted", grants)
	}
}

// TestEarlierAddSameKeyNoAlarm checks that an earlier attempt's add naming
// this attempt's key, as an older client that reused its key leaves, gives
// the ID text and raises no key_squatted about the joiner itself.
func TestEarlierAddSameKeyNoAlarm(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j := newNodeKeys(t, "delta")
	jn, id := openWith(t, tn, pairing.Identity{Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: "delta"})
	approved(t, tn, a, jn, id)
	late, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(late, true)
	_, err = a.yes(id)
	var ue *userError
	if !errors.As(err, &ue) || ue.text != textIDReserved {
		t.Fatalf("confirm: %v", err)
	}
	if ws, err := a.d.store.Warnings(100); err != nil || len(ws) != 0 {
		t.Fatalf("warnings %+v %v", ws, err)
	}
}

// TestJoinerSignedRotateSquat checks that a rotate signed with the
// joiner's own key naming this attempt's key raises key_squatted: only the
// relay or the joiner's machine held that key.
func TestJoinerSignedRotateSquat(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j := newNodeKeys(t, "delta")
	earlier := newEncKey(t)
	jn, id := openWith(t, tn, pairing.Identity{Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: "delta"})
	approved(t, tn, a, jn, id)
	late, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
		Sign: j.signer.PublicKey(), Enc: earlier.Public(), Name: "delta", Kind: chain.KindDevice}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(late, true)
	h := j.enc.Public().Hash()
	rot, err := chain.Append(tn.relay.chainState(), j.signer, chain.Body{Type: chain.TypeRotate, EncHash: &h}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tn.relay.appendLink(rot, true)
	_, err = a.yes(id)
	var ue *userError
	if !errors.As(err, &ue) || ue.text != textKeyReserved {
		t.Fatalf("confirm: %v", err)
	}
	if ws := a.warnings(warnKeySquatted); len(ws) != 1 || ws[0].Subject != j.id.String() {
		t.Fatalf("warnings %+v", ws)
	}
}

// TestEarlierAddAfterAddLink checks that an earlier attempt's add taking
// the seq of this attempt's pending add ends the attempt with the ID text:
// only this attempt's add lets the grant go out.
func TestEarlierAddAfterAddLink(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j := newNodeKeys(t, "delta")
	jn, id := openWith(t, tn, pairing.Identity{Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: "delta"})
	approved(t, tn, a, jn, id)
	earlier := newEncKey(t)
	var raced atomic.Bool
	tn.relay.setAppendHook(func() *sendAnswer {
		if raced.Swap(true) {
			return nil
		}
		f := tn.relay
		late, err := chain.Append(f.state, b.signer, chain.Body{Type: chain.TypeAdd, Device: &chain.Device{
			Sign: j.signer.PublicKey(), Enc: earlier.Public(), Name: "delta", Kind: chain.KindDevice}}, time.Now())
		if err == nil {
			err = f.state.Apply(late, f.nowLocked())
		}
		if err != nil {
			t.Error(err)
			return nil
		}
		f.links = append(f.links, late)
		return &sendAnswer{code: api.CodeUnavailable}
	})
	_, err := a.yes(id)
	var ue *userError
	if !errors.As(err, &ue) || ue.text != textIDReserved {
		t.Fatalf("confirm: %v", err)
	}
	tn.relay.mu.Lock()
	grants := tn.relay.grants
	tn.relay.mu.Unlock()
	if grants != 0 {
		t.Fatalf("%d grants attempted", grants)
	}
	if ws, err := a.d.store.Warnings(100); err != nil || len(ws) != 0 {
		t.Fatalf("warnings %+v %v", ws, err)
	}
}

// TestApproveAgainAfterMachineLimit: a refusal at the machine limit leaves
// the new device waiting, and it joins once there is room.
func TestApproveAgainAfterMachineLimit(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	tn.relay.mu.Lock()
	tn.relay.offerHook = func() *sendAnswer { return &sendAnswer{code: api.CodeLimitReached} }
	tn.relay.mu.Unlock()
	_, err := a.d.approve(bg, id)
	var ue *userError
	if !errors.As(err, &ue) || ue.text != "the account is at its machine limit: revoke a device, then approve the new machine again while it waits" {
		t.Fatalf("approve: %v", err)
	}
	if st := tn.relay.pairing(id); st.State != api.PairingCommitted {
		t.Fatalf("pairing %s, want it still waiting", st.State)
	}
	tn.relay.mu.Lock()
	tn.relay.offerHook = nil
	tn.relay.mu.Unlock()
	approved(t, tn, a, jn, id)
	if _, err := a.yes(id); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.d.chain.State().Device(j.id); !ok {
		t.Fatal("the joiner was not added")
	}
}

// TestConfirmAfterChainMoved checks that an add link another link took the
// seq of at the relay ends the pairing with a user error.
func TestConfirmAfterChainMoved(t *testing.T) {
	const want = "the device list changed while pairing; start the pairing again on the new device"
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	j, jn, id := joinerFor(t, tn, "delta")
	approved(t, tn, a, jn, id)
	// b's rotate takes the seq of a's add link at the relay.
	k := newEncKey(t)
	if err := b.d.relay.PutKey(bg, k.Public()); err != nil {
		t.Fatal(err)
	}
	h := k.Public().Hash()
	rot, err := chain.Append(tn.relay.chainState(), b.signer, chain.Body{Type: chain.TypeRotate, EncHash: &h}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var raced atomic.Bool
	tn.relay.setAppendHook(func() *sendAnswer {
		if !raced.Swap(true) {
			f := tn.relay
			if err := f.state.Apply(rot, f.nowLocked()); err != nil {
				t.Error(err)
			}
			f.links = append(f.links, rot)
		}
		return nil
	})
	_, err = a.yes(id)
	var ue *userError
	if !errors.As(err, &ue) || ue.status != http.StatusConflict || ue.text != want {
		t.Fatalf("confirm: %v", err)
	}
	if _, ok := a.d.chain.State().Device(j.id); ok {
		t.Fatal("the joiner was added")
	}
	if st := tn.relay.pairing(id); st.State != api.PairingAborted {
		t.Fatalf("pairing %s, want aborted", st.State)
	}
}
