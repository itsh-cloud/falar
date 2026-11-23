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

func TestConfirmNearExpiryAppendsNothing(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a := tn.nodes[0]
	j, jn, id := joinerFor(t, tn, "delta")
	tn.relay.setExpiry(id, time.Now().Add(20*time.Second))
	approved(t, tn, a, jn, id)
	seq, _ := tn.head()
	_, err := a.d.confirm(bg, id)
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
	done, err := a.d.confirm(bg, id)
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
	_, err := a.d.confirm(bg, id)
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

// TestNoRotationWhileApproving checks that a due rotation waits from the
// offer until the pairing is confirmed or expires.
func TestNoRotationWhileApproving(t *testing.T) {
	for _, end := range []string{"confirmed", "expired"} {
		t.Run(end, func(t *testing.T) {
			clk := &testClock{}
			tn := newNetWith(t, withClock(clk), "alpha", "beta")
			tn.relay.setClock(clk.now)
			a := tn.nodes[0]
			// beta's own rotation would move the chain; alpha's start check
			// runs before its key is due or else while it approves.
			tn.nodes[1].stop()
			clk.add(7*day - 5*time.Minute)
			_, jn, id := joinerFor(t, tn, "delta")
			tn.relay.setExpiry(id, clk.now().Add(maxSlot))
			// The key falls due between the offer and the reveal.
			go func() {
				deadline := time.Now().Add(10 * time.Second)
				for tn.relay.pairing(id).Offer == nil {
					if time.Now().After(deadline) {
						t.Error("no offer")
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
				clk.add(5 * time.Minute)
				a.d.rotationTick(bg)
				r, err := jn.Reveal(*tn.relay.pairing(id).Offer)
				if err != nil {
					t.Error(err)
					return
				}
				tn.relay.setPairing(id, api.PairingRevealed, &r)
			}()
			ap, err := a.d.approve(bg, id)
			if err != nil {
				t.Fatal(err)
			}
			if err := jn.Confirm(ap.SAS); err != nil {
				t.Fatal(err)
			}
			a.d.rotationTick(bg)
			if n := len(a.storedKeys().Enc); n != 1 || len(tn.relay.chainState().Rotations(a.id)) != 0 {
				t.Fatalf("rotated while approving: %d keys", n)
			}
			if end == "confirmed" {
				if _, err := a.d.confirm(bg, id); err != nil {
					t.Fatal(err)
				}
			} else {
				clk.add(maxSlot)
			}
			a.d.rotationTick(bg)
			rotatedOnce(t, tn, a)
		})
	}
}

// TestConfirmAfterChainMoved checks that an add link the chain moved past
// since the offer ends the pairing with a user error.
func TestConfirmAfterChainMoved(t *testing.T) {
	const want = "the device list changed while pairing; start the pairing again on the new device"
	check := func(t *testing.T, tn *testNet, a *node, joiner devicekey.ID, id string, err error) {
		t.Helper()
		var ue *userError
		if !errors.As(err, &ue) || ue.status != http.StatusConflict || ue.text != want {
			t.Fatalf("confirm: %v", err)
		}
		if _, ok := a.d.chain.State().Device(joiner); ok {
			t.Fatal("the joiner was added")
		}
		if st := tn.relay.pairing(id); st.State != api.PairingAborted {
			t.Fatalf("pairing %s, want aborted", st.State)
		}
	}
	t.Run("before the append", func(t *testing.T) {
		tn := newNet(t, "alpha", "beta")
		a, b := tn.nodes[0], tn.nodes[1]
		j, jn, id := joinerFor(t, tn, "delta")
		approved(t, tn, a, jn, id)
		if err := b.d.rotate(bg); err != nil {
			t.Fatal(err)
		}
		before, err := a.d.store.OwnLinks()
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.d.confirm(bg, id)
		check(t, tn, a, j.id, id, err)
		if after, err := a.d.store.OwnLinks(); err != nil || len(after) != len(before) {
			t.Fatalf("own links %d before, %d after, %v", len(before), len(after), err)
		}
	})
	t.Run("at the append", func(t *testing.T) {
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
		_, err = a.d.confirm(bg, id)
		check(t, tn, a, j.id, id, err)
	})
}
