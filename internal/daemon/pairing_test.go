package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/api"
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
