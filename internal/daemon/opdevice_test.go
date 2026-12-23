package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/pairing"
)

const noApproval = "no device approval can be prepared now; ask your user to approve the device in a terminal"

func newOpNet(t *testing.T, names ...string) (*testNet, *node, *testClock) {
	t.Helper()
	clock := &testClock{}
	tn := newNetWith(t, opConfig(clock), names...)
	return tn, tn.nodes[0], clock
}

// opEvents counts the events of kind from session.
func opEvents(t *testing.T, n *node, session, kind, event string) int {
	t.Helper()
	ev, err := n.d.store.OpEvents(session, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	c := 0
	for _, e := range ev {
		if e.Kind == kind && e.Event == event {
			c++
		}
	}
	return c
}

func failures(t *testing.T, n *node) int {
	t.Helper()
	fs, err := n.d.failures()
	if err != nil {
		t.Fatal(err)
	}
	return len(fs)
}

// setRaw makes the relay answer GET path with body, or as usual when body
// is empty.
func (f *fakeRelay) setRaw(path, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rawBody = nil
	if body != "" {
		f.rawBody = map[string][]byte{path: []byte(body)}
	}
}

func TestPrepareDeviceApprove(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	j, _, id := joinerFor(t, tn, "delta")
	check := func(what, arg string) {
		t.Helper()
		op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{Device: arg})
		o, ok := storedOp(t, n, op.ID)
		if !ok || !strings.HasPrefix(op.Code, "D-") || o.Pairing != id || o.Joiner != j.id.String() || o.Step != 0 {
			t.Errorf("%s: %+v, stored %+v", what, op, o)
		}
		raw, err := json.Marshal(op)
		if err != nil || strings.Contains(string(raw), id) || strings.Contains(string(raw), j.id.String()) {
			t.Errorf("%s: the answer names the pairing or the device: %s %v", what, raw, err)
		}
	}
	check("the only one waiting", "")
	joinerFor(t, tn, "gamma")
	check("by its full ID", j.id.String())
	check("by a long beginning of its ID", j.id.String()[:MinWaitingPrefix])
	if st := tn.relay.pairing(id); st.State != api.PairingCommitted {
		t.Fatalf("a prepare touched the pairing: %s", st.State)
	}
}

// TestDeviceApproveRefusalsLookAlike: whatever keeps an approval from being
// prepared, the agent reads one text and has used its approval of the hour.
func TestDeviceApproveRefusalsLookAlike(t *testing.T) {
	tn, n, clock := newOpNet(t, "alpha")
	s := opSession(t, n)
	refuse := func(what, session, arg string) {
		t.Helper()
		before := opEvents(t, n, session, OpDeviceApprove, store.OpPrepared)
		_, err := prepare(n, session, OpDeviceApprove, OpParams{Device: arg})
		if refusedWith(t, what, err, http.StatusTooManyRequests, noApproval); userText(err) != noApproval {
			t.Errorf("%s: %v", what, err)
		}
		if got := opEvents(t, n, session, OpDeviceApprove, store.OpPrepared); got != before+1 {
			t.Errorf("%s: %d prepares counted, want %d", what, got, before+1)
		}
	}
	refuse("none waiting", s, "")
	j, _, id := joinerFor(t, tn, "delta")
	refuse("after a refusal, with one waiting", s, "")
	refuse("one that is not waiting", opSession(t, n), devicekey.ID{9}.String())
	refuse("a short beginning of the ID", opSession(t, n), j.id.String()[:MinWaitingPrefix-1])
	_, _, other := joinerFor(t, tn, "gamma")
	refuse("several waiting and none named", opSession(t, n), "")
	tn.relay.setPairing(other, api.PairingAborted, nil)
	setStop(t, n, true)
	refuse("in a stop", opSession(t, n), "")
	setStop(t, n, false)
	full := opSession(t, n)
	for range maxSessionOps {
		mustPrepare(t, n, full, OpLinkInvite, OpParams{Label: "x"})
	}
	refuse("with three operations waiting", full, "")
	for range maxFailedApprovals {
		n.d.addFailure()
	}
	refuse("after three failed approvals", opSession(t, n), "")
	clock.add(failureWindow + time.Second)
	refuse("an expired pairing", opSession(t, n), "")
	tn.relay.setExpiry(id, clock.now().Add(maxSlot))
	mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
	tn.relay.setRaw("/v1/pairings", "{")
	refuse("without an answer from the relay", opSession(t, n), "")
}

func TestDeviceApproveView(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	j, _, id := joinerFor(t, tn, "delta")
	joinerFor(t, tn, "gamma")
	op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{Device: j.id.String()})
	v := mustView(t, n, op.Code)
	tn.relay.mu.Lock()
	asked := tn.relay.pairings[id].summary.CreatedAt
	tn.relay.mu.Unlock()
	if want := []OpFact{{"Device ID", j.id.String()}, {"Asked at", asked.Format("2006-01-02 15:04 UTC")}, {"Devices waiting", "2"}}; !slices.Equal(v.Facts, want) || len(v.Chosen) != 0 {
		t.Fatalf("view %+v, want %+v", v, want)
	}
	if raw, _ := json.Marshal(v); strings.Contains(string(raw), "delta") || strings.Contains(string(raw), id) {
		t.Fatalf("the view names the device or its pairing: %s", raw)
	}
	// Another device that asks later changes a count, not the operation.
	joinerFor(t, tn, "epsilon")
	if again := mustView(t, n, op.Code); again.Digest != v.Digest || again.Facts[2].Value != "3" {
		t.Fatalf("with a third waiting: %+v", again)
	}
}

// startedApproval is an approval past its first step, with the digest the
// user was shown.
func startedApproval(t *testing.T, tn *testNet, n *node) (op OpPrepared, digest string, j *node, id string) {
	t.Helper()
	j, jn, id := joinerFor(t, tn, "delta")
	op = mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
	digest = mustView(t, n, op.ID).Digest
	revealWhenOffered(t, tn, jn, id)
	res, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 1})
	if err != nil || res.Approving == nil {
		t.Fatalf("step 1: %+v %v", res, err)
	}
	if err := jn.Confirm(res.Approving.SAS); err != nil || res.Approving.JoinerName != "delta" || res.Approving.JoinerID != j.id {
		t.Fatalf("approving %+v: %v", res.Approving, err)
	}
	if o, ok := storedOp(t, n, op.ID); !ok || o.Step != 1 {
		t.Fatalf("after step 1: %v %+v", ok, o)
	}
	return op, digest, j, id
}

func TestDeviceApproveSteps(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	j, jn, id := joinerFor(t, tn, "delta")
	ran := opSession(t, n)
	op := mustPrepare(t, n, ran, OpDeviceApprove, OpParams{})
	digest := mustView(t, n, op.ID).Digest
	step := func(r OpConfirm) (OpResult, error) {
		if r.Digest == "" {
			r.Digest = digest
		}
		return n.d.confirmOp(bg, strayPeer, op.ID, r)
	}
	if _, err := step(OpConfirm{Step: 2, Accepted: true}); !errors.Is(err, errNoOp) {
		t.Fatalf("step 2 first: %v", err)
	}
	revealWhenOffered(t, tn, jn, id)
	if _, err := step(OpConfirm{Step: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := step(OpConfirm{Step: 1}); !errors.Is(err, errNoOp) {
		t.Fatalf("step 1 twice: %v", err)
	}
	if _, err := n.d.opView(bg, op.ID); !errors.Is(err, errNoOp) {
		t.Fatalf("the view of a started approval: %v", err)
	}
	if w, err := n.d.opWaits(bg, opPeer, op.ID, OpWaitingReq{Session: ran}); err != nil || w.Waiting {
		t.Fatalf("a started approval waits: %+v %v", w, err)
	}
	if list, err := n.d.opViews(bg); err != nil || len(list) != 0 {
		t.Fatalf("a started approval is listed: %+v %v", list, err)
	}
	sas := n.sas(id)
	_, err := step(OpConfirm{Digest: "x", Step: 2, Accepted: true, SAS: sas})
	refusedWith(t, "step 2 with another digest", err, http.StatusConflict, "nothing was changed")
	res, err := step(OpConfirm{Step: 2, Accepted: true, SAS: sas})
	if err != nil || res.Approved == nil || res.Approved.DeviceID != j.id || res.Aborted {
		t.Fatalf("step 2: %+v %v", res, err)
	}
	if _, ok := storedOp(t, n, op.ID); ok || failures(t, n) != 0 {
		t.Fatal("the operation is still there or counted as failed")
	}
	if opEvents(t, n, ran, OpDeviceApprove, store.OpRan) != 1 || opEvents(t, n, ran, OpDeviceApprove, store.OpPrepared) != 0 {
		t.Fatal("the approval still counts among the five")
	}
	if w, err := n.d.opWaits(bg, opPeer, op.ID, OpWaitingReq{Session: ran}); err != nil || w.Waiting {
		t.Fatalf("waiting %+v %v", w, err)
	}
	if _, ok := n.d.chain.State().Device(j.id); !ok {
		t.Fatal("the device was not added")
	}
}

func TestDeviceApproveNotAccepted(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	op, digest, j, id := startedApproval(t, tn, n)
	res, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2})
	if err != nil || !res.Aborted || res.Approved != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if _, ok := storedOp(t, n, op.ID); ok || failures(t, n) != 1 || tn.relay.pairing(id).State != api.PairingAborted {
		t.Fatalf("still there %v, %d failures, pairing %s", ok, failures(t, n), tn.relay.pairing(id).State)
	}
	if _, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2, Accepted: true}); !errors.Is(err, errNoOp) {
		t.Fatalf("a yes after the no: %v", err)
	}
	if _, ok := n.d.chain.State().Device(j.id); ok {
		t.Fatal("the device was added")
	}
}

// TestDeviceApproveCannotFinish: a second step that cannot add the device
// leaves no pairing open behind it.
func TestDeviceApproveCannotFinish(t *testing.T) {
	for what, c := range map[string]struct {
		block func(*testNet, *node)
		text  string
	}{
		"in a stop":       {func(_ *testNet, n *node) { setStop(n.t, n, true) }, TextStopped},
		"after a restart": {func(_ *testNet, n *node) { n.restart() }, textNotApproved},
	} {
		tn, n, _ := newOpNet(t, "alpha")
		op, digest, j, id := startedApproval(t, tn, n)
		sas := n.sas(id)
		c.block(tn, n)
		// Neither 403 nor 404, which would say that the operation still waits.
		_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2, Accepted: true, SAS: sas})
		refusedWith(t, what, err, http.StatusConflict, c.text)
		if st := tn.relay.pairing(id).State; st != api.PairingAborted || failures(t, n) != 1 {
			t.Errorf("%s: pairing %s, %d failures", what, st, failures(t, n))
		}
		if _, ok := n.d.chain.State().Device(j.id); ok {
			t.Errorf("%s: the device was added", what)
		}
	}
}

// TestDeviceApprovePairingGone: an approval whose pairing ended or was
// replaced since it was prepared offers nothing and ends.
func TestDeviceApprovePairingGone(t *testing.T) {
	for what, change := range map[string]func(*testNet, *node, *testClock, string){
		"aborted": func(tn *testNet, _ *node, _ *testClock, id string) { tn.relay.setPairing(id, api.PairingAborted, nil) },
		"expired": func(tn *testNet, _ *node, c *testClock, id string) { tn.relay.setExpiry(id, c.now()) },
		"replaced by a new pairing of the same device": func(tn *testNet, j *node, _ *testClock, id string) {
			tn.relay.setPairing(id, api.PairingAborted, nil)
			openWith(tn.t, tn, pairing.Identity{Sign: j.signer.PublicKey(), Enc: j.enc.Public(), Name: "delta"})
		},
		"given to another device": func(tn *testNet, _ *node, _ *testClock, id string) {
			tn.relay.mu.Lock()
			defer tn.relay.mu.Unlock()
			tn.relay.pairings[id].summary.JoinerDevice = devicekey.ID{9}
		},
		"approved elsewhere": func(tn *testNet, _ *node, _ *testClock, id string) { tn.relay.setPairing(id, api.PairingOffered, nil) },
	} {
		tn, n, clock := newOpNet(t, "alpha")
		j, _, id := joinerFor(t, tn, "delta")
		op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
		digest := mustView(t, n, op.ID).Digest
		change(tn, j, clock, id)
		ctx, cancel := context.WithTimeout(bg, 10*time.Second)
		_, err := n.d.confirmOp(ctx, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 1})
		cancel()
		refusedWith(t, what, err, http.StatusConflict, "changed since it was prepared")
		if _, ok := storedOp(t, n, op.ID); ok || tn.relay.pairing(id).Offer != nil || failures(t, n) != 0 {
			t.Errorf("%s: still there %v, or offered, or %d failures", what, ok, failures(t, n))
		}
	}
}

// TestDeviceApproveRelaySilent: a relay that does not answer proves nothing
// about the operation, which keeps waiting and stays listed.
func TestDeviceApproveRelaySilent(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	joinerFor(t, tn, "delta")
	s := opSession(t, n)
	op := mustPrepare(t, n, s, OpDeviceApprove, OpParams{})
	link := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "x"})
	tn.relay.setRaw("/v1/pairings", "{")
	if _, err := n.d.opView(bg, op.ID); err == nil || errors.Is(err, errOpChanged) {
		t.Fatalf("view: %v", err)
	}
	list, err := n.d.opViews(bg)
	if err != nil || len(list) != 2 {
		t.Fatalf("list %+v %v", list, err)
	}
	for _, v := range list {
		if v.ID == op.ID && (v.Code != op.Code || v.SessionDir == "" || len(v.Facts) != 0 || v.Digest != "") || v.ID == link.ID && v.Digest == "" {
			t.Errorf("listed %+v", v)
		}
	}
	tn.relay.setRaw("", "")
	mustView(t, n, op.ID)
}

func TestDeviceApproveRevealMismatch(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	shown := devicekey.ID{9}
	_, jn, id := joinerFor(t, tn, "delta")
	tn.relay.mu.Lock()
	tn.relay.pairings[id].summary.JoinerDevice = shown
	tn.relay.mu.Unlock()
	op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{Device: shown.String()})
	revealWhenOffered(t, tn, jn, id)
	res, err := confirm(t, n, op, OpConfirm{Step: 1})
	refusedWith(t, "another device answered", err, http.StatusConflict, "the device that answered is not the device that asked to join; the pairing was aborted")
	if _, ok := storedOp(t, n, op.ID); ok || res.Approving != nil || tn.relay.pairing(id).State != api.PairingAborted || failures(t, n) != 1 {
		t.Fatalf("still there %v, %+v, pairing %s, %d failures", ok, res, tn.relay.pairing(id).State, failures(t, n))
	}
	if _, err := n.yes(id); !errors.Is(err, errNotApproved) {
		t.Fatalf("a confirm of the aborted pairing: %v", err)
	}
}

func TestDeviceApproveAbandonedStep2(t *testing.T) {
	tn, n, clock := newOpNet(t, "alpha")
	op, _, _, id := startedApproval(t, tn, n)
	n.d.sweepOps(bg)
	if _, ok := storedOp(t, n, op.ID); !ok {
		t.Fatal("swept before it expired")
	}
	clock.add(opLife + time.Second)
	// The sweep neither waits for an approval step that runs nor ends it.
	n.d.approveMu.Lock()
	n.d.sweepOps(bg)
	n.d.approveMu.Unlock()
	if _, ok := storedOp(t, n, op.ID); !ok || tn.relay.pairing(id).State == api.PairingAborted {
		t.Fatal("swept while an approval step ran")
	}
	n.d.sweepOps(bg)
	if _, ok := storedOp(t, n, op.ID); ok || tn.relay.pairing(id).State != api.PairingAborted || failures(t, n) != 1 {
		t.Fatalf("still there %v, pairing %s, %d failures", ok, tn.relay.pairing(id).State, failures(t, n))
	}
}

func TestDeviceDeclineCountsAsDecline(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha", "beta")
	_, _, id := joinerFor(t, tn, "gamma")
	s := opSession(t, n)
	for kind, p := range map[string]OpParams{OpDeviceApprove: {}, OpDeviceRevoke: {Device: tn.nodes[1].id.String()}} {
		op := mustPrepare(t, n, s, kind, p)
		if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Cancel: true}); err != nil {
			t.Fatal(err)
		}
		if _, ok := storedOp(t, n, op.ID); ok || opEvents(t, n, s, kind, store.OpDeclined) != 1 {
			t.Errorf("%s: a closed dialog left the operation or did not count", kind)
		}
	}
	_, err := prepare(n, s, OpDeviceRevoke, OpParams{Device: tn.nodes[1].id.String()})
	refusedWith(t, "a revocation after a decline", err, http.StatusTooManyRequests, "the user declined a device revocation")
	if tn.relay.pairing(id).State != api.PairingCommitted || failures(t, n) != 0 {
		t.Fatal("a decline before the first step touched the pairing")
	}
	tn.relay.setPairing(id, api.PairingAborted, nil)

	op, _, _, id := startedApproval(t, tn, n)
	o, _ := storedOp(t, n, op.ID)
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedOp(t, n, op.ID); ok || opEvents(t, n, o.SessionID, OpDeviceApprove, store.OpDeclined) != 1 ||
		tn.relay.pairing(id).State != api.PairingAborted || failures(t, n) != 1 {
		t.Fatalf("a closed dialog after the first step: still there %v, pairing %s, %d failures", ok, tn.relay.pairing(id).State, failures(t, n))
	}
}

// enrollFrom adds a device named name with an enrollment key of by.
func enrollFrom(t *testing.T, tn *testNet, by *node, name string) devicekey.ID {
	t.Helper()
	key, joiner := newSigner(t), newSigner(t)
	now := time.Now().UTC().Truncate(time.Second)
	for _, step := range []struct {
		by   *devicekey.Signer
		body chain.Body
	}{
		{by.signer, chain.Body{Type: chain.TypeEnroll, Enroll: &chain.Enrollment{Key: key.PublicKey(), ExpiresAt: now.Add(time.Hour), MaxDevices: 1}}},
		{key, addBody(t, joiner, name)},
	} {
		l, err := chain.Append(tn.relay.chainState(), step.by, step.body, now)
		if err != nil {
			t.Fatal(err)
		}
		tn.relay.appendLink(l, true)
		eventually(t, "the link", func() bool { return tn.nodes[0].d.chain.State().Head() == l.Hash() })
	}
	return joiner.ID()
}

func TestDeviceRevokeOp(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha", "beta")
	beta := tn.nodes[1]
	ci := enrollFrom(t, tn, beta, "ci")
	op := mustPrepare(t, n, opSession(t, n), OpDeviceRevoke, OpParams{Device: beta.id.String()})
	v := mustView(t, n, op.Code)
	if !strings.HasPrefix(op.Code, "D-") ||
		!slices.Equal(v.Facts, []OpFact{{"Device ID", beta.id.String()}, {"This device", "no"}, {"Stays active, added through its enrollment keys", ci.String()}}) ||
		!slices.Equal(v.Chosen, []OpFact{{"Name the device gave itself", "beta"}}) {
		t.Fatalf("view %+v", v)
	}
	res, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: v.Digest})
	st := tn.relay.chainState()
	if err != nil || res.Revoked == nil || res.Revoked.Seq != st.Seq() {
		t.Fatalf("%+v %v", res, err)
	}
	if _, ok := st.Device(beta.id); ok {
		t.Fatal("the device is still active")
	}
	if _, ok := st.Device(ci); !ok {
		t.Fatal("the device its enrollment key added was revoked too")
	}
	if _, ok := storedOp(t, n, op.ID); ok {
		t.Fatal("the operation is still there")
	}
}

func TestDeviceRevokeSelfOp(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha", "beta")
	op := mustPrepare(t, n, opSession(t, n), OpDeviceRevoke, OpParams{Device: n.id.String()})
	if v := mustView(t, n, op.ID); !slices.Contains(v.Facts, OpFact{"This device", "yes"}) {
		t.Fatalf("view %+v", v)
	}
	if res, err := confirm(t, n, op, OpConfirm{}); err != nil || res.Revoked == nil {
		t.Fatalf("%+v %v", res, err)
	}
	if _, ok := tn.relay.chainState().Device(n.id); ok {
		t.Fatal("this device is still active")
	}
}

func TestDeviceRevokeChangedFacts(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha", "beta", "gamma")
	beta, gamma := tn.nodes[1], tn.nodes[2]
	s := opSession(t, n)
	try := func(what string, change func()) {
		t.Helper()
		op := mustPrepare(t, n, s, OpDeviceRevoke, OpParams{Device: beta.id.String()})
		digest := mustView(t, n, op.ID).Digest
		change()
		head, _ := tn.head()
		_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest})
		refusedWith(t, what, err, http.StatusConflict, "changed since it was prepared")
		if _, ok := storedOp(t, n, op.ID); ok {
			t.Errorf("%s: the operation is still there", what)
		}
		if now, _ := tn.head(); now != head {
			t.Errorf("%s: the device list changed", what)
		}
	}
	try("a device added through its enrollment keys", func() { enrollFrom(t, tn, beta, "ci") })
	try("revoked by another device", func() {
		if _, err := gamma.d.revoke(bg, beta.id); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the revoke", func() bool { _, ok := n.d.chain.State().Device(beta.id); return !ok })
	})
}

func TestPrepareDeviceRevokeRefuses(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha", "beta")
	s := opSession(t, n)
	for what, arg := range map[string]string{"no device": "", "a name": "beta", "a short beginning": tn.nodes[1].id.String()[:MinDevicePrefix-1],
		"an unknown ID": devicekey.ID{9}.String(), "the recovery key": tn.recovery.ID().String()} {
		_, err := prepare(n, s, OpDeviceRevoke, OpParams{Device: arg})
		refusedWith(t, what, err, http.StatusNotFound, "no device of the account has the ID")
	}
	op := mustPrepare(t, n, s, OpDeviceRevoke, OpParams{Device: tn.nodes[1].id.String()[:12]})
	if v := mustView(t, n, op.ID); v.Proposed.Device != tn.nodes[1].id.String() {
		t.Fatalf("view %+v", v)
	}
}

// TestDeviceOpRoutesRefuse: below a live harness no route shows, confirms
// or declines a device operation, and nothing happens to the devices.
func TestDeviceOpRoutesRefuse(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha", "beta")
	_, _, id := joinerFor(t, tn, "delta")
	s := opSession(t, n)
	head, _ := tn.head()
	below := belowHarness(t, n)
	for kind, p := range map[string]OpParams{OpDeviceApprove: {}, OpDeviceRevoke: {Device: tn.nodes[1].id.String()}} {
		refuseOpRoutes(t, n, below, mustPrepare(t, n, s, kind, p))
	}
	if now, _ := tn.head(); now != head || tn.relay.pairing(id).Offer != nil {
		t.Fatal("a refused request changed the device list or the pairing")
	}
}

// belowHarness serves n's admin socket to callers below a live harness.
func belowHarness(t *testing.T, n *node) string {
	t.Helper()
	n.mustRegister(Register{HarnessPID: 800, HarnessStart: 7, Harness: "other"})
	sv := newServer(n.d.log)
	sv.core.Store(n.d)
	sv.procs = callerBelow("node")
	_, below := serveSockets(t, sv)
	return below
}

// refuseOpRoutes fails unless every route of op answers the refusal at the
// socket below and leaves op as it was.
func refuseOpRoutes(t *testing.T, n *node, below string, op OpPrepared) {
	t.Helper()
	before, _ := storedOp(t, n, op.ID)
	for _, r := range []struct {
		method, step string
		body         any
	}{
		{http.MethodGet, "", nil},
		{http.MethodPost, OpStepConfirm, OpConfirm{Digest: before.Digest, Step: 1}},
		{http.MethodPost, OpStepConfirm, OpConfirm{Digest: before.Digest, Step: 1, Dialog: true}},
		{http.MethodPost, OpStepDecline, OpDecline{}},
	} {
		if code, msg := call(t, below, r.method, OpPath(op.ID, r.step), r.body, nil); code != http.StatusForbidden || msg != TextRefused {
			t.Errorf("%s: %s %s: %d %s", before.Kind, r.method, r.step, code, msg)
		}
	}
	if o, ok := storedOp(t, n, op.ID); !ok || o.Step != 0 {
		t.Errorf("%s: a refused request changed the operation", before.Kind)
	}
}

// TestDeviceApproveOwnMCPSteps: the session's own falar mcp takes both
// steps over the socket below its harness, but no longer sees the view once
// the first has run.
func TestDeviceApproveOwnMCPSteps(t *testing.T) {
	self, n := selfBelowClaude(t)
	_, jn, id := joinerFor(t, n.net, "delta")
	s := linkSession(t, n, t.TempDir()).ID
	ownedBy(t, n, s, self.PID, self.Start)
	op, err := n.d.prepareOp(bg, Cred{PID: self.PID}, OpPrepare{Session: s, Kind: OpDeviceApprove})
	if err != nil {
		t.Fatal(err)
	}
	sv := newServer(n.d.log)
	sv.core.Store(n.d)
	sv.procs = callerBelow("claude")
	_, admin := serveSockets(t, sv)
	digest := mustView(t, n, op.ID).Digest
	revealWhenOffered(t, n.net, jn, id)
	post := func(r OpConfirm) (OpResult, int, string) {
		t.Helper()
		r.Digest = digest
		var res OpResult
		code, msg := call(t, admin, http.MethodPost, OpPath(op.ID, OpStepConfirm), r, &res)
		return res, code, msg
	}
	if res, code, msg := post(OpConfirm{Step: 1, Dialog: true}); code != http.StatusOK || res.Approving == nil {
		t.Fatalf("step 1: %d %s", code, msg)
	}
	if code, _ := call(t, admin, http.MethodGet, OpPath(op.ID, ""), nil, nil); code != http.StatusNotFound {
		t.Errorf("the view past the first step: %d", code)
	}
	if _, code, msg := post(OpConfirm{Step: 2, Accepted: true, SAS: n.sas(id)}); code != http.StatusForbidden || msg != TextRefused {
		t.Errorf("step 2 without a dialog: %d %s", code, msg)
	}
	if res, code, msg := post(OpConfirm{Step: 2, Accepted: true, SAS: n.sas(id), Dialog: true}); code != http.StatusOK || res.Approved == nil {
		t.Fatalf("step 2: %d %s", code, msg)
	}
}

// TestDeviceApproveStartAborts: an approval that ends in its first step says
// that the pairing is over and what the new device has to do.
func TestDeviceApproveStartAborts(t *testing.T) {
	const over = "; the pairing was aborted, and the new device has to run falar login again"
	for text, limit := range map[string]bool{
		"the new device did not answer in time":                      false,
		"the account is at its machine limit; revoke a device first": true,
	} {
		tn, n, _ := newOpNet(t, "alpha")
		_, _, id := joinerFor(t, tn, "delta")
		op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
		digest := mustView(t, n, op.ID).Digest
		if limit {
			tn.relay.mu.Lock()
			tn.relay.offerHook = func() *sendAnswer { return &sendAnswer{code: api.CodeLimitReached} }
			tn.relay.mu.Unlock()
		}
		ctx, cancel := context.WithTimeout(bg, 2*time.Second) // nobody reveals
		_, err := n.d.confirmOp(ctx, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 1})
		cancel()
		refusedWith(t, text, err, http.StatusConflict, text+over)
		if st := tn.relay.pairing(id).State; st != api.PairingAborted {
			t.Errorf("%s: pairing %s", text, st)
		}
	}
}

// TestStartedApprovalOutlivesView: a view that read the operation before its
// approval started finds other facts, and must not end the approval.
func TestStartedApprovalOutlivesView(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	_, _, id := joinerFor(t, tn, "delta")
	op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
	read, _ := storedOp(t, n, op.ID)
	if ok, err := n.d.store.AdvanceOp(op.ID, 0, 1, read.Pairing, read.Joiner); err != nil || !ok {
		t.Fatal(ok, err)
	}
	tn.relay.setPairing(id, api.PairingOffered, nil)
	if _, err := n.d.viewOp(bg, read); !errors.Is(err, errOpChanged) {
		t.Fatalf("view: %v", err)
	}
	if o, ok := storedOp(t, n, op.ID); !ok || o.Step != 1 {
		t.Fatalf("the started approval: %v %+v", ok, o)
	}
}

// TestDeviceApproveRelayRefuses: 502 is left to a device that was added and
// got no access, so a refusal by the relay answers something else.
func TestDeviceApproveRelayRefuses(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	op, digest, j, id := startedApproval(t, tn, n)
	tn.relay.revokeToken(n.id)
	_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2, Accepted: true, SAS: n.sas(id)})
	refusedWith(t, "a refused token", err, http.StatusConflict, "")
	if _, ok := n.d.chain.State().Device(j.id); ok {
		t.Error("the device was added")
	}
}

func TestApprovalLogsNoCode(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	_, jn, id := joinerFor(t, tn, "delta")
	op := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
	digest := mustView(t, n, op.ID).Digest
	revealWhenOffered(t, tn, jn, id)
	res, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(n.log.String(), res.Approving.SAS) {
		t.Error("the log holds the code")
	}
}

// reopened has the relay serve pairing id again as one that waits, now with
// the first message of joiner as named by ident.
func reopened(t *testing.T, tn *testNet, id string, ident pairing.Identity) *pairing.Joiner {
	t.Helper()
	jn, commit, err := pairing.NewJoiner(ident)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(10 * time.Minute)
	tn.relay.mu.Lock()
	defer tn.relay.mu.Unlock()
	tn.relay.pairings[id] = &fakePairing{
		summary: api.PairingSummary{ID: id, JoinerDevice: devicekey.IDFromSignKey(ident.Sign), Commit: commit, State: api.PairingCommitted, CreatedAt: now, ExpiresAt: exp},
		state:   api.PairingState{ID: id, State: api.PairingCommitted, Commit: &commit, ExpiresAt: exp},
	}
	return jn
}

// TestApprovalBoundToTheShownCode: after a restart another device answers in
// the same pairing and its approval waits, while the question about the first
// one's code is still open. The yes to that code, or to none, adds nobody and
// ends the pairing, on both ways in.
func TestApprovalBoundToTheShownCode(t *testing.T) {
	for what, c := range map[string]struct {
		code   bool
		status int
		yes    func(n *node, op OpPrepared, digest, id, sas string) error
	}{
		"a prepared approval": {true, http.StatusConflict, func(n *node, op OpPrepared, digest, _, sas string) error {
			_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2, Accepted: true, SAS: sas})
			return err
		}},
		"a prepared approval, no code": {false, http.StatusConflict, func(n *node, op OpPrepared, digest, _, _ string) error {
			_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2, Accepted: true})
			return err
		}},
		"the terminal": {true, http.StatusNotFound, func(n *node, _ OpPrepared, _, id, sas string) error {
			_, err := n.d.confirm(bg, id, PairingConfirm{SAS: sas})
			return err
		}},
		"the terminal, no code": {false, http.StatusNotFound, func(n *node, _ OpPrepared, _, id, _ string) error {
			_, err := n.d.confirm(bg, id, PairingConfirm{})
			return err
		}},
	} {
		tn, n, _ := newOpNet(t, "alpha")
		op, digest, delta, id := startedApproval(t, tn, n)
		sas := n.sas(id)
		n.restart()
		other := newNodeKeys(t, "other")
		jn := reopened(t, tn, id, pairing.Identity{Sign: other.signer.PublicKey(), Enc: other.enc.Public(), Name: "other"})
		revealWhenOffered(t, tn, jn, id)
		if ap, err := n.d.approve(bg, id); err != nil || ap.JoinerID != other.id || ap.SAS == sas {
			t.Fatalf("%s: the approval after the restart: %+v %v", what, ap, err)
		}
		refusedWith(t, what, c.yes(n, op, digest, id, sas), c.status, textNotApproved)
		for _, j := range []*node{delta, other} {
			if _, ok := tn.relay.chainState().Device(j.id); ok {
				t.Errorf("%s: %s was added", what, j.name)
			}
		}
		if st := tn.relay.pairing(id).State; st != api.PairingAborted || n.sas(id) != "" || failures(t, n) != 1 {
			t.Errorf("%s: pairing %s, approval left %v, %d failures", what, st, n.sas(id) != "", failures(t, n))
		}
	}
}

// TestApprovalRefusedWhileOneWaits: while the user is asked about a code, no
// other approval of the pairing starts, and the refusal leaves the first one
// and the prepared operation as they are.
func TestApprovalRefusedWhileOneWaits(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	op, digest, j, id := startedApproval(t, tn, n)
	sas := n.sas(id)
	other := newNodeKeys(t, "other")
	granted := tn.relay.pairing(id)
	reopened(t, tn, id, pairing.Identity{Sign: other.signer.PublicKey(), Enc: other.enc.Public(), Name: "other"})
	ctx, cancel := context.WithTimeout(bg, 5*time.Second) // nobody reveals
	defer cancel()
	if _, err := n.d.approve(ctx, id); !errors.Is(err, errApproving) {
		t.Fatalf("on a terminal: %v", err)
	}
	second := mustPrepare(t, n, opSession(t, n), OpDeviceApprove, OpParams{})
	if _, err := n.d.confirmOp(ctx, strayPeer, second.ID, OpConfirm{Digest: mustView(t, n, second.ID).Digest, Step: 1}); !errors.Is(err, errApproving) {
		t.Fatalf("a second prepared one: %v", err)
	}
	if o, ok := storedOp(t, n, second.ID); !ok || o.Step != 0 {
		t.Fatalf("the second operation: %v %+v", ok, o)
	}
	if o, ok := storedOp(t, n, op.ID); !ok || o.Step != 1 || n.sas(id) != sas || tn.relay.pairing(id).State != api.PairingCommitted || failures(t, n) != 0 {
		t.Fatalf("the first approval: %v %+v, pairing %s, %d failures", ok, o, tn.relay.pairing(id).State, failures(t, n))
	}
	tn.relay.mu.Lock()
	tn.relay.pairings[id].state = granted
	tn.relay.mu.Unlock()
	res, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest, Step: 2, Accepted: true, SAS: sas})
	if err != nil || res.Approved == nil || res.Approved.DeviceID != j.id {
		t.Fatalf("the yes to the first: %+v %v", res, err)
	}
}

// TestApprovalsAtOnce: of two approvals of one pairing started together one
// runs, and the other is refused at once and not after it.
func TestApprovalsAtOnce(t *testing.T) {
	tn, n, clock := newOpNet(t, "alpha")
	_, jn, id := joinerFor(t, tn, "delta")
	ctx, cancel := context.WithTimeout(bg, 10*time.Second)
	defer cancel()
	refused := make(chan error, 2)
	shown := make(chan Approving, 2)
	for range 2 {
		go func() {
			ap, err := n.d.approve(ctx, id)
			if err != nil {
				refused <- err
				return
			}
			shown <- ap
		}()
	}
	if err := <-refused; !errors.Is(err, errApproving) {
		t.Fatalf("the second: %v", err)
	}
	revealWhenOffered(t, tn, jn, id) // only now can the first one end
	select {
	case ap := <-shown:
		if ap.SAS != n.sas(id) {
			t.Fatalf("shown %+v", ap)
		}
	case err := <-refused:
		t.Fatalf("the first: %v", err)
	}
	clock.add(maxSlot)
	if release, err := n.d.claimApproval(id); err != nil {
		t.Errorf("after the first expired: %v", err)
	} else {
		release()
	}
}

// TestConfirmWithoutABody: falar devices approve of an earlier release names
// no code, so its yes ends the pairing.
func TestConfirmWithoutABody(t *testing.T) {
	tn, n, _ := newOpNet(t, "alpha")
	j, jn, id := joinerFor(t, tn, "delta")
	approved(t, tn, n, jn, id)
	_, admin := serveNode(t, n, nil)
	if code, msg := call(t, admin, http.MethodPost, "/pairings/"+id+"/confirm", nil, nil); code != http.StatusNotFound || msg != errNotApproved.Error() {
		t.Fatalf("%d %s", code, msg)
	}
	if _, ok := tn.relay.chainState().Device(j.id); ok || tn.relay.pairing(id).State != api.PairingAborted {
		t.Fatalf("added %v, pairing %s", ok, tn.relay.pairing(id).State)
	}
}
