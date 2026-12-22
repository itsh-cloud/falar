package daemon

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
)

const opEmail = "ada@example.org"

func newWithdrawNet(t *testing.T, email string) (*testNet, *node, *testClock) {
	t.Helper()
	tn, n, clock := newOpNet(t, "alpha")
	tn.relay.setAccount(email, false)
	return tn, n, clock
}

func (f *fakeRelay) setAccount(email string, final bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.email, f.final = email, final
}

func TestPrepareWithdraw(t *testing.T) {
	tn, n, clock := newWithdrawNet(t, opEmail)
	s := opSession(t, n)
	op := mustPrepare(t, n, s, OpWithdraw, OpParams{Label: "x", Device: "y"})
	raw, err := json.Marshal(op)
	if err != nil || !strings.HasPrefix(op.Code, "W-") || strings.Contains(string(raw), "@") {
		t.Fatalf("prepared %s %v", raw, err)
	}
	if o, _ := storedOp(t, n, op.ID); string(o.Params) != "{}" {
		t.Fatalf("stored parameters %s", o.Params)
	}
	v := mustView(t, n, op.Code)
	host := strings.TrimPrefix(tn.relay.srv.URL, "http://")
	if !slices.Equal(v.Facts, []OpFact{{"Contract", "falar account " + tn.account + " at " + host}, {"Receipt", opEmail}}) || len(v.Chosen) != 0 {
		t.Fatalf("view %+v", v)
	}
	_, err = prepare(n, s, OpWithdraw, OpParams{})
	refusedWith(t, "a second within the hour", err, http.StatusTooManyRequests, "a withdrawal was prepared from this session in the last hour")
	if _, err := n.d.declineOp(bg, opPeer, op.ID, OpDecline{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedOp(t, n, op.ID); ok || opEvents(t, n, s, OpWithdraw, store.OpDeclined) != 1 {
		t.Fatal("a closed dialog left the withdrawal or did not count")
	}
	clock.add(time.Hour + 2*time.Second)
	tn.relay.setAccount("", false)
	if v := mustView(t, n, mustPrepare(t, n, s, OpWithdraw, OpParams{}).ID); v.Facts[1].Value != "none stored" {
		t.Fatalf("without an address: %+v", v)
	}
	if tn.relay.withdrawCount() != 0 {
		t.Fatal("something was sent")
	}
}

func TestConfirmWithdraw(t *testing.T) {
	tn, n, _ := newWithdrawNet(t, "")
	op := mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{})
	for _, r := range []OpConfirm{{Name: "Ada 2"}, {Email: "nobody"}} {
		_, err := confirm(t, n, op, r)
		refusedWith(t, "a withdrawal the relay would refuse", err, http.StatusBadRequest, "")
	}
	tn.relay.mu.Lock()
	tn.relay.withdrawn = &api.Withdrawn{Account: tn.account, ReceivedAt: time.Now(), DeleteAt: time.Now().Add(72 * time.Hour), ReceiptTo: opEmail}
	tn.relay.mu.Unlock()
	res, err := confirm(t, n, op, OpConfirm{Name: "Ada", Email: opEmail})
	if err != nil || res.Withdrawn == nil || res.Withdrawn.ReceiptTo != opEmail {
		t.Fatalf("%+v %v", res, err)
	}
	tn.relay.mu.Lock()
	sent := slices.Clone(tn.relay.withdrawals)
	tn.relay.mu.Unlock()
	if !slices.Equal(sent, []api.Withdraw{{Name: "Ada", Email: opEmail}}) {
		t.Fatalf("sent %+v", sent)
	}
	if log := n.log.String(); strings.Contains(log, opEmail) || strings.Contains(log, "Ada") {
		t.Fatalf("the log names the user:\n%s", log)
	}
}

// TestWithdrawPreparedTwice: of two sessions' withdrawals the first ends
// the contract, and the other sends nothing after it.
func TestWithdrawPreparedTwice(t *testing.T) {
	tn, n, _ := newWithdrawNet(t, opEmail)
	first, second := mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{}), mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{})
	digest := mustView(t, n, second.ID).Digest
	if _, err := confirm(t, n, first, OpConfirm{}); err != nil {
		t.Fatal(err)
	}
	_, err := n.d.confirmOp(bg, strayPeer, second.ID, OpConfirm{Digest: digest})
	refusedWith(t, "the second", err, http.StatusUnauthorized, StateTokenRevoked)
	_, err = prepare(n, opSession(t, n), OpWithdraw, OpParams{})
	refusedWith(t, "one prepared after the withdrawal", err, http.StatusUnauthorized, StateTokenRevoked)
	if got := tn.relay.withdrawCount(); got != 1 {
		t.Fatalf("%d withdrawals sent", got)
	}
}

// TestWithdrawAccountChanged: the user decides on the address and on
// whether a login can still stop the deletion, so a change of either ends
// the operation.
func TestWithdrawAccountChanged(t *testing.T) {
	for what, change := range map[string]func(*fakeRelay){
		"another address":     func(f *fakeRelay) { f.setAccount("eve@example.org", false) },
		"no address":          func(f *fakeRelay) { f.setAccount("", false) },
		"a deletion for good": func(f *fakeRelay) { f.setAccount(opEmail, true) },
	} {
		tn, n, _ := newWithdrawNet(t, opEmail)
		op := mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{})
		digest := mustView(t, n, op.ID).Digest
		change(tn.relay)
		_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest})
		refusedWith(t, what, err, http.StatusConflict, "changed since it was prepared")
		if _, ok := storedOp(t, n, op.ID); ok || tn.relay.withdrawCount() != 0 {
			t.Errorf("%s: still there %v, or sent", what, ok)
		}
	}
	tn, n, _ := newWithdrawNet(t, opEmail)
	op := mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{})
	digest := mustView(t, n, op.ID).Digest
	tn.relay.setRaw(api.PathAccount, "{")
	_, err := n.d.confirmOp(bg, strayPeer, op.ID, OpConfirm{Digest: digest})
	refusedWith(t, "a relay that does not answer", err, http.StatusBadGateway, "the relay could not be reached")
	if _, ok := storedOp(t, n, op.ID); !ok || tn.relay.withdrawCount() != 0 {
		t.Fatal("the operation is gone, or was sent")
	}
	if w, err := n.d.opWaits(bg, opPeer, op.ID, OpWaitingReq{Session: storedSession(t, n, op.ID)}); err != nil || !w.Waiting {
		t.Fatalf("a relay that does not answer ended it: %+v %v", w, err)
	}
}

func TestWithdrawOpRoutesRefuse(t *testing.T) {
	tn, n, _ := newWithdrawNet(t, opEmail)
	op := mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{})
	refuseOpRoutes(t, n, belowHarness(t, n), op)
	if tn.relay.withdrawCount() != 0 {
		t.Fatal("a refused request withdrew")
	}
}

// TestWithdrawNoDialogAnswer: the falar mcp whose dialog answers count for
// any other operation cannot confirm a withdrawal with one.
func TestWithdrawNoDialogAnswer(t *testing.T) {
	tn, n, _ := newWithdrawNet(t, opEmail)
	op := mustPrepare(t, n, opSession(t, n), OpWithdraw, OpParams{})
	r := OpConfirm{Digest: mustView(t, n, op.ID).Digest, Dialog: true}
	_, err := n.d.confirmOp(bg, opPeer, op.ID, r)
	refusedWith(t, "a dialog answer", err, http.StatusForbidden, TextRefused)
	if _, ok := storedOp(t, n, op.ID); !ok || tn.relay.withdrawCount() != 0 {
		t.Fatal("the operation is gone, or was sent")
	}
	if _, err := confirm(t, n, op, OpConfirm{}); err != nil || tn.relay.withdrawCount() != 1 {
		t.Fatalf("in a terminal: %v", err)
	}
}

func storedSession(t *testing.T, n *node, op string) string {
	t.Helper()
	o, ok := storedOp(t, n, op)
	if !ok {
		t.Fatal("no operation")
	}
	return o.SessionID
}

// One that ran still counts toward the limit of one an hour.
func TestWithdrawRanCountsForTheHour(t *testing.T) {
	_, n, _ := newWithdrawNet(t, opEmail)
	s := opSession(t, n)
	if _, err := confirm(t, n, mustPrepare(t, n, s, OpWithdraw, OpParams{}), OpConfirm{}); err != nil {
		t.Fatal(err)
	}
	if opEvents(t, n, s, OpWithdraw, store.OpRan) != 1 || opEvents(t, n, s, OpWithdraw, store.OpPrepared) != 0 {
		t.Fatal("the withdrawal still counts among the five")
	}
	_, err := prepare(n, s, OpWithdraw, OpParams{})
	refusedWith(t, "a second within the hour", err, http.StatusTooManyRequests, "a withdrawal was prepared from this session in the last hour")
}
