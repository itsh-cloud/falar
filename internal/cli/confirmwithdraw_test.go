package cli

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/api"
)

// withdrawOpHarness is withdrawHarness with a withdrawal waiting under
// W-K7Q2.
func withdrawOpHarness(t *testing.T, email string) *harness {
	t.Helper()
	h := withdrawHarness(t, email)
	v := opHarness(t, daemon.OpWithdraw).admin.ops[0]
	v.Code, v.HolderName, v.HolderDir, v.Proposed = "W-K7Q2", "", "", daemon.OpParams{}
	v.Facts = []daemon.OpFact{{Label: "Contract", Value: "falar account " + withdrawAccount + " at relay.falar.dev"}}
	h.admin.ops = []daemon.OpView{v}
	to := email
	if to == "" {
		to = "me@example.org"
	}
	h.admin.opResult = daemon.OpResult{Withdrawn: &api.Withdrawn{Account: withdrawAccount, ReceivedAt: withdrawnAt, DeleteAt: withdrawnAt.Add(72 * time.Hour), ReceiptTo: to}}
	return h
}

// TestConfirmWithdrawUsesWithdrawTexts: after the view, falar confirm shows
// and asks, byte for byte, what falar withdraw does with the same answers.
func TestConfirmWithdrawUsesWithdrawTexts(t *testing.T) {
	view := opHead("Withdraw from contract", "Contract: falar account "+withdrawAccount+" at relay.falar.dev\n")
	notSent := &daemonclient.Error{Status: http.StatusBadGateway, Text: "The relay is temporarily unavailable; try again later."}
	for _, c := range []struct {
		what, email       string
		final, paid       bool
		answers           []string
		err               error
		confirms, decline bool
	}{
		{what: "yes", email: "ada@example.org", answers: []string{"Ada Lovelace", "y"}, confirms: true},
		{what: "no stored address", answers: []string{"me@example.org", "", "y"}, confirms: true},
		{what: "a deletion for good", email: "ada@example.org", final: true, answers: []string{"", "y"}, confirms: true},
		{what: "a paid plan", email: "ada@example.org", paid: true, answers: []string{"", "y"}, confirms: true},
		{what: "no", email: "ada@example.org", answers: []string{"Ada", "n"}, decline: true},
		{what: "a name that is not valid", email: "ada@example.org", answers: []string{"Ada 2", "y"}},
		{what: "an address that is not valid", answers: []string{"nobody", "", "y"}},
		{what: "refused by the relay", email: "ada@example.org", answers: []string{"", "y"}, err: notSent, confirms: true},
		{what: "no answer", email: "ada@example.org", answers: []string{"", "y"}, err: errors.New("EOF"), confirms: true},
	} {
		plain, prepared := withdrawHarness(t, c.email), withdrawOpHarness(t, c.email)
		prepared.dirs = plain.dirs
		for _, h := range []*harness{plain, prepared} {
			h.admin.account.WithdrawalFinal = c.final
			if c.paid {
				h.admin.planReads = []planRead{{p: proPlan()}}
			}
			h.admin.withdrawErr, h.admin.confirmErr = c.err, c.err
			h.term.answer(c.answers...)
		}
		prepared.admin.opResult.Withdrawn.Final = c.final
		wantCode, wantOut := plain.run(nil, "withdraw")
		code, out := prepared.run(nil, "confirm", "w-k7q2")
		if want := view + plain.term.output(); code != wantCode || out != wantOut || prepared.term.output() != want {
			t.Errorf("%s: exit %d, want %d:\n%s\nterminal:\n%s\nwant:\n%s", c.what, code, wantCode, out, prepared.term.output(), want)
		}
		if len(prepared.admin.withdrawals) != 0 {
			t.Errorf("%s: sent past the operation", c.what)
		}
		if got := len(prepared.admin.confirms) == 1; got != c.confirms || (len(prepared.admin.declines) == 1) != c.decline {
			t.Errorf("%s: confirms %+v, declines %v", c.what, prepared.admin.confirms, prepared.admin.declines)
		}
		if c.confirms {
			w := plain.admin.withdrawals[0]
			if want := (opAnswer{opID, daemon.OpConfirm{Digest: "d1", Name: w.Name, Email: w.Email}}); prepared.admin.confirms[0] != want {
				t.Errorf("%s: confirmed %+v, want %+v", c.what, prepared.admin.confirms[0], want)
			}
		}
	}
}

func TestConfirmWithdrawFlushesTypeahead(t *testing.T) {
	h := withdrawOpHarness(t, "ada@example.org")
	h.term.onRead = func() error {
		h.term.mu.Lock()
		defer h.term.mu.Unlock()
		if h.term.lines == 1 {
			h.term.typeahead = []string{"Ada", "y"}
		}
		return nil
	}
	if code, _ := h.run(strings.NewReader("y\ny\n"), "confirm", "W-K7Q2"); code != 1 || len(h.admin.confirms) != 0 || !slices.Equal(h.admin.declines, []string{opID}) {
		t.Fatalf("exit %d, confirms %+v, declines %v", code, h.admin.confirms, h.admin.declines)
	}
}

// TestConfirmWithdrawNotRun: what the daemon refuses before it sends
// anything is never told as a withdrawal that may have arrived.
func TestConfirmWithdrawNotRun(t *testing.T) {
	for status, text := range map[int]string{
		http.StatusConflict: "the facts of this operation changed since it was prepared; prepare it again",
		http.StatusNotFound: "no such operation; it may have expired, or was confirmed or declined already",
	} {
		h := withdrawOpHarness(t, "ada@example.org")
		h.admin.confirmErr = &daemonclient.Error{Status: status, Text: text}
		h.term.answer("", "y")
		code, _ := h.run(nil, "confirm", "W-K7Q2")
		want := "[y/N] The withdrawal could not be sent (" + text + "). Nothing has changed.\nYou can also withdraw by email to hello@falar.dev.\n"
		if code != 1 || !strings.HasSuffix(h.term.output(), want) {
			t.Errorf("%d: exit %d\nterminal:\n%s", status, code, h.term.output())
		}
	}
}
