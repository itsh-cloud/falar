package cli

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

func (f *fakeAdmin) Account(context.Context) (api.Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accountReads++
	return f.account, f.accountErr
}

func (f *fakeAdmin) Withdraw(_ context.Context, w api.Withdraw) (api.Withdrawn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawals = append(f.withdrawals, w)
	if f.onWithdraw != nil {
		f.onWithdraw()
	}
	if f.withdrawErr != nil {
		return api.Withdrawn{}, f.withdrawErr
	}
	to := w.Email
	if to == "" {
		to = f.account.Email
	}
	return api.Withdrawn{Account: f.account.ID, ReceivedAt: withdrawnAt, DeleteAt: withdrawnAt.Add(72 * time.Hour), ReceiptTo: to,
		Final: f.account.WithdrawalFinal}, nil
}

const withdrawAccount = "0123456789abcdef0123456789abcdef"

var withdrawnAt = time.Date(2026, 12, 20, 9, 30, 0, 0, time.FixedZone("CET", 3600))

// withdrawHarness is a logged-in device of an account with address, on
// the relay relay.falar.dev.
func withdrawHarness(t *testing.T, email string) *harness {
	t.Helper()
	h := newHarness(t, nil)
	if err := paths.SaveCredentials(h.dirs, paths.Credentials{Relay: "https://relay.falar.dev", Account: withdrawAccount,
		DeviceID: devicekey.ID{7}, DeviceToken: "fdt_" + strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	h.admin.account = api.Account{ID: withdrawAccount, Email: email}
	return h
}

const (
	withdrawEffectsText = "When you confirm:\n" +
		"  The relay records your statement and mails you a receipt with its date and time.\n" +
		"  Your contract ends when the relay receives your statement, and falar stops\n" +
		"  working on all your devices at once.\n" +
		"  Your account and its data (devices, device chain, sessions, queued messages,\n" +
		"  files and links) are deleted 72 hours after receipt at the earliest. The relay\n" +
		"  can postpone this, to 14 days after receipt at most. The receipt names both\n" +
		"  times and the reasons.\n" +
		"  Until the deletion you can stop it by logging in again with \"falar login\".\n" +
		"  That is a new contract: you accept the limits and agree to the terms again.\n" +
		"  You pay nothing and owe nothing.\n" +
		"  If the 14-day withdrawal period is over, or you are not a consumer, this ends\n" +
		"  your contract with immediate effect in the same way.\n\n"
	withdrawHead = "Withdraw from contract (Vertrag widerrufen)\n\n" +
		"You are about to withdraw from your contract for falar.\n" +
		"  Contract:  falar account " + withdrawAccount + " at relay.falar.dev\n"
	withdrawNoChange = "Nothing was sent. Your contract and your account are unchanged.\n"
)

// An account that cancelled a deletion within the last 30 days is told
// before the confirmation, and after it, that no login cancels this one.
func TestWithdrawFinal(t *testing.T) {
	h := withdrawHarness(t, "ada@example.org")
	h.admin.account.WithdrawalFinal = true
	h.term.answer("", "y")
	if code, out := h.run(nil, "withdraw"); code != 0 || out != "" {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	effects := strings.Replace(withdrawEffectsText,
		"  Until the deletion you can stop it by logging in again with \"falar login\".\n"+
			"  That is a new contract: you accept the limits and agree to the terms again.\n",
		"  This deletion cannot be stopped by logging in again: a login to this account\n"+
			"  already stopped a deletion less than 30 days ago (see the section on termination\n  in the terms).\n"+
			"  After the deletion you can sign up again; the new account starts empty.\n", 1)
	want := effects +
		"Confirm withdrawal [y/N] " +
		"Withdrawal received at 2026-12-20T08:30:00Z (UTC). The receipt goes to ada@example.org.\n" +
		"falar has stopped working on all your devices.\n" +
		"Your account and its data will be deleted after 2026-12-23T08:30:00Z (UTC), never earlier.\n" +
		"This deletion cannot be stopped by logging in again (see the section on termination in the terms). Until it runs, the relay accepts no login to this account.\n" +
		"The relay can postpone the deletion, to 14 days after receipt at most; the receipt names the reasons.\n" +
		"After the deletion you can sign up again with \"falar login\"; the new account starts without this one's data.\n" +
		"After that time you can remove falar from this machine: \"falar setup --remove\", then delete the data directory:\n" +
		"  " + h.dirs.Data + "\n"
	if got := h.term.output(); effects == withdrawEffectsText || !strings.HasSuffix(got, want) {
		t.Errorf("terminal:\n%s\nwant it to end with:\n%s", got, want)
	}
}

func TestWithdraw(t *testing.T) {
	t.Run("stored address", func(t *testing.T) {
		h := withdrawHarness(t, "ada@example.org")
		h.term.answer("Ada Lovelace", "y")
		code, out := h.run(nil, "withdraw")
		if code != 0 || out != "" {
			t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
		}
		want := withdrawHead +
			"  Receipt:   by email to ada@example.org\n\n" +
			"Your name, as it should appear on the receipt (optional): \n" +
			"Your withdrawal statement:\n" +
			"  I withdraw from my contract for falar.\n" +
			"  Name:      Ada Lovelace\n" +
			"  Contract:  falar account " + withdrawAccount + " at relay.falar.dev\n" +
			"  Receipt:   by email to ada@example.org\n\n" +
			withdrawEffectsText +
			"Confirm withdrawal [y/N] " +
			"Withdrawal received at 2026-12-20T08:30:00Z (UTC). The receipt goes to ada@example.org.\n" +
			"falar has stopped working on all your devices.\n" +
			"Your account and its data will be deleted after 2026-12-23T08:30:00Z (UTC), never earlier.\n" +
			"To stop the deletion, log in again before then: falar login\n" +
			"  (a new contract: you accept the limits and agree to the terms again)\n" +
			"The relay can postpone the deletion, to 14 days after receipt at most; the receipt names the reasons.\n" +
			"Until then, keep falar's data directory if you might log in again; it holds this device's keys:\n" +
			"  " + h.dirs.Data + "\n" +
			"After that time you can remove falar from this machine: \"falar setup --remove\", then delete the data directory.\n"
		if got := h.term.output(); got != want {
			t.Errorf("terminal:\n%s\nwant:\n%s", got, want)
		}
		if len(h.admin.withdrawals) != 1 || h.admin.withdrawals[0] != (api.Withdraw{Name: "Ada Lovelace"}) {
			t.Errorf("withdrawals %+v", h.admin.withdrawals)
		}
	})
	t.Run("no stored address", func(t *testing.T) {
		h := withdrawHarness(t, "")
		h.term.answer("me@example.org", "", "y")
		code, out := h.run(nil, "withdraw")
		if code != 0 {
			t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
		}
		want := withdrawHead +
			"Email address for the receipt: \n" +
			"Your name, as it should appear on the receipt (optional): \n" +
			"Your withdrawal statement:\n" +
			"  I withdraw from my contract for falar.\n" +
			"  Name:      not given\n" +
			"  Contract:  falar account " + withdrawAccount + " at relay.falar.dev\n" +
			"  Receipt:   by email to me@example.org\n\n" +
			withdrawEffectsText +
			"Confirm withdrawal [y/N] " +
			"Withdrawal received at 2026-12-20T08:30:00Z (UTC). The receipt goes to me@example.org.\n"
		if got := h.term.output(); !strings.HasPrefix(got, want) {
			t.Errorf("terminal:\n%s\nwant it to start with:\n%s", got, want)
		}
		if len(h.admin.withdrawals) != 1 || h.admin.withdrawals[0] != (api.Withdraw{Email: "me@example.org"}) {
			t.Errorf("withdrawals %+v", h.admin.withdrawals)
		}
	})
}

// Every step before the confirmation can end the command, and none of them
// sends anything.
func TestWithdrawRefusedSendsNothing(t *testing.T) {
	for name, c := range map[string]struct {
		email   string
		answers []string
	}{
		"no":                 {"ada@example.org", []string{"Ada", "n"}},
		"empty confirm":      {"ada@example.org", []string{"Ada", ""}},
		"yes spelt out":      {"ada@example.org", []string{"Ada", "yes"}},
		"name too long":      {"ada@example.org", []string{strings.Repeat("n", api.MaxWithdrawName+1), "y"}},
		"name with escape":   {"ada@example.org", []string{"Ada\x1b[2K", "y"}},
		"no receipt":         {"", []string{"", "Ada", "y"}},
		"receipt not email":  {"", []string{"not an address", "Ada", "y"}},
		"name with a link":   {"ada@example.org", []string{"Ada https://evil.example", "y"}},
		"name with a digit":  {"ada@example.org", []string{"Ada 2", "y"}},
		"name with a domain": {"ada@example.org", []string{"pay.example now", "y"}},
		"receipt no dot":     {"", []string{"me@localhost", "Ada", "y"}},
		"receipt ip":         {"", []string{"me@[127.0.0.1]", "Ada", "y"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := withdrawHarness(t, c.email)
			h.term.answer(c.answers...)
			code, out := h.run(nil, "withdraw")
			if code != 1 || out != "" || !strings.HasSuffix(h.term.output(), withdrawNoChange) {
				t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
			}
			field := map[bool]string{true: "The name is not valid: it may hold only letters, spaces and . ' -, a . only before a space or at the end, and at most 200 bytes.\n" + withdrawNoChange,
				false: "The receipt address is not valid: it needs a name, an @ and a domain with a dot, like ada@example.org.\n" + withdrawNoChange}
			if bad := strings.HasPrefix(name, "name"); (bad || strings.HasPrefix(name, "receipt") || name == "no receipt") && !strings.HasSuffix(h.term.output(), field[bad]) {
				t.Errorf("the refusal does not name the field:\n%s", h.term.output())
			}
			if len(h.admin.withdrawals) != 0 {
				t.Errorf("sent %+v", h.admin.withdrawals)
			}
		})
	}
	t.Run("interrupted", func(t *testing.T) {
		h := withdrawHarness(t, "ada@example.org")
		h.term.block = true
		ctx, cancel := context.WithCancel(context.Background())
		h.term.onRead = func() error { cancel(); return nil }
		if code, out := h.runCtx(ctx, nil, "withdraw"); code != 130 {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		if len(h.admin.withdrawals) != 0 {
			t.Errorf("sent %+v", h.admin.withdrawals)
		}
	})
	t.Run("typed ahead", func(t *testing.T) {
		for _, ahead := range [][]string{{"y", "y"}, {"Ada", "y"}} {
			h := withdrawHarness(t, "ada@example.org")
			// Both lines are typed while the name is asked for; the
			// second would answer the confirmation.
			h.term.onRead = func() error {
				h.term.mu.Lock()
				defer h.term.mu.Unlock()
				if h.term.lines == 1 {
					h.term.typeahead = []string{ahead[0], ahead[1]}
				}
				return nil
			}
			if code, _ := h.run(nil, "withdraw"); code != 1 || len(h.admin.withdrawals) != 0 {
				t.Fatalf("%q: exit %d, sent %+v", ahead, code, h.admin.withdrawals)
			}
		}
	})
}

func TestWithdrawNeedsTerminal(t *testing.T) {
	h := withdrawHarness(t, "ada@example.org")
	h.noTerm = true
	code, out := h.run(strings.NewReader("Ada\ny\n"), "withdraw")
	if code != 1 || !strings.Contains(out, daemon.TextRefused) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if h.admin.accountReads != 0 || len(h.admin.withdrawals) != 0 {
		t.Errorf("reached the daemon: %d reads, %+v", h.admin.accountReads, h.admin.withdrawals)
	}
}

func TestWithdrawNoAutoAnswer(t *testing.T) {
	h := withdrawHarness(t, "ada@example.org")
	for _, k := range []string{"FALAR_YES", "FALAR_WITHDRAW", "YES", "CI"} {
		h.env[k] = "y"
	}
	if code, _ := h.run(strings.NewReader("Ada\ny\n"), "withdraw"); code != 1 || len(h.admin.withdrawals) != 0 {
		t.Fatalf("exit %d, sent %+v", code, h.admin.withdrawals)
	}
	for _, flag := range []string{"--yes", "-y", "--name=Ada"} {
		if code, out := h.run(nil, "withdraw", flag); code != 2 {
			t.Errorf("%s: exit %d:\n%s", flag, code, out)
		}
	}
	if len(h.admin.withdrawals) != 0 {
		t.Errorf("sent %+v", h.admin.withdrawals)
	}
}

func TestWithdrawNotLoggedIn(t *testing.T) {
	const line = `This device is not logged in. If you have already withdrawn, your withdrawal stands: the receipt mail names the deletion time. ` +
		`Otherwise run "falar withdraw" on a logged-in device, or withdraw by email to hello@falar.dev.` + "\n"
	h := newHarness(t, nil)
	code, out := h.run(nil, "withdraw")
	if code != 1 || out != "" || h.term.output() != line || h.admin.accountReads != 0 {
		t.Fatalf("no credentials: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	for name, err := range map[string]error{
		"not set up":    &daemonclient.Error{Status: http.StatusServiceUnavailable, Text: daemon.StateNotSetUp},
		"token refused": &daemonclient.Error{Status: http.StatusUnauthorized, Text: daemon.StateTokenRevoked},
	} {
		h := withdrawHarness(t, "ada@example.org")
		h.admin.accountErr = err
		code, out := h.run(nil, "withdraw")
		if code != 1 || out != "" || h.term.output() != line {
			t.Errorf("%s: exit %d:\n%s\nterminal:\n%s", name, code, out, h.term.output())
		}
		h = withdrawHarness(t, "ada@example.org")
		h.admin.withdrawErr = err
		h.term.answer("", "y")
		code, _ = h.run(nil, "withdraw")
		if code != 1 || !strings.HasSuffix(h.term.output(), "[y/N] "+line) {
			t.Errorf("%s at the withdrawal: exit %d\nterminal:\n%s", name, code, h.term.output())
		}
	}
}

func TestWithdrawRelayRefuses(t *testing.T) {
	const want = "The withdrawal could not be sent (The relay is temporarily unavailable; try again later). Nothing has changed.\n" +
		"You can also withdraw by email to hello@falar.dev.\n"
	refusal := &daemonclient.Error{Status: http.StatusBadGateway, Text: api.Error{Code: api.CodeUnavailable}.Text()}
	h := withdrawHarness(t, "ada@example.org")
	h.admin.accountErr = refusal
	if code, out := h.run(nil, "withdraw"); code != 1 || out != "" || h.term.output() != want {
		t.Fatalf("account: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	h = withdrawHarness(t, "ada@example.org")
	h.admin.withdrawErr = refusal
	h.term.answer("", "y")
	if code, _ := h.run(nil, "withdraw"); code != 1 || !strings.HasSuffix(h.term.output(), "[y/N] "+want) {
		t.Fatalf("withdrawal: exit %d\nterminal:\n%s", code, h.term.output())
	}
	h = withdrawHarness(t, "ada@example.org")
	h.admin.withdrawErr = &daemonclient.Error{Status: http.StatusBadRequest, Text: "malformed request"}
	h.term.answer("", "y")
	if code, _ := h.run(nil, "withdraw"); code != 1 || !strings.Contains(h.term.output(), "could not be sent (malformed request). Nothing has changed.\n") {
		t.Fatalf("refused by the daemon: exit %d\nterminal:\n%s", code, h.term.output())
	}
}

// Once the request has left the command, a failure that is not a refusal
// may hide a withdrawal the relay received.
func TestWithdrawNoAnswer(t *testing.T) {
	noAnswer := func(why, to string) string {
		return "No answer from the relay (" + why + "), so it is open whether your withdrawal arrived.\n" +
			"If it arrived, a receipt with the time of receipt and the deletion time goes to " + to + ", and this device is no longer logged in.\n" +
			"If no receipt arrives and this device still works, nothing has changed. If in doubt, write to hello@falar.dev.\n"
	}
	for name, c := range map[string]struct {
		err  error
		why  string
		mail string
	}{
		"relay connection":  {&daemonclient.Error{Status: http.StatusGatewayTimeout, Text: "the connection failed"}, "the connection failed", "ada@example.org"},
		"relay internal":    {&daemonclient.Error{Status: http.StatusGatewayTimeout, Text: api.Error{Code: api.CodeInternal}.Text()}, "The relay failed to handle the request", "ada@example.org"},
		"daemon failed":     {&daemonclient.Error{Status: http.StatusInternalServerError, Text: "internal error, see the daemon log"}, "internal error, see the daemon log", "ada@example.org"},
		"daemon connection": {errors.New(`Post "http://falar/account/withdraw": EOF`), "the falar daemon did not answer", "ada@example.org"},
		"entered address":   {errors.New("EOF"), "the falar daemon did not answer", ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := withdrawHarness(t, c.mail)
			h.admin.withdrawErr = c.err
			to := c.mail
			if to == "" {
				to = "me@example.org"
				h.term.answer(to)
			}
			h.term.answer("", "y")
			code, out := h.run(nil, "withdraw")
			if code != 1 || out != "" || !strings.HasSuffix(h.term.output(), "[y/N] "+noAnswer(c.why, to)) {
				t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
			}
		})
	}
	t.Run("interrupted", func(t *testing.T) {
		h := withdrawHarness(t, "ada@example.org")
		ctx, cancel := context.WithCancel(context.Background())
		h.admin.onWithdraw = cancel
		h.admin.withdrawErr = context.Canceled
		h.term.answer("", "y")
		if code, _ := h.runCtx(ctx, nil, "withdraw"); code != 130 || !strings.HasSuffix(h.term.output(), "[y/N] "+noAnswer("interrupted", "ada@example.org")) {
			t.Fatalf("exit %d\nterminal:\n%s", code, h.term.output())
		}
	})
}

func TestWithdrawEscapesRelayStrings(t *testing.T) {
	h := withdrawHarness(t, "ada@example.org\x1b]52;c;x\x07")
	h.admin.account.ID = "acct\x1b[2K"
	h.term.answer("", "y")
	h.run(nil, "withdraw")
	out := h.term.output()
	for i := 0; i < len(out); i++ {
		if b := out[i]; b < 0x20 && b != '\n' {
			t.Fatalf("raw control byte %#x in:\n%q", b, out)
		}
	}
}

func TestUsageNamesWithdraw(t *testing.T) {
	h := newHarness(t, nil)
	if _, out := h.run(nil); !strings.Contains(out, "\n  withdraw                         Withdraw from contract here\n") {
		t.Errorf("usage:\n%s", out)
	}
}
