package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
)

// The labels follow Art. 11a of Directive 2011/83/EU; the texts are the
// approved wording and change only with it. The 72 hours and the 14-day
// cap are fixed by the terms version.
const (
	withdrawNotLoggedIn = `This device is not logged in. If you have already withdrawn, your withdrawal stands: the receipt mail names the deletion time. Otherwise run "falar withdraw" on a logged-in device, or withdraw by email to hello@falar.dev.`
	withdrawUnchanged   = "Nothing was sent. Your contract and your account are unchanged."
	withdrawStatement   = "I withdraw from my contract for falar."
	withdrawEffects     = "When you confirm:\n" +
		"  The relay records your statement and mails you a receipt with its date and time.\n" +
		"  Your contract ends when the relay receives your statement, and falar stops\n" +
		"  working on all your devices at once.\n" +
		"  Your account and its data (devices, device chain, sessions, queued messages,\n" +
		"  files and links) are deleted 72 hours after receipt at the earliest. The relay\n" +
		"  can postpone this, to 14 days after receipt at most. The receipt names both\n" +
		"  times and the reasons.\n"
	withdrawCancelable = "  Until the deletion you can stop it by logging in again with \"falar login\".\n" +
		"  That is a new contract: you accept the limits and agree to the terms again.\n"
	withdrawFinalEffect = "  This deletion cannot be stopped by logging in again: a login to this account\n" +
		"  already stopped a deletion less than 30 days ago (see the section on termination\n" +
		"  in the terms).\n" +
		"  After the deletion you can sign up again; the new account starts empty.\n"
	withdrawFree     = "  You pay nothing and owe nothing.\n"
	withdrawFreePaid = "  The withdrawal itself costs nothing.\n"
	withdrawCosts    = "  If the 14-day withdrawal period is over, or you are not a consumer, this ends\n" +
		"  your contract with immediate effect in the same way.\n"
)

// withdraw runs falar withdraw: the account withdraws from its contract,
// and the relay deletes it. Every answer comes from the controlling
// terminal, which is opened before anything else runs, and the withdrawal
// goes out only after its confirmation there. There is no flag or
// environment variable that answers for the user.
func (c *CLI) withdraw(ctx context.Context) error {
	term, err := c.terminal()
	if err != nil {
		return errUserOnly
	}
	defer func() { _ = term.Close() }()
	creds, err := c.withdrawLogin(term)
	if err != nil {
		return err
	}
	if err := c.checkTerminal(ctx); err != nil {
		return withdrawalUnsent(term, err)
	}
	a, err := c.admin()
	if err != nil {
		return withdrawalUnsent(term, err)
	}
	acct, err := a.Account(ctx)
	if err != nil {
		return withdrawalUnsent(term, err)
	}
	req, ok, err := askWithdrawal(ctx, term, acct, creds, c.withdrawalPlan(ctx, a))
	if err != nil {
		return err
	}
	if !ok {
		return errShown
	}
	w, err := a.Withdraw(ctx, req)
	return c.reportWithdrawal(ctx, term, w, err, cmp.Or(acct.Email, req.Email))
}

// withdrawLogin loads the stored login, and says what to do without one.
func (c *CLI) withdrawLogin(term terminal) (paths.Credentials, error) {
	creds, err := paths.LoadCredentials(c.Dirs)
	if errors.Is(err, paths.ErrNoCredentials) {
		term.Printf("%s\n", termStyles(term).bad(withdrawNotLoggedIn))
		return creds, errShown
	}
	return creds, err
}

// withdrawalUnsent ends a withdrawal that err kept from being sent.
func withdrawalUnsent(term terminal, err error) error {
	if refusedCaller(err) {
		return err
	}
	st := termStyles(term)
	if notLoggedIn(err) {
		term.Printf("%s\n", st.bad(withdrawNotLoggedIn))
	} else {
		term.Printf("%s\n", st.bad("The withdrawal could not be sent ("+strings.TrimSuffix(escape(err.Error()), ".")+"). Nothing has changed.\n"+
			"You can also withdraw by email to hello@falar.dev."))
	}
	return errShown
}

// askWithdrawal shows the withdrawal of acct, asks for what it needs and
// for its confirmation, and reports whether the user confirmed it. An
// entry that is not valid ends it with errShown. plan is withdrawalPlan's
// text.
func askWithdrawal(ctx context.Context, term terminal, acct api.Account, creds paths.Credentials, plan string) (api.Withdraw, bool, error) {
	st := termStyles(term)
	contract := "falar account " + escape(acct.ID) + " at " + escape(daemon.RelayHost(creds.Relay))
	term.Printf("%s\n\nYou are about to withdraw from your contract for falar.\n  Contract:  %s\n",
		st.head("Withdraw from contract (Vertrag widerrufen)"), contract)
	req := api.Withdraw{}
	var err error
	receipt := acct.Email
	if receipt == "" {
		if req.Email, err = askOn(ctx, term, "Email address for the receipt: "); err != nil {
			return req, false, err
		}
		if req.Email == "" || daemon.CheckWithdraw(api.Withdraw{Email: req.Email}) != nil {
			term.Printf("%s\n%s\n", st.bad("The receipt address is not valid: it needs a name, an @ and a domain with a dot, like ada@example.org."), st.warn(withdrawUnchanged))
			return req, false, errShown
		}
		receipt = req.Email
	} else {
		term.Printf("  Receipt:   by email to %s\n", escape(receipt))
	}
	term.Printf("\n")
	if req.Name, err = askOn(ctx, term, "Your name, as it should appear on the receipt (optional): "); err != nil {
		return req, false, err
	}
	if daemon.CheckWithdraw(api.Withdraw{Name: req.Name}) != nil {
		term.Printf("%s\n%s\n", st.bad(fmt.Sprintf("The name is not valid: it may hold only letters, spaces and . ' -, a . only before a space or at the end, and at most %d bytes.", api.MaxWithdrawName)),
			st.warn(withdrawUnchanged))
		return req, false, errShown
	}
	name := escape(req.Name)
	if name == "" {
		name = "not given"
	}
	term.Printf("\nYour withdrawal statement:\n  %s\n  Name:      %s\n  Contract:  %s\n  Receipt:   by email to %s\n\n%s\n",
		withdrawStatement, name, contract, escape(receipt), withdrawEffectsFor(acct.WithdrawalFinal, plan))
	ok, err := confirmOn(ctx, term, "Confirm withdrawal")
	if err == nil && !ok {
		term.Printf("%s\n", st.warn(withdrawUnchanged))
	}
	return req, ok, err
}

// reportWithdrawal shows what became of a confirmed withdrawal: the
// relay's answer w, or err. Receipt is where its receipt goes.
func (c *CLI) reportWithdrawal(ctx context.Context, term terminal, w api.Withdrawn, err error, receipt string) error {
	st := termStyles(term)
	if err != nil {
		if notLoggedIn(err) || refused(err) {
			return withdrawalUnsent(term, err)
		}
		term.Printf("%s\n", st.warn("No answer from the relay ("+strings.TrimSuffix(noAnswerReason(ctx, err), ".")+"), so it is open whether your withdrawal arrived.\n"+
			"If it arrived, a receipt with the time of receipt and the deletion time goes to "+escape(receipt)+", and this device is no longer logged in.\n"+
			"If no receipt arrives and this device still works, nothing has changed. If in doubt, write to hello@falar.dev."))
		return errShown
	}
	term.Printf("%s\n", st.ok("Withdrawal received at "+w.ReceivedAt.UTC().Format(time.RFC3339)+" (UTC). The receipt goes to "+escape(w.ReceiptTo)+"."))
	deleteAt, data := w.DeleteAt.UTC().Format(time.RFC3339), escape(c.Dirs.Data)
	if w.Final {
		term.Printf("falar has stopped working on all your devices.\n"+
			"Your account and its data will be deleted after %s (UTC), never earlier.\n"+
			"This deletion cannot be stopped by logging in again (see the section on termination in the terms). Until it runs, the relay accepts no login to this account.\n"+
			"The relay can postpone the deletion, to 14 days after receipt at most; the receipt names the reasons.\n"+
			"After the deletion you can sign up again with \"falar login\"; the new account starts without this one's data.\n"+
			"After that time you can remove falar from this machine: \"falar setup --remove\", then delete the data directory:\n"+
			"  %s\n", deleteAt, data)
		return nil
	}
	term.Printf("falar has stopped working on all your devices.\n"+
		"Your account and its data will be deleted after %s (UTC), never earlier.\n"+
		"To stop the deletion, log in again before then: falar login\n"+
		"  (a new contract: you accept the limits and agree to the terms again)\n"+
		"The relay can postpone the deletion, to 14 days after receipt at most; the receipt names the reasons.\n"+
		"Until then, keep falar's data directory if you might log in again; it holds this device's keys:\n"+
		"  %s\n"+
		"After that time you can remove falar from this machine: \"falar setup --remove\", then delete the data directory.\n",
		deleteAt, data)
	return nil
}

// withdrawEffectsFor is the confirmation step's effects text, for an
// account whose withdrawal a login cannot cancel when final, with plan as
// withdrawalPlan says it.
func withdrawEffectsFor(final bool, plan string) string {
	text := withdrawEffects
	if final {
		text += withdrawFinalEffect
	} else {
		text += withdrawCancelable
	}
	if plan == "" {
		return text + withdrawFree + withdrawCosts
	}
	text += plan
	if !final {
		text += withdrawPlanGone
	}
	return text + withdrawFreePaid + withdrawCosts
}

// noAnswerReason is why a withdrawal that left this command got no answer.
func noAnswerReason(ctx context.Context, err error) string {
	var de *daemonclient.Error
	switch {
	case errors.As(err, &de):
		return escape(de.Text)
	case ctx.Err() != nil:
		return "interrupted"
	}
	return "the falar daemon did not answer"
}

// refused reports whether the daemon answered that the withdrawal was not
// sent or the relay refused it: a check before sending (400, 403, and for a
// prepared one 404 and 409) or a relay error code (502). Any other failure
// after the request left this command may hide a withdrawal the relay
// received.
func refused(err error) bool {
	var de *daemonclient.Error
	if !errors.As(err, &de) {
		return false
	}
	switch de.Status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusBadGateway:
		return true
	}
	return false
}

// notLoggedIn reports whether the daemon refused an account request
// because this device has no login, or the relay no longer takes its
// token.
func notLoggedIn(err error) bool {
	var de *daemonclient.Error
	return errors.As(err, &de) && (de.Status == http.StatusUnauthorized || de.Text == daemon.StateNotSetUp)
}
