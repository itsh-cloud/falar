package cli

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// planRead is one answer to a read of the plan.
type planRead struct {
	p   api.Plan
	err error
}

func (f *fakeAdmin) Plan(context.Context) (api.Plan, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plans++
	if len(f.planReads) == 0 {
		return api.Plan{}, &daemonclient.Error{Status: http.StatusNotFound, Text: daemon.TextNoPlans}
	}
	r := f.planReads[min(f.plans, len(f.planReads))-1]
	return r.p, r.err
}

func (f *fakeAdmin) PlanCheckout(_ context.Context, r api.PlanCheckout) (api.PlanPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkouts = append(f.checkouts, r)
	if n := len(f.checkouts); n <= len(f.checkoutErrs) && f.checkoutErrs[n-1] != nil {
		return api.PlanPage{}, f.checkoutErrs[n-1]
	}
	return api.PlanPage{URL: f.pageURL}, nil
}

func (f *fakeAdmin) PlanPortal(context.Context) (api.PlanPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.portals++
	return api.PlanPage{URL: f.pageURL}, nil
}

const (
	payURL    = "https://checkout.stripe.com/c/pay/cs_live_abc#fid"
	manageURL = "https://billing.stripe.com/p/session/live_abc"
	soldLines = "falar Pro for 7 EUR a month, VAT included: 10 machines, files of up to 25 MiB, 25 GiB of uploads a month, 1 GiB of files waiting.\n" +
		"Pro is sold in these countries: https://falar.dev/countries\n"
	keepLine   = "Whoever has this address can use the page, so do not pass it on.\n"
	activeText = "The account is on Pro now: 10 machines, files of up to 25 MiB, 25 GiB of uploads a month, 1 GiB of files waiting.\n" +
		"This holds on all your machines. falar plan shows it, falar plan manage changes or cancels it.\n"
)

var proLimits = api.PlanLimits{Machines: 10, FileBytes: 25 << 20, MonthBytes: 25 << 30, StoredBytes: 1 << 30}

func freePlan() api.Plan {
	return api.Plan{Plan: api.PlanFree, State: api.PlanActive,
		Limits: api.PlanLimits{Machines: 2, FileBytes: 10 << 20, MonthBytes: 1 << 30, StoredBytes: 100 << 20},
		Use:    api.PlanUse{Machines: 2, MonthBytes: 120<<20 + 1<<19, StoredBytes: 3 << 20},
		Offers: []api.PlanOffer{
			{Plan: api.PlanPro, Interval: api.IntervalMonth, Amount: 700, Currency: "eur", Limits: proLimits},
			{Plan: api.PlanPro, Interval: api.IntervalYear, Amount: 7050, Currency: "eur", Limits: proLimits},
		}}
}

func proPlan() api.Plan {
	renews := time.Date(2027, 1, 24, 9, 0, 0, 0, time.UTC)
	return api.Plan{Plan: api.PlanPro, State: api.PlanActive, Interval: api.IntervalMonth, RenewsAt: &renews, Managed: true,
		Limits: proLimits, Use: api.PlanUse{Machines: 3, MonthBytes: 2 << 30}}
}

// planHarness is a logged-in device whose reads of the plan answer plans in
// turn. The waits of falar plan upgrade are cut short.
func planHarness(t *testing.T, plans ...api.Plan) *harness {
	t.Helper()
	h := newHarness(t, nil)
	for _, p := range plans {
		h.admin.planReads = append(h.admin.planReads, planRead{p: p})
	}
	h.admin.pageURL = payURL
	wait, gap := planWait, planPollGap
	planWait, planPollGap = 30*time.Second, time.Millisecond
	t.Cleanup(func() { planWait, planPollGap = wait, gap })
	return h
}

func TestPlanOutput(t *testing.T) {
	ends := time.Date(2027, 1, 24, 9, 0, 0, 0, time.UTC)
	ending, pastDue, over, given := proPlan(), proPlan(), freePlan(), proPlan()
	ending.State, ending.RenewsAt, ending.EndsAt = api.PlanEnding, nil, &ends
	pastDue.State, pastDue.RenewsAt = api.PlanPastDue, nil
	over.Use.Machines, over.Offers, over.Managed = 5, nil, true
	given.Plan, given.Interval, given.RenewsAt, given.Managed = api.PlanBusiness, "", nil, false
	for name, p := range map[string]api.Plan{"plan-free": freePlan(), "plan-pro": proPlan(), "plan-ending": ending, "plan-past-due": pastDue,
		"plan-over": over, "plan-given": given} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := planHarness(t, p).runSplit(nil, "plan")
			if code != 0 || errOut != "" {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			checkGolden(t, name, out)
		})
	}
	for name, p := range map[string]api.Plan{"plan-free.json": freePlan(), "plan-pro.json": proPlan()} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := planHarness(t, p).runSplit(nil, "plan", "--json")
			if code != 0 || errOut != "" {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			checkGolden(t, name, out)
		})
	}
}

func TestPlanUnavailable(t *testing.T) {
	for want, err := range map[string]error{
		"falar: this relay has no plans\n": nil,
		"falar: the running falar daemon is older than this command; restart it by running falar setup again\n": daemonclient.ErrOldDaemon,
	} {
		for _, cmd := range []string{"plan", "plan upgrade", "plan manage"} {
			h := planHarness(t)
			if err != nil {
				h.admin.planReads = []planRead{{err: err}}
			}
			if code, out := h.run(nil, strings.Fields(cmd)...); code != 1 || out != want {
				t.Errorf("%s: exit %d:\n%s", cmd, code, out)
			}
			if len(h.admin.checkouts)+h.admin.portals != 0 {
				t.Errorf("%s asked for a page", cmd)
			}
		}
	}
}

func TestPlanUpgrade(t *testing.T) {
	h := planHarness(t, freePlan(), freePlan(), proPlan())
	code, out := h.run(nil, "plan", "upgrade")
	if want := soldLines + "Pay on this page:\n  " + payURL + "\n" + keepLine + activeText; code != 0 || h.term.output() != want {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	if out != "Waiting for the payment.\n" {
		t.Errorf("output:\n%s", out)
	}
	if !slices.Equal(h.admin.checkouts, []api.PlanCheckout{{Plan: api.PlanPro, Interval: api.IntervalMonth}}) || h.admin.plans != 3 {
		t.Errorf("checkouts %+v, %d reads", h.admin.checkouts, h.admin.plans)
	}
	h = planHarness(t, freePlan(), proPlan())
	if code, _ := h.run(nil, "plan", "upgrade", "--yearly"); code != 0 || h.admin.checkouts[0].Interval != api.IntervalYear ||
		!strings.HasPrefix(h.term.output(), "falar Pro for 70.50 EUR a year, VAT included") {
		t.Errorf("yearly: exit %d, %+v:\n%s", code, h.admin.checkouts, h.term.output())
	}
}

// Neither a daemon that went away nor failed reads end the wait.
func TestPlanUpgradeOutlastsFailures(t *testing.T) {
	h := planHarness(t)
	h.admin.planReads = []planRead{{p: freePlan()}, {err: errors.New("connection refused")},
		{err: &daemonclient.Error{Status: http.StatusBadGateway, Text: "the relay could not be reached"}},
		{err: &daemonclient.Error{Status: http.StatusServiceUnavailable, Text: daemon.TextLoading}}, {p: proPlan()}}
	first := 0
	h.adminErr = func(dial int) error {
		if h.admin.plans == 2 && first < 3 {
			first++
			return daemonclient.ErrNoDaemon
		}
		return nil
	}
	if code, out := h.run(nil, "plan", "upgrade"); code != 0 || first != 3 || !strings.HasSuffix(h.term.output(), activeText) {
		t.Fatalf("exit %d after %d failed dials:\n%s\nterminal:\n%s", code, first, out, h.term.output())
	}
}

func TestPlanUpgradeEndsWithout(t *testing.T) {
	const anyway = "The plan applies as soon as the payment is through, also without this command; falar plan shows it.\n"
	t.Run("no payment", func(t *testing.T) {
		h := planHarness(t, freePlan())
		planWait = 20 * time.Millisecond
		if code, _ := h.run(nil, "plan", "upgrade"); code != 1 || !strings.HasSuffix(h.term.output(), "The plan is not active yet. Check your mail, or run falar plan later.\n") {
			t.Fatalf("exit %d:\n%s", code, h.term.output())
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		h := planHarness(t, freePlan())
		ctx, cancel := context.WithCancel(context.Background())
		h.onOutput = func(all string) {
			if strings.Contains(all, "Waiting for the payment") {
				cancel()
			}
		}
		if code, _ := h.runCtx(ctx, nil, "plan", "upgrade"); code != 130 || !strings.HasSuffix(h.term.output(), anyway) {
			t.Fatalf("exit %d:\n%s", code, h.term.output())
		}
	})
	t.Run("login refused", func(t *testing.T) {
		h := planHarness(t)
		h.admin.planReads = []planRead{{p: freePlan()}, {err: &daemonclient.Error{Status: http.StatusUnauthorized, Text: daemon.StateTokenRevoked}}}
		if code, out := h.run(nil, "plan", "upgrade"); code != 1 || !strings.Contains(out, daemon.StateTokenRevoked) || !strings.HasSuffix(h.term.output(), anyway) {
			t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
		}
	})
}

func TestPlanUpgradeRefused(t *testing.T) {
	ending, given, unsold := proPlan(), proPlan(), freePlan()
	ending.State = api.PlanEnding
	given.Plan, given.Managed = api.PlanBusiness, false
	unsold.Offers = nil
	for want, p := range map[string]api.Plan{
		"the account is on Pro already; falar plan manage changes how it is paid":  proPlan(),
		"the account is on Pro already, until it ends; falar plan manage keeps it": ending,
		"the account is on Business already":                                       given,
		"this relay does not sell this plan at the moment":                         unsold,
	} {
		h := planHarness(t, p)
		if code, out := h.run(nil, "plan", "upgrade"); code != 1 || out != "falar: "+want+"\n" || len(h.admin.checkouts) != 0 {
			t.Errorf("exit %d, %+v:\n%s\nwant %s", code, h.admin.checkouts, out, want)
		}
	}
	h := planHarness(t, freePlan())
	h.admin.pageURL = "https://evil.example/pay"
	h.env["DISPLAY"], h.bins = ":0", map[string]bool{"xdg-open": true, "open": true}
	if code, out := h.run(nil, "plan", "upgrade"); code != 1 || strings.Contains(out+h.term.output(), "evil") || len(h.started) != 0 {
		t.Errorf("another host: exit %d, started %q:\n%s%s", code, h.started, out, h.term.output())
	}
}

func TestPlanManage(t *testing.T) {
	h := planHarness(t, proPlan())
	h.admin.pageURL = manageURL
	code, out := h.run(nil, "plan", "manage")
	if want := "Change the payment method, see invoices, switch between monthly and yearly, or cancel on this page:\n  " + manageURL + "\n" + keepLine; code != 0 || out != "" || h.term.output() != want {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	h = planHarness(t, freePlan())
	if code, out := h.run(nil, "plan", "manage"); code != 1 || out != "falar: the account has no paid plan to manage; falar plan shows its plan\n" || h.admin.portals != 0 {
		t.Fatalf("on Free: exit %d:\n%s", code, out)
	}
}

func TestPlanOpensBrowser(t *testing.T) {
	for name, c := range map[string]struct {
		env    map[string]string
		bins   []string
		err    error
		opened bool
	}{
		"display":        {env: map[string]string{"DISPLAY": ":0"}, bins: []string{"xdg-open", "open"}, opened: true},
		"not installed":  {env: map[string]string{"DISPLAY": ":0"}},
		"does not start": {env: map[string]string{"DISPLAY": ":0"}, bins: []string{"xdg-open", "open"}, err: errors.New("no")},
		"over SSH":       {env: map[string]string{"DISPLAY": ":0", "SSH_CONNECTION": "x"}, bins: []string{"xdg-open", "open"}},
	} {
		h := planHarness(t, proPlan())
		h.admin.pageURL, h.browseErr, h.bins = manageURL, c.err, map[string]bool{}
		for _, b := range c.bins {
			h.bins[b] = true
		}
		for k, v := range c.env {
			h.env[k] = v
		}
		code, out := h.run(nil, "plan", "manage")
		if code != 0 || !strings.Contains(h.term.output(), "\n  "+manageURL+"\n") || strings.Contains(h.term.output(), "opens in your browser") != c.opened {
			t.Errorf("%s: exit %d:\n%s\nterminal:\n%s", name, code, out, h.term.output())
		}
		if c.opened && (len(h.started) != 1 || len(h.started[0]) != 2 || h.started[0][1] != manageURL) {
			t.Errorf("%s: started %q", name, h.started)
		}
	}
	for want, c := range map[string]struct {
		goos string
		env  map[string]string
	}{
		"open":     {"darwin", nil},
		"xdg-open": {"linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0"}},
		"":         {"linux", nil},
	} {
		if got := browserOpener(c.goos, func(k string) string { return c.env[k] }); got != want {
			t.Errorf("%s: %q, want %q", c.goos, got, want)
		}
	}
	if got := browserOpener("darwin", func(k string) string { return map[string]string{"SSH_TTY": "/dev/ttys1"}[k] }); got != "" {
		t.Errorf("macOS over SSH: %q", got)
	}
}

// termsPlanHarness is a device on Free whose relay takes a checkout only
// with its current terms version.
func termsPlanHarness(t *testing.T) (*harness, *cliRelay) {
	t.Helper()
	r, _ := termsRelay(t)
	h := planHarness(t, freePlan(), proPlan())
	if err := paths.SaveCredentials(h.dirs, paths.Credentials{Relay: r.srv.URL, Account: withdrawAccount,
		DeviceID: devicekey.ID{7}, DeviceToken: "fdt_" + strings.Repeat("A", 43)}); err != nil {
		t.Fatal(err)
	}
	h.admin.checkoutErrs = []error{&daemonclient.Error{Status: daemon.StatusTermsRequired, Text: "terms"}}
	return h, r
}

func TestPlanUpgradeTerms(t *testing.T) {
	bare := api.PlanCheckout{Plan: api.PlanPro, Interval: api.IntervalMonth}
	accepted := bare
	accepted.TermsVersion = "beta-1"

	h, r := termsPlanHarness(t)
	h.term.answer("y", "y")
	code, out := h.run(nil, "plan", "upgrade")
	want := soldLines + limitsText + limitsQ + termsBlock(r.cfg) + termsQ +
		"You agreed to the terms, version beta-1: " + r.cfg.TermsURL + "\nPay on this page:\n"
	if code != 0 || !strings.HasPrefix(h.term.output(), want) {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s\nwant:\n%s", code, out, h.term.output(), want)
	}
	if !slices.Equal(h.admin.checkouts, []api.PlanCheckout{bare, accepted}) {
		t.Errorf("checkouts %+v", h.admin.checkouts)
	}

	for name, answers := range map[string][]string{"limits": {"n"}, "terms": {"y", "n"}} {
		h, _ := termsPlanHarness(t)
		h.term.answer(answers...)
		code, out := h.run(nil, "plan", "upgrade")
		if code != 1 || len(h.admin.checkouts) != 1 || strings.Contains(h.term.output(), payURL) {
			t.Errorf("no to the %s: exit %d, %+v", name, code, h.admin.checkouts)
		}
		if !strings.Contains(out+h.term.output(), map[string]string{"limits": planUpgradeDeclined, "terms": declined}[name]) {
			t.Errorf("no to the %s:\n%s\nterminal:\n%s", name, out, h.term.output())
		}
	}

	// Terms settings a login refuses are refused here too.
	h, r = termsPlanHarness(t)
	r.cfg.TermsURL = "http://evil.example/beta-1"
	h.term.answer("y", "y")
	if code, out := h.run(nil, "plan", "upgrade"); code != 1 || !strings.Contains(out, errTermsConfig.Error()) || len(h.admin.checkouts) != 1 {
		t.Errorf("invalid settings: exit %d:\n%s", code, out)
	}
}

func TestWithdrawPaidPlan(t *testing.T) {
	ends := time.Date(2027, 1, 24, 9, 0, 0, 0, time.UTC)
	ending, pastDue, given := proPlan(), proPlan(), proPlan()
	ending.State, ending.RenewsAt, ending.EndsAt = api.PlanEnding, nil, &ends
	pastDue.State, pastDue.RenewsAt = api.PlanPastDue, nil
	given.Plan, given.Interval, given.RenewsAt = api.PlanBusiness, "", nil
	const (
		head   = "  Your Pro plan ends at once, together with your account.\n"
		until  = "  It is paid until 2027-01-24 09:00.\n"
		refund = "  If you bought it 14 days ago or less, all you paid for it is refunded.\n  Otherwise nothing is refunded, unless it is a yearly plan that has renewed.\n"
		back   = "  Logging in again to stop the deletion does not bring a paid plan back.\n"
		free   = "  You pay nothing and owe nothing.\n"
	)
	for name, c := range map[string]struct {
		read planRead
		want string
	}{
		"active":        {planRead{p: proPlan()}, head + until + refund},
		"ending":        {planRead{p: ending}, head + until + refund},
		"past due":      {planRead{p: pastDue}, head + "  Its last payment failed and is not tried again.\n" + refund},
		"free":          {planRead{p: freePlan()}, ""},
		"nobody pays":   {planRead{p: given}, ""},
		"not read":      {planRead{err: errors.New("no")}, withdrawPlanUnknown},
		"an old daemon": {planRead{err: daemonclient.ErrOldDaemon}, withdrawPlanUnknown},
	} {
		h := withdrawHarness(t, "ada@example.org")
		h.admin.planReads = []planRead{c.read}
		h.term.answer("", "n")
		if code, out := h.run(nil, "withdraw"); code != 1 || len(h.admin.withdrawals) != 0 {
			t.Fatalf("%s: exit %d:\n%s", name, code, out)
		}
		want := withdrawEffectsText
		if c.want != "" {
			want = strings.Replace(want, free, c.want+back+"  The withdrawal itself costs nothing.\n", 1)
		}
		if !strings.Contains(h.term.output(), want+"Confirm withdrawal") {
			t.Errorf("%s: terminal:\n%s\nwant:\n%s", name, h.term.output(), want)
		}
	}
	final := withdrawHarness(t, "ada@example.org")
	final.admin.account.WithdrawalFinal = true
	final.admin.planReads = []planRead{{p: proPlan()}}
	final.term.answer("", "n")
	final.run(nil, "withdraw")
	if !strings.Contains(final.term.output(), refund) || strings.Contains(final.term.output(), back) {
		t.Errorf("a deletion no login stops:\n%s", final.term.output())
	}
	h := withdrawHarness(t, "ada@example.org")
	h.admin.planReads = []planRead{{err: errors.New("no")}}
	h.term.answer("", "y")
	if code, out := h.run(nil, "withdraw"); code != 0 || len(h.admin.withdrawals) != 1 {
		t.Errorf("a plan that cannot be read stops the withdrawal: exit %d:\n%s", code, out)
	}
}
