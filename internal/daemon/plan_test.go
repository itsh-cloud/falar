package daemon

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// planRoutes serves the plan routes while f has a plan; without one they
// answer as a mux without them does.
func (f *fakeRelay) planRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+api.PathPlan, f.auth(func(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.plan == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, f.plan)
	}))
	page := func(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case f.plan == nil:
			http.NotFound(w, r)
			return
		case r.URL.Path == api.PathPlanCheckout:
			var in api.PlanCheckout
			if err := api.Decode(r.Body, api.MaxSmallBody, &in); err != nil {
				writeRelayError(w, api.CodeBadRequest, 0)
				return
			}
			f.checkouts = append(f.checkouts, in)
		}
		if f.planCode != "" {
			writeRelayError(w, f.planCode, 0)
			return
		}
		writeJSON(w, api.PlanPage{URL: f.pageURL})
	}
	mux.HandleFunc("POST "+api.PathPlanCheckout, f.auth(page))
	mux.HandleFunc("POST "+api.PathPlanPortal, f.auth(page))
	mux.HandleFunc("POST "+api.PathPlanMachines, f.auth(func(w http.ResponseWriter, r *http.Request, _ devicekey.ID) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var in api.PlanMachines
		switch {
		case f.plan == nil:
			http.NotFound(w, r)
		case f.planCode != "":
			writeRelayError(w, f.planCode, 0)
		case api.Decode(r.Body, api.MaxSmallBody, &in) != nil || in.Keep == nil:
			writeRelayError(w, api.CodeBadRequest, 0)
		default:
			f.choices = append(f.choices, in)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
}

func (f *fakeRelay) setPlan(p *api.Plan, code, page string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plan, f.planCode, f.pageURL = p, code, page
}

const (
	checkoutURL = "https://checkout.stripe.com/c/pay/cs_live_secret#fid"
	portalURL   = "https://billing.stripe.com/p/session/live_secret"
)

func freeRelayPlan() *api.Plan {
	pro := api.PlanLimits{Machines: 10, FileBytes: 25 << 20, MonthBytes: 25 << 30, StoredBytes: 1 << 30}
	return &api.Plan{Plan: api.PlanFree, State: api.PlanActive,
		Limits: api.PlanLimits{Machines: 2, FileBytes: 10 << 20, MonthBytes: 1 << 30, StoredBytes: 100 << 20},
		Use:    api.PlanUse{Machines: 2},
		Offers: []api.PlanOffer{{Plan: api.PlanPro, Interval: api.IntervalMonth, Amount: 700, Currency: "eur", Limits: pro}}}
}

func TestCheckPlanPage(t *testing.T) {
	for _, page := range []string{checkoutURL, portalURL} {
		if err := CheckPlanPage(page); err != nil {
			t.Errorf("%s: %v", page, err)
		}
	}
	for _, page := range []string{
		"", "http://checkout.stripe.com/x", "https://stripe.com/x", "https://checkout.stripe.com.evil.example/x",
		"https://checkout.stripe.com@evil.example/x", "https://user@checkout.stripe.com/x", "https://checkout.stripe.com:444/x",
		"https://evil.example/checkout.stripe.com", "file:///etc/passwd", "//checkout.stripe.com/x", "--help",
		"https://checkout.stripe.com/\u202ex", "https://checkout.stripe.com/a b", "https://checkout.stripe.com/\x1b[2K",
		"https://checkout.stripe.com/$(id)", "https://checkout.stripe.com/`id`", "https://checkout.stripe.com/'x", "https://checkout.stripe.com/\"x",
	} {
		err := CheckPlanPage(page)
		if err == nil {
			t.Errorf("%q passed", page)
		} else if page != "" && strings.Contains(err.Error(), page) {
			t.Errorf("%q: the error names the address: %v", page, err)
		}
	}
}

func TestPlanRoutes(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	_, admin := serveNode(t, a, nil)
	tn.relay.setPlan(freeRelayPlan(), "", checkoutURL)

	var p api.Plan
	if code, msg := call(t, admin, http.MethodGet, PathPlan, nil, &p); code != 200 || p.Plan != api.PlanFree || p.Limits.Machines != 2 || len(p.Offers) != 1 {
		t.Fatalf("plan: %d %s %+v", code, msg, p)
	}
	in := api.PlanCheckout{Plan: api.PlanPro, Interval: api.IntervalYear, TermsVersion: "1"}
	var page api.PlanPage
	if code, msg := call(t, admin, http.MethodPost, PathPlanCheckout, in, &page); code != 200 || page.URL != checkoutURL {
		t.Fatalf("checkout: %d %s", code, msg)
	}
	tn.relay.mu.Lock()
	sent := tn.relay.checkouts
	tn.relay.mu.Unlock()
	if len(sent) != 1 || sent[0] != in {
		t.Fatalf("relay received %+v", sent)
	}
	tn.relay.setPlan(freeRelayPlan(), "", portalURL)
	if code, msg := call(t, admin, http.MethodPost, PathPlanPortal, struct{}{}, &page); code != 200 || page.URL != portalURL {
		t.Fatalf("portal: %d %s", code, msg)
	}
	if log := a.log.String(); strings.Contains(log, "secret") {
		t.Errorf("the log holds a page's address:\n%s", log)
	}
}

func TestPlanRouteFailures(t *testing.T) {
	const evil = "https://evil.example/secret"
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	_, admin := serveNode(t, a, nil)
	for name, c := range map[string]struct {
		plan             *api.Plan
		code, page       string
		checkout, portal int
		checkoutText     string
	}{
		"no routes":      {nil, "", "", 404, 404, "this relay sells no plans"},
		"sells nothing":  {freeRelayPlan(), api.CodeNotFound, "", 404, 404, "this relay sells no plans"},
		"has a plan":     {freeRelayPlan(), api.CodeConflict, "", 409, 404, "the account is on a plan already; falar plan shows it"},
		"terms required": {freeRelayPlan(), api.CodeTermsRequired, "", StatusTermsRequired, 502, api.Error{Code: api.CodeTermsRequired}.Text()},
		"unavailable":    {freeRelayPlan(), api.CodeUnavailable, "", 502, 502, api.Error{Code: api.CodeUnavailable}.Text()},
		"another host":   {freeRelayPlan(), "", evil, 502, 502, errPlanPage.Error()},
	} {
		tn.relay.setPlan(c.plan, c.code, c.page)
		if code, msg := call(t, admin, http.MethodPost, PathPlanCheckout, api.PlanCheckout{}, nil); code != c.checkout || msg != c.checkoutText {
			t.Errorf("%s: checkout %d %q", name, code, msg)
		}
		if code, msg := call(t, admin, http.MethodPost, PathPlanPortal, struct{}{}, nil); code != c.portal || strings.Contains(msg, "secret") {
			t.Errorf("%s: portal %d %q", name, code, msg)
		}
	}
	tn.relay.setPlan(nil, "", "")
	if code, msg := call(t, admin, http.MethodGet, PathPlan, nil, nil); code != http.StatusNotFound || msg != TextNoPlans {
		t.Errorf("a relay without plans: %d %q", code, msg)
	}
	tn.relay.revokeToken(a.id)
	if code, msg := call(t, admin, http.MethodGet, PathPlan, nil, nil); code != http.StatusUnauthorized || msg != StateTokenRevoked {
		t.Errorf("a refused token: %d %q", code, msg)
	}
	if log := a.log.String(); strings.Contains(log, "secret") {
		t.Errorf("the log holds a page's address:\n%s", log)
	}
}

// The refusal names the limit, and the way to raise it only while the relay
// sells the account one.
func TestMachineLimitText(t *testing.T) {
	pro := freeRelayPlan()
	pro.Plan, pro.Limits.Machines, pro.Offers = api.PlanPro, 10, nil
	unsold := freeRelayPlan()
	unsold.Offers = nil
	early := freeRelayPlan() // has as many machines as Pro
	early.Limits.Machines = 10
	const (
		free  = "the account is at its limit of 2 machines: revoke a device"
		paid  = "the account is at its limit of 10 machines: revoke a device"
		none  = "the account is at its machine limit: revoke a device"
		again = ", then approve the new machine again while it waits"
	)
	for name, c := range map[string]struct {
		plan        *api.Plan
		user, agent string
	}{
		"free": {freeRelayPlan(), free + ", or raise the limit with falar plan upgrade",
			free + ", or ask your user to raise the limit with falar plan upgrade in a terminal"},
		"unsold":   {unsold, free, free},
		"pro":      {pro, paid, paid},
		"early":    {early, paid, paid},
		"no plans": {nil, none, none},
	} {
		tn := newNet(t, "alpha")
		n := tn.nodes[0]
		tn.relay.setPlan(c.plan, "", "")
		tn.relay.mu.Lock()
		tn.relay.offerHook = func() *sendAnswer { return &sendAnswer{code: api.CodeLimitReached} }
		tn.relay.mu.Unlock()
		for _, agent := range []bool{false, true} {
			want := c.user + again
			if agent {
				want = c.agent + again
			}
			_, _, id := joinerFor(t, tn, "delta")
			_, err := n.d.approveClaimed(bg, id, agent)
			var ue *userError
			if !errors.As(err, &ue) || ue.status != http.StatusForbidden || ue.text != want {
				t.Errorf("%s, agent %v: %v, want %q", name, agent, err, want)
			}
		}
	}
}

func TestUploadRefusalText(t *testing.T) {
	const hint = "; your user can raise the limit with falar plan upgrade in a terminal"
	used := func(month, stored int64) *api.Plan {
		p := freeRelayPlan()
		p.Use.MonthBytes, p.Use.StoredBytes = month, stored
		return p
	}
	pro := freeRelayPlan()
	pro.Plan, pro.Offers = api.PlanPro, nil
	early := used(0, 1<<30-10) // may store as much as Pro
	early.Limits.StoredBytes = 1 << 30
	tn := newNet(t, "alpha")
	d := tn.nodes[0].d
	const over = "the relay refused a file: it would take the account over its limit of "
	for name, c := range map[string]struct {
		plan *api.Plan
		code string
		size int64
		want string
	}{
		"too large": {freeRelayPlan(), api.CodeTooLarge, 11 << 20, "the relay refused a file: it is larger than 10 MiB, the most a file of this account may have" + hint},
		"on pro":    {pro, api.CodeTooLarge, 11 << 20, "the relay refused a file: it is larger than 10 MiB, the most a file of this account may have"},
		"month":     {used(1<<30-1000, 0), api.CodeLimitReached, 10, over + "1 GiB of uploads per calendar month (UTC)" + hint},
		"waiting":   {used(0, 95<<20), api.CodeLimitReached, 6 << 20, over + "100 MiB of files waiting on the relay at once, which frees up as they are received" + hint},
		"early":     {early, api.CodeLimitReached, 6 << 20, over + "1 GiB of files waiting on the relay at once, which frees up as they are received"},
		"neither": {used(0, 0), api.CodeLimitReached, 10, "the relay refused a file: it would have taken the account over its limit of " +
			"1 GiB of uploads per calendar month (UTC) or of 100 MiB of files waiting on the relay at once" + hint},
		"no plans":  {nil, api.CodeLimitReached, 10, "the relay refused a file: " + api.Error{Code: api.CodeLimitReached}.Text()},
		"forbidden": {freeRelayPlan(), api.CodeForbidden, 10, "the relay refused a file: " + api.Error{Code: api.CodeForbidden}.Text()},
	} {
		tn.relay.setPlan(c.plan, "", "")
		if got := d.uploadRefusal(bg, c.code, c.size); got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, c.want)
		}
	}
}

// The limit reaches the agent through the listing of its sent messages.
func TestSendFileMonthlyLimit(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa, sb := a.register("/w"), b.register("/w")
	p := freeRelayPlan()
	p.Use.MonthBytes = 1 << 30
	tn.relay.setPlan(p, "", "")
	tn.relay.blobs.setHooks(func() *sendAnswer { return &sendAnswer{code: api.CodeLimitReached} }, nil)
	res := sendFiles(t, a, sa.ID, sb.ID, "", writeFile(t, t.TempDir(), "f.bin", randomBytes(t, 1000)))
	eventually(t, "the send to fail", func() bool { return sentRow(t, a, sa.ID, res.ID).Status == string(store.SignedFailed) })
	if got := sentRow(t, a, sa.ID, res.ID).Error; !strings.Contains(got, "limit of 1 GiB of uploads") || !strings.Contains(got, "your user") {
		t.Fatalf("listed %q", got)
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 bytes", 1023: "1023 bytes", 1 << 10: "1 KiB", 10 << 20: "10 MiB", 1 << 30: "1 GiB",
		1<<30 - 1: "1023.9 MiB", 3 << 29: "1.5 GiB", 25 << 30: "25 GiB"} {
		if got := Size(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}
