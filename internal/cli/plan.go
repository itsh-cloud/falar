package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// How falar plan upgrade waits for the payment. Tests replace the times.
var (
	planWait    = 15 * time.Minute
	planPollGap = 5 * time.Second
)

// planReadTime is the longest a read of the plan may keep the user waiting.
const planReadTime = 20 * time.Second

// errPlanWait ends the wait for a payment.
var errPlanWait = errors.New("the payment did not come through in time")

const (
	planCountries = "https://falar.dev/countries"

	planAnyway = "The plan applies as soon as the payment is through, also without this command; falar plan shows it."

	// A payment from a country falar does not sell to is refunded and only
	// a mail says so, so the mail is where the answer is.
	planNotActive = "The plan is not active yet. Check your mail, or run falar plan later."

	planMachinesOver = "The account has more machines than its plan allows, so no new one can join."

	planProjectsOver = "The account has more project links than its plan allows, so some are paused. " +
		"falar project shows which, falar project keep chooses the one that stays active first."

	planUpgradeDeclined = `Nothing was bought. You can run "falar plan upgrade" again at any time.`
)

// planJSON is falar plan --json.
type planJSON struct {
	Plan     string          `json:"plan"`
	State    string          `json:"state"`
	Interval *string         `json:"interval"`
	RenewsAt *jsonTime       `json:"renews_at"`
	EndsAt   *jsonTime       `json:"ends_at"`
	Managed  bool            `json:"managed"`
	Limits   planLimitsJSON  `json:"limits"`
	Use      planUseJSON     `json:"use"`
	Offers   []planOfferJSON `json:"offers"`
	Paused   []devicekey.ID  `json:"paused"`
	Pauses   []devicekey.ID  `json:"pauses"`
	Keep     []devicekey.ID  `json:"keep"`
	KeepMax  *int            `json:"keep_max"`
}

// Projects below is null from a relay that has no project links.
type planLimitsJSON struct {
	api.PlanLimits
	Projects *int `json:"projects"`
}

type planUseJSON struct {
	api.PlanUse
	Projects *int `json:"projects"`
}

type planOfferJSON struct {
	api.PlanOffer
	Limits planLimitsJSON `json:"limits"`
}

func limitsToJSON(l api.PlanLimits) planLimitsJSON {
	out := planLimitsJSON{PlanLimits: l}
	if l.Projects > 0 {
		out.Projects = &l.Projects
	}
	return out
}

// plan runs falar plan.
func (c *CLI) plan(ctx context.Context, asJSON bool) error {
	a, err := c.admin()
	if err != nil {
		return err
	}
	p, err := a.Plan(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		ids := func(l []devicekey.ID) []devicekey.ID { return append([]devicekey.ID{}, l...) }
		out := planJSON{Plan: p.Plan, State: p.State, Interval: orNull(p.Interval), RenewsAt: (*jsonTime)(p.RenewsAt),
			EndsAt: (*jsonTime)(p.EndsAt), Managed: p.Managed, Limits: limitsToJSON(p.Limits), Use: planUseJSON{PlanUse: p.Use}, Offers: []planOfferJSON{},
			Paused: ids(p.Paused), Pauses: ids(p.Pauses), Keep: ids(p.Keep)}
		if p.Limits.Projects > 0 {
			out.Use.Projects = &p.Use.Projects
		}
		for _, o := range p.Offers {
			out.Offers = append(out.Offers, planOfferJSON{PlanOffer: o, Limits: limitsToJSON(o.Limits)})
		}
		if p.KeepMax > 0 {
			out.KeepMax = &p.KeepMax
		}
		return c.writeJSON(out)
	}
	var devs []daemon.DeviceInfo
	if len(p.Paused)+len(p.Pauses) > 0 {
		if devs, err = a.Devices(ctx); err != nil {
			return err
		}
	}
	c.printf("%s", c.planText(p, devs))
	return nil
}

// planText is the human output of falar plan; devs names the paused machines.
func (c *CLI) planText(p api.Plan, devs []daemon.DeviceInfo) string {
	st := c.outStyles()
	s := c.planBlock(p).render(st) + "\n" + limitsTable(p).render(st)
	s += pausedText(p, devs, st)
	if p.Use.Machines > p.Limits.Machines && len(p.Paused) == 0 {
		s += "\n" + st.warn(planMachinesOver) + "\n"
	}
	if p.Limits.Projects > 0 && p.Use.Projects > p.Limits.Projects {
		s += "\n" + st.warn(planProjectsOver) + "\n"
	}
	if month, ok := offer(p, api.IntervalMonth); ok {
		s += "\n" + planName(month.Plan) + " costs " + price(month)
		if year, ok := offer(p, api.IntervalYear); ok {
			s += " or " + price(year)
		}
		s += ", VAT included: " + planLimits(month.Limits) + ".\n" + st.dim("falar plan upgrade buys it.") + "\n"
	}
	if p.Managed {
		s += "\n" + st.dim("falar plan manage opens the customer page: payment method, invoices, monthly or yearly, cancel.") + "\n"
	}
	return s
}

// planBlock names p, how it is paid and what becomes of it.
func (c *CLI) planBlock(p api.Plan) *block {
	b := &block{}
	name := planName(p.Plan)
	if by := paidBy(p.Interval); by != "" {
		name += ", " + by
	}
	b.add("Plan:", txt(name))
	switch {
	case p.State == api.PlanPastDue:
		b.add("State:", styledTxt(roleWarn, "the last payment failed and is tried again"))
	case p.State == api.PlanEnding && p.EndsAt != nil:
		b.add("Ends:", styledTxt(roleWarn, c.stamp(*p.EndsAt)+", then the account is on Free"))
	case p.State == api.PlanEnding:
		b.add("State:", styledTxt(roleWarn, "cancelled"))
	case p.RenewsAt != nil:
		b.add("Renews:", txt(c.stamp(*p.RenewsAt)))
	}
	return b
}

func limitsTable(p api.Plan) *table {
	t := newTable(column{head: "LIMIT"}, column{head: "USED", right: true}, column{head: "ALLOWED", right: true})
	t.add(txt("Machines"), txt(fmt.Sprint(p.Use.Machines)), txt(fmt.Sprint(p.Limits.Machines)))
	if p.Limits.Projects > 0 {
		t.add(txt("Project links"), txt(fmt.Sprint(p.Use.Projects)), txt(fmt.Sprint(p.Limits.Projects)))
	}
	t.add(txt("Size of a file"), txt(""), txt(daemon.Size(p.Limits.FileBytes)))
	t.add(txt("File uploads this month (UTC)"), txt(daemon.Size(p.Use.MonthBytes)), txt(daemon.Size(p.Limits.MonthBytes)))
	t.add(txt("Files waiting on the relay"), txt(daemon.Size(p.Use.StoredBytes)), txt(daemon.Size(p.Limits.StoredBytes)))
	return t
}

// planName is a plan as texts name it; an unknown one keeps its own name.
func planName(plan string) string {
	switch plan {
	case api.PlanFree:
		return "Free"
	case api.PlanPro:
		return "Pro"
	case api.PlanBusiness:
		return "Business"
	}
	return plan
}

func paidBy(interval string) string {
	switch interval {
	case api.IntervalMonth:
		return "paid monthly"
	case api.IntervalYear:
		return "paid yearly"
	}
	return ""
}

// offer is p's offer of the Pro plan for interval.
func offer(p api.Plan, interval string) (api.PlanOffer, bool) {
	for _, o := range p.Offers {
		if o.Plan == api.PlanPro && o.Interval == interval {
			return o, true
		}
	}
	return api.PlanOffer{}, false
}

// price writes what o costs. It reads the amount as hundredths, which holds
// for the euro.
func price(o api.PlanOffer) string {
	amount := fmt.Sprintf("%d.%02d", o.Amount/100, o.Amount%100)
	return strings.TrimSuffix(amount, ".00") + " " + escape(strings.ToUpper(o.Currency)) + " a " + o.Interval
}

func planLimits(l api.PlanLimits) string {
	counts := plural(l.Machines, "machine", "machines")
	if l.Projects > 0 {
		counts += ", " + plural(l.Projects, "project link", "project links")
	}
	return fmt.Sprintf("%s, files of up to %s, %s of uploads a month, %s of files waiting",
		counts, daemon.Size(l.FileBytes), daemon.Size(l.MonthBytes), daemon.Size(l.StoredBytes))
}

// planTerminal opens the terminal for a plan command only the user may run,
// and reads the plan.
func (c *CLI) planTerminal(ctx context.Context) (terminal, adminAPI, api.Plan, error) {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return nil, nil, api.Plan{}, err
	}
	var p api.Plan
	a, err := c.admin()
	if err == nil {
		p, err = a.Plan(ctx)
	}
	if err != nil {
		_ = term.Close()
		return nil, nil, api.Plan{}, err
	}
	return term, a, p, nil
}

// planUpgrade runs falar plan upgrade: it opens a payment page and waits for
// the plan. The address goes only to the controlling terminal: whoever has
// it can use the page.
func (c *CLI) planUpgrade(ctx context.Context, yearly bool) error {
	term, a, p, err := c.planTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if p.Plan != api.PlanFree {
		return onPlanAlready(p)
	}
	interval := api.IntervalMonth
	if yearly {
		interval = api.IntervalYear
	}
	o, ok := offer(p, interval)
	if !ok {
		return errors.New("this relay does not sell this plan at the moment")
	}
	st := termStyles(term)
	term.Printf("%s for %s, VAT included: %s.\n", st.head("falar "+planName(o.Plan)), price(o), planLimits(o.Limits))
	term.Printf("%s is sold in these countries: %s\n", planName(o.Plan), st.link(planCountries))
	page, err := c.checkout(ctx, term, a, api.PlanCheckout{Plan: o.Plan, Interval: o.Interval})
	if err != nil {
		return err
	}
	if err := c.showPage(term, "Pay on this page", page); err != nil {
		return err
	}
	return c.awaitPlan(ctx, term, a)
}

// onPlanAlready refuses an upgrade of an account that is on plan p.
func onPlanAlready(p api.Plan) error {
	text := "the account is on " + planName(p.Plan) + " already"
	switch {
	case !p.Managed:
	case p.State == api.PlanEnding:
		text += ", until it ends; falar plan manage keeps it"
	default:
		text += "; falar plan manage changes how it is paid"
	}
	return errors.New(text)
}

// checkout opens the payment page for r. When the relay wants its current
// terms accepted first, it asks as a login does and repeats the request.
func (c *CLI) checkout(ctx context.Context, term terminal, a adminAPI, r api.PlanCheckout) (api.PlanPage, error) {
	page, err := a.PlanCheckout(ctx, r)
	var de *daemonclient.Error
	if !errors.As(err, &de) || de.Status != daemon.StatusTermsRequired {
		return page, err
	}
	creds, err := paths.LoadCredentials(c.Dirs)
	if err != nil {
		return page, err
	}
	_, cfg, err := c.relayConfig(ctx, creds.Relay)
	if err != nil {
		return page, err
	}
	if cfg.TermsVersion == "" {
		return page, errTermsConfig
	}
	ok, err := c.askTerms(ctx, term, cfg, planUpgradeDeclined)
	if err != nil {
		return page, err
	}
	if !ok {
		return page, errTermsDeclined
	}
	r.TermsVersion = cfg.TermsVersion
	if page, err = a.PlanCheckout(ctx, r); err != nil {
		return page, err
	}
	term.Printf("%s\n", termStyles(term).ok(termsAgreed(cfg)))
	return page, nil
}

// showPage prints page on t, after what to do there, and opens it in the
// browser where there is one.
func (c *CLI) showPage(t terminal, todo string, page api.PlanPage) error {
	if err := daemon.CheckPlanPage(page.URL); err != nil {
		return err
	}
	if c.openBrowser(page.URL) {
		todo += "; it opens in your browser"
	}
	st := termStyles(t)
	t.Printf("%s:\n  %s\n%s\n", todo, st.link(page.URL), st.dim("Whoever has this address can use the page, so do not pass it on."))
	return nil
}

// awaitPlan waits until the account has left the Free plan and says how the
// wait ended.
func (c *CLI) awaitPlan(ctx context.Context, term terminal, a adminAPI) error {
	wait := c.waiting("Waiting for the payment")
	p, err := c.pollPlan(ctx, a)
	wait.end("")
	st := termStyles(term)
	switch {
	case errors.Is(err, errPlanWait):
		term.Printf("%s\n", st.warn(planNotActive))
		return errShown
	case notLoggedIn(err):
		term.Printf("%s\n", planAnyway)
		return err
	case err != nil: // an interrupt, whose ^C stands on the line
		term.Printf("\n%s\n", planAnyway)
		return err
	}
	term.Printf("%s\n", st.ok("The account is on "+escape(planName(p.Plan))+" now: "+planLimits(p.Limits)+"."))
	term.Printf("This holds on all your machines. falar plan shows it, falar plan manage changes or cancels it.\n")
	return nil
}

// pollPlan reads the plan until the account has left the Free plan. A read
// that fails is tried again over a new connection, which starts the daemon
// when it is gone: neither its restart nor a lost connection ends the wait.
func (c *CLI) pollPlan(ctx context.Context, a adminAPI) (api.Plan, error) {
	for deadline := time.Now().Add(planWait); time.Now().Before(deadline); {
		if err := sleepCtx(ctx, planPollGap); err != nil {
			return api.Plan{}, err
		}
		if a == nil {
			again, err := c.admin()
			if err != nil {
				continue // a stays nil; a failed dial returns a typed nil
			}
			a = again
		}
		p, err := readPlan(ctx, a)
		switch {
		case notLoggedIn(err), err == nil && p.Plan != api.PlanFree:
			return p, err
		case err != nil:
			a = nil
		}
	}
	return api.Plan{}, errPlanWait
}

// readPlan reads the plan within planReadTime.
func readPlan(ctx context.Context, a adminAPI) (api.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, planReadTime)
	defer cancel()
	return a.Plan(ctx)
}

// planManage runs falar plan manage: it opens the customer page.
func (c *CLI) planManage(ctx context.Context) error {
	term, a, p, err := c.planTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if !p.Managed {
		return errors.New("the account has no paid plan to manage; falar plan shows its plan")
	}
	page, err := a.PlanPortal(ctx)
	if err != nil {
		return err
	}
	return c.showPage(term, "Change the payment method, see invoices, switch between monthly and yearly, or cancel on this page", page)
}

// Texts of a withdrawal on a paid plan. The plan's answer does not say when
// it was bought, so the refund is stated as a rule.
const (
	withdrawPlanRefund = "  If you bought it 14 days ago or less, all you paid for it is refunded.\n" +
		"  A change to yearly payment counts as bought anew. Otherwise nothing is refunded,\n" +
		"  unless it is a yearly plan that has renewed.\n"
	withdrawPlanUnknown = "  falar could not read whether you have a paid plan. A paid plan ends at once,\n" +
		"  together with your account.\n" + withdrawPlanRefund
	withdrawPlanGone = "  Logging in again to stop the deletion does not bring a paid plan back.\n"
)

// withdrawalPlan says what a withdrawal does to a paid plan, or "" without
// one. A plan that cannot be read never keeps the user from withdrawing.
func (c *CLI) withdrawalPlan(ctx context.Context, a adminAPI) string {
	p, err := readPlan(ctx, a)
	switch {
	case notFound(err): // the relay has no plans
		return ""
	case err != nil:
		return withdrawPlanUnknown
	case p.Plan == api.PlanFree || p.Interval == "":
		return ""
	}
	text := "  Your " + escape(planName(p.Plan)) + " plan ends at once, together with your account.\n"
	until := cmp.Or(p.EndsAt, p.RenewsAt)
	switch {
	case p.State == api.PlanPastDue:
		text += "  Its last payment failed and is not tried again.\n"
	case until != nil:
		text += "  It is paid until " + c.stamp(*until) + ".\n"
	}
	return text + withdrawPlanRefund
}
