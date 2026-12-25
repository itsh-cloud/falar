package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/filecrypt"
)

// Admin routes for the account's plan, relayed to the relay's routes of the
// same shapes.
const (
	PathPlan         = "/plan"
	PathPlanCheckout = "/plan/checkout"
	PathPlanPortal   = "/plan/portal"
	PathPlanMachines = "/plan/machines"
)

// StatusTermsRequired answers a checkout that has to carry the relay's
// current terms version first.
const StatusTermsRequired = http.StatusPreconditionRequired

// TextNoPlans answers a plan request at a relay without the plan routes.
const TextNoPlans = "this relay has no plans"

// TextNoChoice answers a choice of machines at a relay that pauses none.
const TextNoChoice = "this relay does not pause machines, so there is nothing to choose"

// Hosts of the payment page and the customer page.
const (
	hostCheckout = "checkout.stripe.com"
	hostPortal   = "billing.stripe.com"
)

// pageChars are the characters an address of a page may have: those of RFC
// 3986 without "'" and "$", since opening it can pass through a shell script.
const pageChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!&()*+,;=%"

// errPlanPage never holds the address: whoever has it can use the page.
var errPlanPage = errors.New("the relay answered with an address that is no payment or customer page")

// CheckPlanPage refuses an address the user is not to be sent to.
func CheckPlanPage(page string) error {
	u, err := url.Parse(page)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host != hostCheckout && u.Host != hostPortal ||
		strings.ContainsFunc(page, func(r rune) bool { return !strings.ContainsRune(pageChars, r) }) {
		return errPlanPage
	}
	return nil
}

// relayMissing reports whether the relay answered 404: with its own code, or
// as a relay of an earlier release answers a route it does not have.
func relayMissing(err error) bool {
	var ae *relay.APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// plan reads the account's plan from the relay.
func (d *daemon) plan(ctx context.Context) (api.Plan, error) {
	p, err := d.relay.Plan(ctx)
	switch {
	case relayMissing(err):
		return api.Plan{}, userErr(http.StatusNotFound, "%s", TextNoPlans)
	case err != nil:
		return api.Plan{}, d.accountFailure("cannot read the plan", err)
	}
	d.notePlan(p)
	return p, nil
}

// planCheckout opens a payment page for an offer.
func (d *daemon) planCheckout(ctx context.Context, in api.PlanCheckout) (api.PlanPage, error) {
	page, err := d.relay.PlanCheckout(ctx, in)
	switch code := relay.ErrorCode(err); {
	case relayMissing(err):
		return api.PlanPage{}, userErr(http.StatusNotFound, "this relay sells no plans")
	case code == api.CodeConflict:
		return api.PlanPage{}, userErr(http.StatusConflict, "the account is on a plan already; falar plan shows it")
	case code == api.CodeTermsRequired:
		return api.PlanPage{}, userErr(StatusTermsRequired, "%s", api.Error{Code: code}.Text())
	}
	return d.planPage(page, "cannot open a payment page", err)
}

// planPortal opens the account's customer page.
func (d *daemon) planPortal(ctx context.Context) (api.PlanPage, error) {
	page, err := d.relay.PlanPortal(ctx)
	if relayMissing(err) || relay.ErrorCode(err) == api.CodeConflict {
		return api.PlanPage{}, userErr(http.StatusNotFound, "the account has no customer page")
	}
	return d.planPage(page, "cannot open the customer page", err)
}

// planPage passes on the relay's answer to a request for a page, or its
// failure err at what.
func (d *daemon) planPage(page api.PlanPage, what string, err error) (api.PlanPage, error) {
	if err != nil {
		return api.PlanPage{}, d.accountFailure(what, err)
	}
	if err := CheckPlanPage(page.URL); err != nil {
		return api.PlanPage{}, userErr(http.StatusBadGateway, "%s", err.Error())
	}
	return page, nil
}

// limitPlan reads the plan for the text of a refusal, or returns false when
// it cannot be read soon.
func (d *daemon) limitPlan(ctx context.Context) (api.Plan, bool) {
	ctx, cancel := context.WithTimeout(ctx, postTimeout)
	defer cancel()
	p, err := d.relay.Plan(ctx)
	return p, err == nil
}

// raisable reports whether the relay sells the account a plan in which limit
// is higher than in p. An account can have more than its plan's own limits.
func raisable(p api.Plan, limit func(api.PlanLimits) int64) bool {
	return p.Plan == api.PlanFree && slices.ContainsFunc(p.Offers, func(o api.PlanOffer) bool { return limit(o.Limits) > limit(p.Limits) })
}

func machinesOf(l api.PlanLimits) int64 { return int64(l.Machines) }
func fileOf(l api.PlanLimits) int64     { return l.FileBytes }
func monthOf(l api.PlanLimits) int64    { return l.MonthBytes }
func storedOf(l api.PlanLimits) int64   { return l.StoredBytes }

// upgradeHint ends the text of a refusal at limit of p that a paid plan
// raises. It is empty when the relay sells the account none.
func upgradeHint(p api.Plan, limit func(api.PlanLimits) int64, agent bool) string {
	switch {
	case !raisable(p, limit):
		return ""
	case agent:
		return "; your user can raise the limit with falar plan upgrade in a terminal"
	}
	return "; falar plan upgrade raises the limit"
}

// machineLimitError ends an approval because the account has as many
// machines as its plan allows.
type machineLimitError struct{ error }

func (e machineLimitError) Unwrap() error { return e.error }

// machineLimit is the refusal at the machine limit, for an agent or for the
// user.
func (d *daemon) machineLimit(ctx context.Context, agent bool) error {
	limit, way := "machine limit", "revoke a device"
	if p, ok := d.limitPlan(ctx); ok && p.Limits.Machines > 0 {
		limit = "limit of " + plural(p.Limits.Machines, "machine", "machines")
		switch {
		case !raisable(p, machinesOf):
		case agent:
			way += ", or ask your user to raise the limit with falar plan upgrade in a terminal"
		default:
			way += ", or raise the limit with falar plan upgrade"
		}
	}
	return machineLimitError{userErr(http.StatusForbidden, "the account is at its %s: %s, then approve the new machine again while it waits", limit, way)}
}

// minBlobCount is what an upload counts at least toward the quotas.
const minBlobCount = 64 << 10

// uploadRefusal is why the relay refused a file of size bytes with code. Only
// agents read it.
func (d *daemon) uploadRefusal(ctx context.Context, code string, size int64) string {
	const refused = "the relay refused a file: "
	plain := refused + api.Error{Code: code}.Text()
	if code != api.CodeTooLarge && code != api.CodeLimitReached {
		return plain
	}
	p, ok := d.limitPlan(ctx)
	if !ok {
		return plain
	}
	l := p.Limits
	hint := func(limit func(api.PlanLimits) int64) string { return upgradeHint(p, limit, true) }
	if code == api.CodeTooLarge {
		if size <= l.FileBytes {
			return plain
		}
		return refused + "it is larger than " + Size(l.FileBytes) + ", the most a file of this account may have" + hint(fileOf)
	}
	counted := max(size+filecrypt.Overhead, minBlobCount)
	month := Size(l.MonthBytes) + " of uploads per calendar month (UTC)"
	stored := Size(l.StoredBytes) + " of files waiting on the relay at once"
	switch {
	case p.Use.MonthBytes+counted > l.MonthBytes:
		return refused + "it would take the account over its limit of " + month + hint(monthOf)
	case p.Use.StoredBytes+counted > l.StoredBytes:
		return refused + "it would take the account over its limit of " + stored + ", which frees up as they are received" + hint(storedOf)
	}
	return refused + "it would have taken the account over its limit of " + month + " or of " + stored + hint(monthOf)
}

// Size writes n bytes in the largest binary unit that fits, with at most one
// decimal, cut and not rounded, so that no use reads as its whole limit
// before it is.
func Size(n int64) string {
	units := []struct {
		name  string
		shift uint
	}{{"GiB", 30}, {"MiB", 20}, {"KiB", 10}}
	for _, u := range units {
		if n >= 1<<u.shift {
			whole, tenth := n>>u.shift, (n&(1<<u.shift-1))*10>>u.shift
			if tenth == 0 {
				return fmt.Sprintf("%d %s", whole, u.name)
			}
			return fmt.Sprintf("%d.%d %s", whole, tenth, u.name)
		}
	}
	return fmt.Sprintf("%d bytes", n)
}
