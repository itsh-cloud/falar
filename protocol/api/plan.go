package api

import (
	"time"

	"falar.dev/falar/protocol/devicekey"
)

// Paths of an account's plan.
const (
	PathPlan         = "/v1/plan"
	PathPlanCheckout = "/v1/plan/checkout"
	PathPlanPortal   = "/v1/plan/portal"
	PathPlanMachines = "/v1/plan/machines"
)

// Plans.
const (
	PlanFree     = "free"
	PlanPro      = "pro"
	PlanBusiness = "business"
)

// How often a plan is paid.
const (
	IntervalMonth = "month"
	IntervalYear  = "year"
)

// States of a plan.
const (
	PlanActive  = "active"
	PlanPastDue = "past_due" // the last payment failed and is tried again
	PlanEnding  = "ending"   // cancelled, and in effect until EndsAt
)

// Plan answers GET /v1/plan. Interval is empty for a plan nobody pays for.
// RenewsAt is set while an active plan is paid for, EndsAt while it ends.
// Managed reports that the account has a customer page, for PathPlanPortal.
// Offers are what PathPlanCheckout sells the account now.
//
// An account with more machines than Limits.Machines has the rest paused:
// the machines in Keep run first, then the others in the order they joined.
// Paused are the machines paused now, in that order, and Pauses, on a plan
// other than free, those that would be paused if the plan ended now. Keep is
// what the user chose with PathPlanMachines, and KeepMax how many machines
// run on the free plan: on the free plan itself, the account's own limit.
type Plan struct {
	Plan     string      `json:"plan"`
	State    string      `json:"state"`
	Interval string      `json:"interval,omitempty"`
	RenewsAt *time.Time  `json:"renews_at,omitempty"`
	EndsAt   *time.Time  `json:"ends_at,omitempty"`
	Managed  bool        `json:"managed,omitempty"`
	Limits   PlanLimits  `json:"limits"`
	Use      PlanUse     `json:"use"`
	Offers   []PlanOffer `json:"offers,omitempty"`

	Paused  []devicekey.ID `json:"paused,omitempty"`
	Pauses  []devicekey.ID `json:"pauses,omitempty"`
	Keep    []devicekey.ID `json:"keep,omitempty"`
	KeepMax int            `json:"keep_max,omitempty"`
}

// PlanLimits are what a plan allows: machines, bytes per file, of uploads
// per UTC calendar month and of files waiting at once, and project links,
// which the relay sends only to a caller that named FeatureProjects.
type PlanLimits struct {
	Machines    int   `json:"machines"`
	FileBytes   int64 `json:"file_bytes"`
	MonthBytes  int64 `json:"month_bytes"`
	StoredBytes int64 `json:"stored_bytes"`
	Projects    int   `json:"projects,omitempty"`
}

// PlanUse is how much of its limits an account uses. Projects is sent like
// PlanLimits.Projects, and absent when there is none.
type PlanUse struct {
	Machines    int   `json:"machines"`
	MonthBytes  int64 `json:"month_bytes"`
	StoredBytes int64 `json:"stored_bytes"`
	Projects    int   `json:"projects,omitempty"`
}

// PlanOffer is a plan for sale. Amount is in the currency's smallest unit
// and includes VAT.
type PlanOffer struct {
	Plan     string     `json:"plan"`
	Interval string     `json:"interval"`
	Amount   int64      `json:"amount"`
	Currency string     `json:"currency"`
	Limits   PlanLimits `json:"limits"`
}

// PlanCheckout is POST /v1/plan/checkout: it opens a payment page for an
// offer. TermsVersion is the terms version the user accepted just now, sent
// only after the relay answered CodeTermsRequired.
type PlanCheckout struct {
	Plan         string `json:"plan"`
	Interval     string `json:"interval"`
	TermsVersion string `json:"terms_version,omitempty"`
}

// PlanPage answers PathPlanCheckout and PathPlanPortal. Whoever has URL can
// use the page, so it is shown to the user only and never logged.
type PlanPage struct {
	URL string `json:"url"`
}

// PlanMachines is POST /v1/plan/machines: it replaces the machines the user
// chose to keep running at the machine limit, at most Plan.KeepMax. An empty
// list removes the choice.
type PlanMachines struct {
	Keep []devicekey.ID `json:"keep"`
}
