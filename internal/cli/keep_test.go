package cli

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// keepHarness is a device of an account with four machines on plan p.
func keepHarness(t *testing.T, p api.Plan) *harness {
	t.Helper()
	h := planHarness(t, p)
	h.admin.devices = fixtureDevices()
	return h
}

func TestKeepMachines(t *testing.T) {
	named := func(names ...string) string {
		var s string
		for _, n := range names {
			id := map[string]devicekey.ID{"laptop": laptopID, "desk": deskID, "old desk": oldID, "phone": phoneID}[n]
			s += "  \"" + n + "\" (" + shortID(id.String()) + ")"
			if n == "laptop" {
				s += ", this machine"
			}
			s += "\n"
		}
		return s
	}
	works, paused := "These machines keep working:\n", "These machines are paused:\n"
	pro := "These machines keep working when Pro ends:\n"
	proPaused := "These machines are paused when Pro ends:\n"
	saved := "Keep these machines? [y/N] Your choice was saved. falar plan shows it, falar devices keep changes it.\n"
	few := freePlan()
	few.KeepMax = 4
	for name, c := range map[string]struct {
		plan api.Plan
		args []string
		keep []devicekey.ID
		term string
	}{
		"by name and by ID": {overPlan(), []string{"old desk", shortID(phoneID.String())}, []devicekey.ID{oldID, phoneID},
			works + named("old desk", "phone") + paused + named("laptop", "desk") + saved},
		"fewer than allowed": {overPlan(), []string{"phone"}, []devicekey.ID{phoneID},
			works + named("phone", "laptop") + paused + named("desk", "old desk") + saved},
		"one named twice": {overPlan(), []string{"phone", phoneID.String()}, []devicekey.ID{phoneID},
			works + named("phone", "laptop") + paused + named("desk", "old desk") + saved},
		"in advance": {pausingPlan(), []string{"desk", "phone"}, []devicekey.ID{deskID, phoneID},
			pro + named("desk", "phone") + proPaused + named("laptop", "old desk") + saved},
		"nothing to pause": {few, []string{"desk"}, []devicekey.ID{deskID},
			"The account has no more machines than Free allows (4), so none is paused. The choice is kept for later.\n" + saved},
		"reset": {overPlan(), []string{"--reset"}, []devicekey.ID{},
			works + named("laptop", "desk") + paused + named("old desk", "phone") + "Remove your choice? [y/N] Your choice was removed.\n"},
	} {
		t.Run(name, func(t *testing.T) {
			h := keepHarness(t, c.plan)
			h.term.answer("y")
			code, out := h.run(nil, append([]string{"devices", "keep"}, c.args...)...)
			if code != 0 || len(h.admin.choices) != 1 || h.admin.choices[0] == nil || !slices.Equal(h.admin.choices[0], c.keep) {
				t.Fatalf("exit %d, sent %v:\n%s", code, h.admin.choices, out)
			}
			if got := h.term.output(); got != c.term {
				t.Errorf("terminal:\n%s\nwant:\n%s", got, c.term)
			}
		})
	}
}

func TestKeepMachinesRefused(t *testing.T) {
	older := freePlan() // a relay that pauses no machines sends no keep_max
	for name, c := range map[string]struct {
		plan   api.Plan
		args   []string
		answer string
		err    error
		code   int
		want   string
	}{
		"unknown":        {overPlan(), []string{"desk", "nope"}, "y", nil, 1, "no device matches \"nope\""},
		"the recovery":   {overPlan(), []string{"recovery"}, "y", nil, 1, "\"recovery\" is not a machine"},
		"too many":       {overPlan(), []string{"laptop", "desk", "phone"}, "y", nil, 1, "3 machines named, but only 2 can keep working on Free"},
		"a no":           {overPlan(), []string{"desk"}, "n", nil, 1, "nothing was changed"},
		"nothing named":  {overPlan(), nil, "y", nil, 2, "name the machines to keep, or use --reset"},
		"both":           {overPlan(), []string{"desk", "--reset"}, "y", nil, 2, "not both"},
		"an older relay": {older, []string{"desk"}, "y", nil, 1, daemon.TextNoChoice},
		"at the daemon": {overPlan(), []string{"desk"}, "y", &daemonclient.Error{Status: http.StatusTooManyRequests, Text: "too often"},
			1, "too often"},
	} {
		t.Run(name, func(t *testing.T) {
			h := keepHarness(t, c.plan)
			h.admin.choiceErr = c.err
			h.term.answer(c.answer)
			code, out := h.run(nil, append([]string{"devices", "keep"}, c.args...)...)
			if code != c.code || !strings.Contains(out, c.want) || strings.Contains(h.term.output(), "saved") {
				t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
			}
			if c.err == nil && len(h.admin.choices) != 0 {
				t.Errorf("sent %v", h.admin.choices)
			}
		})
	}
	h := planHarness(t) // no plan at all
	h.admin.devices = fixtureDevices()
	h.term.answer("y")
	if code, out := h.run(nil, "devices", "keep", "desk"); code != 1 || !strings.Contains(out, daemon.TextNoPlans) {
		t.Errorf("a relay without plans: exit %d:\n%s", code, out)
	}
	h = keepHarness(t, overPlan())
	h.noTerm = true
	if code, out := h.run(nil, "devices", "keep", "desk"); code != 1 || !strings.Contains(out, daemon.TextRefused) || len(h.admin.choices) != 0 {
		t.Errorf("no terminal: exit %d:\n%s", code, out)
	}
}

func TestDevicesPaused(t *testing.T) {
	h := devicesHarness(t)
	h.admin.pairings = nil
	p := overPlan()
	p.Paused = []devicekey.ID{laptopID, oldID, phoneID}
	h.admin.planReads = []planRead{{p: p}}
	for name, args := range map[string][]string{"devices-paused": {"devices"}, "devices-paused.json": {"devices", "--json"}} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
}

func TestStatusPaused(t *testing.T) {
	h := newHarness(t, nil)
	st := fixtureStatus()
	st.State, st.Connected, st.Transport = daemon.StatePaused, false, ""
	h.daemon = &fakeDaemon{st: st}
	const want = "paused: the account has more machines than its plan allows; falar plan shows which ones are paused and what to do"
	if code, out, _ := h.runSplit(nil, "status"); code != 0 || !strings.Contains(out, want) {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if code, out, _ := h.runSplit(nil, "status", "--json"); code != 0 || !strings.Contains(out, `"state": "paused"`) {
		t.Errorf("exit %d:\n%s", code, out)
	}
}
