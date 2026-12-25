package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

// maxMachines is the most machines a relay lets an account have.
const maxMachines = 100

// machineNames names machines by ID in prose, from the device list of this
// device. One that is not in the list has its ID alone.
func machineNames(devs []daemon.DeviceInfo) func(devicekey.ID) string {
	n := idLenOf(devs, func(d daemon.DeviceInfo) string { return d.ID.String() })
	return func(id devicekey.ID) string {
		i := slices.IndexFunc(devs, func(d daemon.DeviceInfo) bool { return d.ID == id })
		if i < 0 {
			return short(id.String(), n)
		}
		name := quote(devs[i].Name) + " (" + short(id.String(), n) + ")"
		if devs[i].Self {
			name += ", this machine"
		}
		return name
	}
}

func idLines(ids []devicekey.ID, name func(devicekey.ID) string) string {
	var b strings.Builder
	for _, id := range ids {
		b.WriteString("  " + name(id) + "\n")
	}
	return b.String()
}

// split puts the machines of devs in the relay's order, the ones in keep
// first and then by when they joined, and returns the first limit of them,
// which work, and the others, which are paused.
func split(devs []daemon.DeviceInfo, keep []devicekey.ID, limit int) (work, paused []devicekey.ID) {
	ms := slices.DeleteFunc(slices.Clone(devs), func(d daemon.DeviceInfo) bool { return d.Kind != string(chain.KindDevice) })
	rank := func(d daemon.DeviceInfo) int {
		if slices.Contains(keep, d.ID) {
			return 0
		}
		return 1
	}
	slices.SortFunc(ms, func(a, b daemon.DeviceInfo) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.AddedSeq, b.AddedSeq), cmp.Compare(a.ID.String(), b.ID.String()))
	})
	ids := make([]devicekey.ID, len(ms))
	for i, d := range ms {
		ids[i] = d.ID
	}
	n := min(max(limit, 0), len(ids))
	return ids[:n], ids[n:]
}

// keepMachines runs falar devices keep: it stores which machines stay active
// when the plan allows fewer than the account has. With reset it removes the
// choice, and the machines that joined first stay.
func (c *CLI) keepMachines(ctx context.Context, args []string, reset bool) error {
	switch {
	case reset && len(args) > 0:
		return usagef("falar devices keep takes machines or --reset, not both")
	case !reset && len(args) == 0:
		return usagef("name the machines to keep, or use --reset")
	}
	term, a, p, err := c.planTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	if p.KeepMax == 0 {
		return errors.New(daemon.TextNoChoice)
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return err
	}
	keep, err := pickMachines(args, devs)
	if err != nil {
		return err
	}
	if len(keep) > p.KeepMax {
		return fmt.Errorf("%s named, but only %d can keep working on Free", plural(len(keep), "machine", "machines"), p.KeepMax)
	}
	c.showChoice(term, p, devs, keep)
	question := "Keep these machines?"
	if reset {
		question = "Remove your choice?"
	}
	if err := requireYes(ctx, term, question); err != nil {
		return err
	}
	if err := a.PlanMachines(ctx, keep); err != nil {
		return err
	}
	done := "Your choice was saved. falar plan shows it, falar devices keep changes it."
	if reset {
		done = "Your choice was removed."
	}
	term.Printf("%s\n", termStyles(term).ok(done))
	return nil
}

// pickMachines returns the machines args name, each once.
func pickMachines(args []string, devs []daemon.DeviceInfo) ([]devicekey.ID, error) {
	keep := []devicekey.ID{}
	for _, arg := range args {
		d, err := resolveDevice(arg, devs, false)
		switch {
		case err != nil:
			return nil, err
		case d.Kind != string(chain.KindDevice):
			return nil, fmt.Errorf("%s is not a machine", quote(arg))
		case !slices.Contains(keep, d.ID):
			keep = append(keep, d.ID)
		}
	}
	return keep, nil
}

// showChoice prints what works and what is paused with keep: now, where the
// account is over its limit, and once a paid plan ends.
func (c *CLI) showChoice(term terminal, p api.Plan, devs []daemon.DeviceInfo, keep []devicekey.ID) {
	st := termStyles(term)
	name := machineNames(devs)
	show := func(when string, limit int) {
		work, paused := split(devs, keep, limit)
		if len(paused) == 0 {
			return
		}
		term.Printf("%s\n%s", st.head("These machines keep working"+when+":"), idLines(work, name))
		term.Printf("%s\n%s", st.head("These machines are paused"+when+":"), idLines(paused, name))
	}
	if p.Plan != api.PlanFree {
		show("", p.Limits.Machines)
		show(" when "+escape(planName(p.Plan))+" ends", p.KeepMax)
	} else {
		show("", p.KeepMax)
	}
	if _, paused := split(devs, keep, p.KeepMax); len(paused) == 0 {
		term.Printf("The account has no more machines than Free allows (%d), so none is paused. The choice is kept for later.\n", p.KeepMax)
	}
}

// pausedText lists the machines p pauses, now or once it ends, and what the
// user can do about it.
func pausedText(p api.Plan, devs []daemon.DeviceInfo, st styles) string {
	name := machineNames(devs)
	var s string
	if len(p.Paused) > 0 {
		s += "\n" + st.warn("These machines are paused, because the account has more than its plan allows:") + "\n" + idLines(p.Paused, name)
		ways := [][2]string{{"falar devices keep", "choose the machines that keep working"}, {"falar devices revoke", "remove a machine you no longer need"}}
		if o, ok := offer(p, api.IntervalMonth); ok && o.Limits.Machines > p.Limits.Machines {
			ways = append(ways, [2]string{"falar plan upgrade", fmt.Sprintf("raise the limit to %d machines", o.Limits.Machines)})
		}
		s += "A paused machine neither sends nor receives. Nothing on it is deleted. What you can do:\n"
		for _, w := range ways {
			s += fmt.Sprintf("  %-20s  %s\n", w[0], w[1])
		}
	}
	if len(p.Pauses) > 0 {
		s += "\nWhen " + escape(planName(p.Plan)) + " ends, these machines are paused:\n" + idLines(p.Pauses, name) +
			st.dim("falar devices keep chooses the machines that keep working.") + "\n"
	}
	return s
}

// pausedMachines returns the IDs of the paused machines, or false when the
// relay does not say, as one without plans.
func pausedMachines(ctx context.Context, a adminAPI) ([]devicekey.ID, bool) {
	p, err := readPlan(ctx, a)
	return p.Paused, err == nil && p.KeepMax > 0
}
