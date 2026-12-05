package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

func (c *CLI) devices(ctx context.Context, args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch {
	case sub == "list" && len(args) == 0:
		return c.listDevices(ctx)
	case sub == "approve" && len(args) <= 1:
		id := ""
		if len(args) == 1 {
			id = args[0]
		}
		return c.approve(ctx, id)
	case sub == "revoke" && len(args) == 1:
		return c.revoke(ctx, args[0])
	case sub == "rotations" && len(args) == 1:
		return c.rotations(ctx, args[0])
	case sub == "activity" && len(args) == 2 && args[0] == "compare":
		return c.compareActivity(ctx, args[1])
	case sub == "activity" && len(args) >= 1:
		return c.activity(ctx, args)
	}
	return usagef("devices takes list, approve [DEVICE-ID], revoke DEVICE-ID, rotations DEVICE-ID or activity DEVICE-ID")
}

func (c *CLI) admin() (adminAPI, error) {
	if c.Admin == nil {
		return nil, errors.New("the daemon is not available")
	}
	return c.Admin()
}

// openPairings are the pairings waiting for an approval.
func openPairings(ctx context.Context, a adminAPI) ([]api.PairingSummary, error) {
	list, err := a.Pairings(ctx)
	if err != nil {
		return nil, err
	}
	var out []api.PairingSummary
	for _, p := range list {
		if p.State == api.PairingCommitted {
			out = append(out, p)
		}
	}
	return out, nil
}

func (c *CLI) listDevices(ctx context.Context) error {
	a, err := c.admin()
	if err != nil {
		return err
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return err
	}
	st := c.outStyles()
	c.printf("%s\n", st.head("Devices:"))
	for _, d := range devs {
		note := ""
		if d.Self {
			note = " (this device)"
		}
		c.printf("  %s  %q  %s, added %s%s\n", st.hi(d.ID.String()), escape(d.Name), escape(d.Kind), d.AddedAt.Format(time.DateTime), note)
		if d.KeySince.IsZero() {
			continue
		}
		c.printf("      %s\n", st.dim(fmt.Sprintf("key since %s, %d rotations", d.KeySince.Format(time.DateTime), d.Rotations)))
		switch {
		case d.Self:
		case d.SeenAt.IsZero():
			c.printf("      %s\n", st.style(roleWarn, "not heard from yet"))
		case d.AckAt.IsZero():
			c.printf("      %s\n", st.dim(fmt.Sprintf("last heard from %s at chain position %d", d.SeenAt.Format(time.DateTime), d.Seq)))
		default:
			c.printf("      %s\n", st.dim(fmt.Sprintf("last heard from %s at chain position %d, last acknowledgement %s",
				d.SeenAt.Format(time.DateTime), d.Seq, d.AckAt.Format(time.DateTime))))
		}
		for _, seq := range d.MissingRevokes {
			c.printf("      %s\n", st.style(roleBad, fmt.Sprintf("has not shown the revoke at chain position %d, over an hour after it", seq)))
		}
	}
	pend, err := openPairings(ctx, a)
	if err != nil {
		return err
	}
	c.printPending(pend)
	return nil
}

// printPending lists waiting devices by ID and time only: their names are
// authenticated only once an approval has started.
func (c *CLI) printPending(pend []api.PairingSummary) {
	if len(pend) == 0 {
		return
	}
	st := c.outStyles()
	c.printf("%s\n", st.head("Devices waiting for approval:"))
	for _, p := range pend {
		c.printf("  %s  since %s\n", st.hi(p.JoinerDevice.String()), p.CreatedAt.Format(time.DateTime))
	}
	if len(pend) > 1 {
		c.printf("%s\n", st.warn("Several devices are waiting. Approve only the device you are setting up, by its ID."))
	}
}

// approve approves the pairing of device id, showing the code before the
// name and asking whether the new device accepted the code.
func (c *CLI) approve(ctx context.Context, id string) error {
	a, err := c.admin()
	if err != nil {
		return err
	}
	pend, err := openPairings(ctx, a)
	if err != nil {
		return err
	}
	var pick *api.PairingSummary
	switch {
	case id == "" && len(pend) == 0:
		return errors.New("no device is waiting for approval")
	case id == "" && len(pend) > 1:
		c.printPending(pend)
		return usagef("several devices are waiting; name the one to approve")
	case id == "":
		pick = &pend[0]
	default:
		dev, err := devicekey.ParseID(id)
		if err != nil {
			return usagef("invalid device ID")
		}
		for i := range pend {
			if pend[i].JoinerDevice == dev {
				pick = &pend[i]
			}
		}
		if pick == nil {
			return fmt.Errorf("device %s is not waiting for approval", dev)
		}
	}
	ap, err := a.Approve(ctx, pick.ID)
	if err != nil {
		return err
	}
	if ap.JoinerID != pick.JoinerDevice {
		_ = a.Abort(ctx, pick.ID)
		return errors.New("the device that answered is not the device that asked to join; the pairing was aborted")
	}
	st := c.outStyles()
	c.printf("Code: %s\n", st.hi(escape(ap.SAS)))
	c.printf("Device name: \"\u2068%s\u2069\"\n", st.hi(escape(ap.JoinerName)))
	c.printf("Device ID: %s\n", st.hi(ap.JoinerID.String()))
	c.printf("%s [y/N] ", st.ask("Has the new device accepted the code?"))
	answer, err := c.readLine(ctx)
	if err != nil || !strings.EqualFold(answer, "y") {
		c.printf("\n")
		if aerr := a.Abort(context.WithoutCancel(ctx), pick.ID); aerr != nil {
			return fmt.Errorf("the approval was cancelled, but the pairing could not be aborted: %w", aerr)
		}
		return errors.New("the approval was cancelled")
	}
	done, err := a.Confirm(ctx, pick.ID)
	if err != nil {
		return err
	}
	c.printf("%s\n", st.ok(fmt.Sprintf("Device %s was added.", done.DeviceID)))
	return nil
}

func (c *CLI) revoke(ctx context.Context, id string) error {
	dev, err := devicekey.ParseID(id)
	if err != nil {
		return usagef("invalid device ID")
	}
	a, err := c.admin()
	if err != nil {
		return err
	}
	r, err := a.Revoke(ctx, dev)
	if err != nil {
		return err
	}
	c.printf("%s\n", c.outStyles().ok(fmt.Sprintf("Device %s was revoked (chain position %d).", dev, r.Seq)))
	return nil
}

// selfID returns this device's ID from the device list.
func selfID(ctx context.Context, a adminAPI) (devicekey.ID, error) {
	devs, err := a.Devices(ctx)
	if err != nil {
		return devicekey.ID{}, err
	}
	for _, d := range devs {
		if d.Self {
			return d.ID, nil
		}
	}
	return devicekey.ID{}, errors.New("this device is not in the device list")
}

// rotations lists a device's rotate links, to be compared with the same
// listing on another device by chain position and link hash.
func (c *CLI) rotations(ctx context.Context, id string) error {
	dev, err := devicekey.ParseID(id)
	if err != nil {
		return usagef("invalid device ID")
	}
	a, err := c.admin()
	if err != nil {
		return err
	}
	self, err := selfID(ctx, a)
	if err != nil {
		return err
	}
	rots, err := a.Rotations(ctx, dev)
	if err != nil {
		return err
	}
	if len(rots) == 0 {
		c.printf("Device %s has no rotate links.\n", dev)
		return nil
	}
	st := c.outStyles()
	c.printf("%s\n", st.head(fmt.Sprintf("Rotate links of device %s:", dev)))
	for _, r := range rots {
		link, _ := r.LinkHash.MarshalText()
		key, _ := r.EncHash.MarshalText()
		note := ""
		switch {
		case r.NotAccepted:
			note = "  " + st.style(roleWarn, "signed here, not in the chain")
		case dev == self && !r.SignedHere:
			note = "  " + st.style(roleBad, "NOT signed by this device")
		}
		c.printf("  seq %d  %s  link %s  key %s%s\n", r.Seq, r.Time.Format(time.DateTime), link, key, note)
	}
	return nil
}

// activity prints the envelopes this device signed to and accepted from a
// device, per day, or with --entries the block that compare reads.
func (c *CLI) activity(ctx context.Context, args []string) error {
	dev, err := devicekey.ParseID(args[0])
	if err != nil {
		return usagef("invalid device ID")
	}
	req := daemon.ActivityReq{Device: dev}
	rest := args[1:]
	if len(rest) > 0 && rest[0] == "--entries" {
		req.Entries, rest = true, rest[1:]
		if len(rest) == 2 && rest[0] == "--days" {
			n, err := strconv.Atoi(rest[1])
			if err != nil || n < 1 || n > 30 {
				return usagef("--days takes 1 to 30")
			}
			req.Days, rest = n, nil
		}
	}
	if len(rest) > 0 {
		return usagef("activity takes DEVICE-ID [--entries [--days N]] or compare DEVICE-ID")
	}
	a, err := c.admin()
	if err != nil {
		return err
	}
	rep, err := a.Activity(ctx, req)
	if err != nil {
		return err
	}
	if req.Entries {
		return daemon.WriteActivityBlock(c.Out, rep)
	}
	st := c.outStyles()
	c.printf("%s\n", st.head(fmt.Sprintf("Envelopes with device %s per UTC day; this device's records are complete from %s:", dev, rep.SentSince.Format(time.DateTime))))
	if len(rep.Days) == 0 {
		c.printf("  %s\n", st.dim("none"))
	}
	for _, d := range rep.Days {
		note := ""
		if d.Incomplete {
			note = "  " + st.style(roleWarn, "incomplete")
		}
		c.printf("  %s  signed to it %d  accepted from it %d%s\n", d.Day.Format(time.DateOnly), d.SignedTo, d.AcceptedFrom, note)
	}
	return nil
}

// compareActivity compares the block device id printed for this device,
// read from standard input, with this device's records.
func (c *CLI) compareActivity(ctx context.Context, id string) error {
	dev, err := devicekey.ParseID(id)
	if err != nil {
		return usagef("invalid device ID")
	}
	block, err := daemon.ReadActivityBlock(c.In)
	if err != nil {
		return fmt.Errorf("the input was refused, no verdict: %w", err)
	}
	a, err := c.admin()
	if err != nil {
		return err
	}
	mine, err := a.Activity(ctx, daemon.ActivityReq{Device: dev, Entries: true, From: block.From})
	if err != nil {
		return err
	}
	cmp, err := daemon.CompareActivity(mine, dev, block)
	if errors.Is(err, daemon.ErrBlockDevices) {
		return fmt.Errorf("the input was refused, no verdict: the block was printed by device %s for device %s, not by device %s for this device",
			block.Device, block.Peer, dev)
	}
	if err != nil {
		return err
	}
	if cmp.Empty() {
		return errors.New("nothing could be compared, no verdict: no time lies both in the block's range and in the range both devices' records cover")
	}
	c.printf("Compared the envelopes sent from %s to %s with the block device %s printed at %s.\n",
		cmp.From.Format(time.DateTime), cmp.To.Format(time.DateTime), dev, block.AsOf.Format(time.DateTime))
	st := c.outStyles()
	c.printf("%s\n", st.warn(daemon.CopyBlockNote))
	c.printf("%d envelopes match.\n", cmp.Matched)
	c.printEntries(cmp.OwnKeyMisused, roleBad, fmt.Sprintf("Device %s's block lists envelopes as accepted from this device that this device never signed (or signed differently); "+
		"if the block came unaltered from device %s, this device's key signed envelopes this device did not send.", dev, dev))
	c.printEntries(cmp.PeerKeyMisused, roleBad, fmt.Sprintf("This device accepted envelopes from device %s that its block does not list as signed, or lists with other content: "+
		"the key of device %s is in other hands.", dev, dev))
	c.printEntries(cmp.NotAcceptedThere, roleWarn, fmt.Sprintf("Envelopes this device signed that device %s has not accepted: dropped, or not delivered yet. "+
		"This says nothing about either key.", dev))
	c.printEntries(cmp.NotAcceptedHere, roleWarn, fmt.Sprintf("Envelopes device %s signed that this device has not accepted: dropped, or not delivered yet. "+
		"This says nothing about either key.", dev))
	c.printEntries(cmp.Unjudged, roleHead, "Entries outside the compared range, with no verdict:")
	if len(cmp.OwnKeyMisused)+len(cmp.PeerKeyMisused) > 0 {
		return errors.New("the comparison shows a key signing envelopes its device did not send")
	}
	c.printf("%s\n", st.ok("No sign of a misused key in the compared range."))
	return nil
}

// printEntries lists es under title, which r styles.
func (c *CLI) printEntries(es []daemon.ActivityEntry, r role, title string) {
	if len(es) == 0 {
		return
	}
	c.printf("%s\n", c.outStyles().line(r, title))
	for _, e := range es {
		c.printf("  %s %s %s %s %s\n", escape(e.Dir), e.SentAt.Format(time.RFC3339), escape(e.Lane), escape(e.Form), escape(e.ID))
	}
}
