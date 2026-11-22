package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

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
	}
	return usagef("devices takes list, approve [DEVICE-ID] or revoke DEVICE-ID")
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
	c.printf("Devices:\n")
	for _, d := range devs {
		note := ""
		if d.Self {
			note = " (this device)"
		}
		c.printf("  %s  %q  %s, added %s%s\n", d.ID, escape(d.Name), escape(d.Kind), d.AddedAt.Format(time.DateTime), note)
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
	c.printf("Devices waiting for approval:\n")
	for _, p := range pend {
		c.printf("  %s  since %s\n", p.JoinerDevice, p.CreatedAt.Format(time.DateTime))
	}
	if len(pend) > 1 {
		c.printf("Several devices are waiting. Approve only the device you are setting up, by its ID.\n")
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
	c.printf("Code: %s\n", escape(ap.SAS))
	c.printf("Device name: \"\u2068%s\u2069\"\n", escape(ap.JoinerName))
	c.printf("Device ID: %s\n", ap.JoinerID)
	c.printf("Has the new device accepted the code? [y/N] ")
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
	c.printf("Device %s was added.\n", done.DeviceID)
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
	c.printf("Device %s was revoked (chain position %d).\n", dev, r.Seq)
	return nil
}
