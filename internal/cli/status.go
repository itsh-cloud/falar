package cli

import (
	"context"
	"time"

	"falar.dev/falar/internal/daemon/store"
)

// status shows the daemon's state, alarms and warnings.
func (c *CLI) status(ctx context.Context) error {
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	st, err := d.Status(ctx)
	if err != nil {
		return err
	}
	c.printf("State: %s\n", escape(st.State))
	if st.DeviceName != "" {
		c.printf("Device: %q (%s)\nAccount: %s\nChain position: %d\n", escape(st.DeviceName), st.DeviceID, escape(st.Account), st.ChainSeq)
	}
	if st.Connected {
		c.printf("Relay: connected over %s\n", escape(st.Transport))
	} else {
		c.printf("Relay: not connected\n")
	}
	s := st.Stops
	for _, line := range []struct {
		on   bool
		text string
	}{
		{s.Genesis, "the relay serves another chain for this account, as after an account reset; " +
			"check falar devices on another device of the account"},
		{s.Fork, "a fork of the device chain is proven: the relay misbehaved or a device key was misused; " +
			"pair this device again as a new device with falar login --rejoin"},
		{s.Self, "a chain link signed with this device's key is not in its own record, so its key may be in someone else's hands; " +
			"pair this device again as a new device with falar login --rejoin, which revokes its old ID"},
		{s.Relay != "", "the relay's chain does not match: " + s.Relay},
	} {
		if line.on {
			c.printf("ALARM: %s. Messages are paused.\n", escape(line.text))
		}
	}
	for id, reason := range s.Claims {
		c.printf("ALARM: device %s %s. Messages are paused.\n", id, escape(reason))
	}
	for _, w := range st.Warnings {
		c.printf("Warning: %s (%d times, last %s)\n", escape(w.Detail), w.Count, w.LastAt.Local().Format(time.DateTime))
	}
	if st.MoreWarnings > 0 {
		c.printf("%d more warnings\n", st.MoreWarnings)
	}
	if c.recoveryUnsettled() {
		c.printf("Warning: %s\n", replacementUnsettled)
	}
	c.printf("Unread messages: %d\n", st.Unread)
	return nil
}

// recoveryUnsettled reports whether a replacement of the recovery key is
// stored as unsettled. The daemon's sync accepts the replacement without
// clearing the record, so its own link's status decides.
func (c *CLI) recoveryUnsettled() bool {
	st, err := store.Open(c.Dirs.StateDB())
	if err != nil {
		return false
	}
	defer func() { _ = st.Close() }()
	h, ok, err := replacementHash(st)
	if err != nil || !ok {
		return err != nil
	}
	own, err := st.OwnLinks()
	if err != nil {
		return true
	}
	for _, o := range own {
		if o.Link.Hash() == h {
			return o.Status != store.OwnAccepted
		}
	}
	return true
}
