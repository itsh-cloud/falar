package cli

import (
	"context"
	"time"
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
		{s.Genesis, "the relay serves another chain for this account, as after an account reset"},
		{s.Fork, "a fork of the device chain is proven: the relay misbehaved or a device key was misused; pair this device again"},
		{s.Self, "a chain link signed with this device's key is not in its own record; revoke this device from another one and pair it again"},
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
	c.printf("Unread messages: %d\n", st.Unread)
	return nil
}
