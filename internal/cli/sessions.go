package cli

import (
	"context"
	"errors"
)

func (c *CLI) daemonClient() (daemonAPI, error) {
	if c.Daemon == nil {
		return nil, errors.New("the daemon is not available")
	}
	return c.Daemon()
}

// sessions lists the account's agent sessions.
func (c *CLI) sessions(ctx context.Context) error {
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	list, err := d.Peers(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		c.printf("No sessions.\n")
		return nil
	}
	st := c.outStyles()
	for _, p := range list {
		self := ""
		if p.Self {
			self = "  (this machine)"
		}
		c.printf("%s  %q on %q, %s, %s%s\n", st.hi(escape(p.ID)), escape(p.Name), escape(p.Machine), st.state(sessionStates, escape(p.Status)), escape(p.Harness), self)
	}
	return nil
}
