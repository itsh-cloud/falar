package cli

import (
	"context"
	"fmt"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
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
	sty := c.outStyles()
	c.printf("State: %s\n", sty.state(daemonStates, escape(st.State)))
	if st.DeviceName != "" {
		c.printf("Device: %q (%s)\nAccount: %s\nChain position: %d\n", escape(st.DeviceName), st.DeviceID, escape(st.Account), st.ChainSeq)
	}
	if st.Connected {
		c.printf("Relay: %s over %s\n", sty.style(roleOK, "connected"), escape(st.Transport))
	} else {
		c.printf("Relay: %s\n", sty.style(roleWarn, "not connected"))
	}
	s := st.Stops
	self := "a chain link signed with this device's key is not in its own record, so its key may be in someone else's hands; " +
		"pair this device again as a new device with falar login --rejoin, which revokes its old ID"
	if st.Links > 0 {
		self += "; its link keys sit in the same key store, so also end its links with falar link revoke"
	}
	for _, line := range []struct {
		on   bool
		text string
	}{
		{s.Genesis, "the relay serves another chain for this account, as after an account reset; " +
			"check falar devices on another device of the account"},
		{s.Fork, "a fork of the device chain is proven: the relay misbehaved or a device key was misused; " +
			"pair this device again as a new device with falar login --rejoin"},
		{s.Self, self},
		{s.Relay != "", "the relay's chain does not match: " + s.Relay},
	} {
		if line.on {
			c.printf("%s\n", sty.bad(fmt.Sprintf("ALARM: %s. Messages are paused.", escape(line.text))))
		}
	}
	for id, reason := range s.Claims {
		c.printf("%s\n", sty.bad(fmt.Sprintf("ALARM: device %s %s. Messages are paused.", id, escape(reason))))
	}
	for _, w := range st.Warnings {
		c.printf("%s\n", sty.warn(fmt.Sprintf("Warning: %s (%d times, last %s)", escape(w.Detail), w.Count, w.LastAt.Local().Format(time.DateTime))))
	}
	if st.MoreWarnings > 0 {
		c.printf("%s\n", sty.dim(fmt.Sprintf("%d more warnings", st.MoreWarnings)))
	}
	if c.recoveryUnsettled() {
		c.printf("%s\n", sty.warn("Warning: "+replacementUnsettled))
	}
	c.printf("Unread messages: %d\n", st.Unread)
	switch {
	case st.Version == "":
		c.printf("%s\n", sty.warn("an older falar daemon is running; restart it by running falar setup again"))
	case st.Version != Version:
		c.printf("%s\n", sty.warn(fmt.Sprintf("the running falar daemon is version %s; restart it by running falar setup again", escape(st.Version))))
	}
	if len(st.Sessions) > 0 {
		c.printf("%s\n", sty.head("Sessions on this device:"))
	}
	for _, s := range st.Sessions {
		c.printf("%s %q %s, %s, %s, %s\n", sty.hi(escape(s.ID)), escape(s.Name), escape(s.Harness), sty.state(sessionStates, escape(s.Status)), hooksSeen(s), wakeText(s.Wake))
	}
	return nil
}

// hooksSeen says when the session's hooks were last seen, or what makes
// them run.
func hooksSeen(s daemon.LocalSessionInfo) string {
	switch {
	case !s.HookSeen.IsZero():
		return "hooks seen " + ago(time.Since(s.HookSeen)) + " ago"
	case s.Harness == api.HarnessCodex:
		return "hooks: not seen (run falar setup, then choose Review hooks in Codex)"
	case s.Harness == api.HarnessClaudeCode:
		return "hooks: not seen (run falar setup)"
	}
	return "hooks: none"
}

// ago writes d in its largest whole unit.
func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(int(d/time.Second), 0))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}

// wakeText says how the daemon wakes the session.
func wakeText(w string) string {
	switch w {
	case daemon.WakeInbox:
		return "wake: inbox notice (Claude Code may hold or refuse it per its crossSessionInbound setting)"
	case daemon.WakeCodexQueue:
		return "wake: codex queue"
	case daemon.WakePaused:
		return "wake: paused after 5 wakes in a row; it resumes when the user next prompts"
	case daemon.WakeBypass:
		return "wake: off for sessions in bypass mode (wake_bypass_sessions in config.json)"
	case daemon.WakeNone, "":
		return "wake: none"
	}
	return "wake: " + escape(w)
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
