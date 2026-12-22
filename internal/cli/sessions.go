package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
)

func (c *CLI) daemonClient() (daemonAPI, error) {
	if c.Daemon == nil {
		return nil, errors.New("the daemon is not available")
	}
	return c.Daemon()
}

// statusRank orders sessions active, idle, offline, then any other.
func statusRank(s string) int {
	switch s {
	case api.StatusActive:
		return 0
	case api.StatusIdle:
		return 1
	case api.StatusOffline:
		return 2
	}
	return 3
}

type sessionJSON struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Machine    string   `json:"machine"`
	DeviceID   string   `json:"device_id"`
	ThisDevice bool     `json:"this_device"`
	Harness    string   `json:"harness"`
	Status     string   `json:"status"`
	LastSeenAt jsonTime `json:"last_seen_at"`
}

// sessions lists the account's agent sessions: this device's first, then
// by status, name and ID. Offline sessions show only with all.
func (c *CLI) sessions(ctx context.Context, all, asJSON bool) error {
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	list, err := d.PeersLastSeen(ctx)
	if err != nil {
		return err
	}
	slices.SortStableFunc(list, func(a, b daemon.Peer) int {
		if a.Self != b.Self {
			if a.Self {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(statusRank(a.Status), statusRank(b.Status)), cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	var shown []daemon.Peer
	hidden := 0
	for _, p := range list {
		if p.Status == api.StatusOffline && !all {
			hidden++
			continue
		}
		shown = append(shown, p)
	}
	if asJSON {
		out := struct {
			Sessions      []sessionJSON `json:"sessions"`
			HiddenOffline int           `json:"hidden_offline"`
		}{Sessions: []sessionJSON{}, HiddenOffline: hidden}
		for _, p := range shown {
			s := sessionJSON{ID: p.ID, Name: p.Name, Machine: p.Machine, DeviceID: p.DeviceID.String(), ThisDevice: p.Self,
				Harness: p.Harness, Status: p.Status}
			if p.LastSeenAt != nil {
				s.LastSeenAt = jsonTime(*p.LastSeenAt)
			}
			out.Sessions = append(out.Sessions, s)
		}
		return c.writeJSON(out)
	}
	st := c.outStyles()
	switch {
	case len(list) == 0:
		c.printf("No sessions.\n")
		return nil
	case len(shown) == 0:
		c.printf("No active or idle sessions.\n")
	default:
		n := idLenOf(shown, func(p daemon.Peer) string { return p.ID })
		tb := newTable(column{head: "ID"}, column{head: "NAME"}, column{head: "STATUS"}, column{head: "HARNESS"}, column{head: "LAST SEEN"})
		for _, p := range shown {
			seen := "-"
			if p.LastSeenAt != nil {
				seen = c.when(*p.LastSeenAt)
			}
			if p.Status == api.StatusOffline {
				tb.add(styledTxt(roleDim, short(p.ID, n)), styledTxt(roleDim, p.Name), styledTxt(roleDim, p.Status),
					styledTxt(roleDim, p.Harness), styledTxt(roleDim, seen))
				continue
			}
			tb.add(styledTxt(roleHi, short(p.ID, n)), txt(p.Name), stateCell(sessionStates, p.Status), txt(p.Harness), txt(seen))
		}
		c.printf("%s", tb.render(st))
		if hidden > 0 {
			c.printf("\n")
		}
	}
	if hidden > 0 {
		c.printf("%s\n", st.dim(hiddenNote(hidden, "offline session", "offline sessions", "falar sessions")))
	}
	return nil
}

// endSession ends a live session of this device. It is refused below a
// live session like every confirmation: an agent could otherwise end its
// own session and then confirm the rest.
func (c *CLI) endSession(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	st, err := d.StatusDirs(ctx)
	if err != nil {
		return err
	}
	items := make([]candidate, len(st.Sessions))
	for i, s := range st.Sessions {
		items[i] = candidate{id: s.ID, name: s.Name, named: true}
	}
	i, err := resolve(arg, kindSession, items)
	if err != nil {
		return err
	}
	pick := st.Sessions[i]
	n := idLenOf(st.Sessions, func(s daemon.LocalSessionInfo) string { return s.ID })
	named := fmt.Sprintf("%s (%s)", quote(pick.Name), short(pick.ID, n))
	term.Printf("Session %s, %s in %s\n", named, escape(pick.Harness), dirText(pick.Dir))
	if err := term.Flush(); err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, "End session "+named+"?")
	if err != nil {
		return err
	}
	if _, err := a.EndSession(ctx, pick.ID); err != nil {
		return err
	}
	term.Printf("%s\n", termStyles(term).ok("Session "+named+" ended."))
	return nil
}

// allowAsking lets a live session of this device prepare operations again
// after the user stopped it. It is refused below a live session, whose
// agent could otherwise lift its own stop.
func (c *CLI) allowAsking(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	s, err := c.linkSession(ctx, arg)
	if err != nil {
		return err
	}
	a, err := c.admin()
	if err != nil {
		return err
	}
	if err := a.AllowAsking(ctx, s.ID); err != nil {
		return err
	}
	term.Printf("%s\n", termStyles(term).ok(fmt.Sprintf("Session %s (%s) may prepare operations for you to confirm again.", quote(s.Name), shortID(s.ID))))
	return nil
}
