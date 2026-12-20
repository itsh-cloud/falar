package cli

import (
	"cmp"
	"context"
	"errors"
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
		ids := make([]string, len(shown))
		for i, p := range shown {
			ids[i] = p.ID
		}
		n := idLen(ids...)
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
		c.printf("%s\n", st.dim(plural(hidden, "offline session", "offline sessions")+" hidden; falar sessions --all shows "+pronoun(hidden)))
	}
	return nil
}

// pronoun is how a footer refers to n hidden things.
func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// stateCell is a state in its role from roles; an unknown one unstyled.
func stateCell(roles map[string]role, state string) cell {
	if r, ok := roles[state]; ok {
		return styledTxt(r, state)
	}
	return txt(state)
}
