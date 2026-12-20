package cli

import (
	"fmt"
	"strings"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// minPrefix is the shortest ID prefix an argument may give.
const minPrefix = 4

// candidate is a thing an argument can name: by its full ID, by its name
// when named is set, or by a prefix of its ID that no other one shares.
type candidate struct {
	id, name string
	named    bool
}

// kind is what candidates are, for messages.
type kind struct{ one, many, name string }

var (
	kindDevice  = kind{"device", "devices", "name"}
	kindWaiting = kind{"waiting device", "waiting devices", ""}
	kindLink    = kind{"link", "links", "label"}
	kindSession = kind{"live session on this device", "live sessions on this device", "name"}
)

// listError is an error of several lines; Run escapes each on its own.
type listError struct{ lines []string }

func (e *listError) Error() string { return strings.Join(e.lines, "\n") }

// resolve returns the index of the item arg names. A full ID wins, then a
// name, then an ID prefix (IDs are lowercase and matched as given). Two
// names alike, two IDs with the prefix, or a name and another item's
// prefix are an error that lists them; no item is never picked by order.
func resolve(arg string, k kind, items []candidate) (int, error) {
	for i, it := range items {
		if it.id == arg {
			return i, nil
		}
	}
	var byName, byPrefix []int
	for i, it := range items {
		if it.named && it.name == arg {
			byName = append(byName, i)
		}
		if len(arg) >= minPrefix && strings.HasPrefix(it.id, arg) {
			byPrefix = append(byPrefix, i)
		}
	}
	switch {
	case len(byName) > 1:
		return -1, listMatches(fmt.Sprintf("%s is the %s of %d %s:", quote(arg), k.name, len(byName), k.many), "Give the ID instead.", items, byName)
	case len(byName) == 1:
		for _, j := range byPrefix {
			if j != byName[0] {
				n := idLen(items[byName[0]].id, items[j].id)
				return -1, fmt.Errorf("%s is the %s of %s %s and an ID prefix of %s %s; give the full ID",
					quote(arg), k.name, k.one, short(items[byName[0]].id, n), k.one, short(items[j].id, n))
			}
		}
		return byName[0], nil
	case len(byPrefix) == 1:
		return byPrefix[0], nil
	case len(byPrefix) > 1:
		return -1, listMatches(fmt.Sprintf("%s matches %d %s:", quote(arg), len(byPrefix), k.many), "Give more of the ID.", items, byPrefix)
	case len(arg) < minPrefix:
		return -1, fmt.Errorf("no %s matches %s; an ID prefix needs %d or more characters", k.one, quote(arg), minPrefix)
	}
	return -1, fmt.Errorf("no %s matches %s", k.one, quote(arg))
}

// listMatches lists the items at idx by short ID and name.
func listMatches(head, tail string, items []candidate, idx []int) error {
	ids := make([]string, len(idx))
	for i, j := range idx {
		ids[i] = items[j].id
	}
	n := idLen(ids...)
	tb := newTable(column{}, column{})
	for _, j := range idx {
		tb.add(txt(short(items[j].id, n)), txt(items[j].name))
	}
	rows := strings.Split(strings.TrimSuffix(tb.render(styles{}), "\n"), "\n")[1:]
	lines := []string{head}
	for _, r := range rows {
		lines = append(lines, "  "+r)
	}
	return &listError{lines: append(lines, tail)}
}

// resolveDevice returns the device arg names. With unlisted, a full device
// ID not in the list passes as it is, so a revoked device can be named.
func resolveDevice(arg string, devs []daemon.DeviceInfo, unlisted bool) (daemon.DeviceInfo, error) {
	items := make([]candidate, len(devs))
	for i, d := range devs {
		items[i] = candidate{id: d.ID.String(), name: d.Name, named: true}
	}
	i, err := resolve(arg, kindDevice, items)
	if err == nil {
		return devs[i], nil
	}
	if id, perr := devicekey.ParseID(arg); unlisted && perr == nil {
		return daemon.DeviceInfo{ID: id}, nil
	}
	return daemon.DeviceInfo{}, err
}

// resolvePending returns the waiting device arg names, by its ID only:
// the name of a device waiting to join is not authenticated yet.
func resolvePending(arg string, pend []api.PairingSummary) (api.PairingSummary, error) {
	items := make([]candidate, len(pend))
	for i, p := range pend {
		items[i] = candidate{id: p.JoinerDevice.String()}
	}
	i, err := resolve(arg, kindWaiting, items)
	if err != nil {
		return api.PairingSummary{}, err
	}
	return pend[i], nil
}

// resolveLink returns the link arg names; only a link that has not ended
// is named by its label.
func resolveLink(arg string, links []daemon.LinkInfo) (daemon.LinkInfo, error) {
	items := make([]candidate, len(links))
	for i, l := range links {
		items[i] = candidate{id: l.ID, name: l.Label, named: l.State != daemon.LinkEnded}
	}
	i, err := resolve(arg, kindLink, items)
	if err != nil {
		return daemon.LinkInfo{}, err
	}
	return links[i], nil
}

// resolveSession returns the live session of this device arg names.
func resolveSession(arg string, live []daemon.LinkSession) (daemon.LinkSession, error) {
	items := make([]candidate, len(live))
	for i, s := range live {
		items[i] = candidate{id: s.ID, name: s.Name, named: true}
	}
	i, err := resolve(arg, kindSession, items)
	if err != nil {
		return daemon.LinkSession{}, err
	}
	return live[i], nil
}
