package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/xlink"
)

// minPrefix is the shortest prefix that names a link or a session.
const minPrefix = 4

// candidate is a thing an argument can name: by its full ID, by its name
// when named is set, or by a prefix of its ID that no other one shares.
type candidate struct {
	id, name string
	named    bool
}

// kind is what candidates are, for messages. isID tells an argument that
// is a whole ID of this kind; such an argument is never a name or a prefix.
type kind struct {
	one, many, name string
	minPrefix       int
	isID            func(string) bool
}

func isDeviceID(s string) bool {
	_, err := devicekey.ParseID(s)
	return err == nil
}

func isLinkID(s string) bool {
	_, err := xlink.ParseID(s)
	return err == nil
}

var (
	kindDevice  = kind{one: "device", many: "devices", name: "name", minPrefix: daemon.MinDevicePrefix, isID: isDeviceID}
	kindWaiting = kind{one: "waiting device", many: "waiting devices", minPrefix: daemon.MinWaitingPrefix, isID: isDeviceID}
	kindLink    = kind{one: "link", many: "links", name: "label", minPrefix: minPrefix, isID: isLinkID}
	kindProject = kind{one: "project", many: "projects", name: "label", minPrefix: minPrefix, isID: isLinkID}
	kindMachine = kind{one: "machine of yours in a project", many: "machines of yours in a project", name: "name",
		minPrefix: daemon.MinDevicePrefix, isID: isDeviceID}
	kindSession = kind{one: "live session on this device", many: "live sessions on this device", name: "name", minPrefix: minPrefix,
		isID: api.ValidID}
)

// listError is an error of several lines; Run escapes each on its own.
type listError struct{ lines []string }

func (e *listError) Error() string { return strings.Join(e.lines, "\n") }

// foldName is the form names are matched in, so names that differ only in
// these count as the same name: trimmed, each run of Unicode spaces and
// braille blanks one ASCII space, without combining and enclosing marks
// (variation selectors are among them) and default-ignorable fillers, case
// folded by the caller with strings.EqualFold.
func foldName(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r) || r == '\u2800':
			space = b.Len() > 0
		case unicode.In(r, unicode.Mn, unicode.Me, unicode.Other_Default_Ignorable_Code_Point):
			continue
		default:
			if space {
				b.WriteByte(' ')
				space = false
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sameName reports whether two names match in their folded form.
func sameName(a, b string) bool { return strings.EqualFold(foldName(a), foldName(b)) }

// resolve returns the index of the item arg names. An argument that is a
// whole ID matches only that ID. Otherwise a name matches in its folded
// form, else an ID prefix (IDs are lowercase and matched as given). Two
// items with the ID or the name, two IDs with the prefix, or a name and
// another item's prefix are an error that lists them; no item is ever
// picked by its place in the list.
func resolve(arg string, k kind, items []candidate) (int, error) {
	var byID, byName, byPrefix []int
	for i, it := range items {
		if it.id == arg {
			byID = append(byID, i)
		}
	}
	switch {
	case len(byID) > 1:
		return -1, listMatches(fmt.Sprintf("%d %s have the ID %s:", len(byID), k.many, quote(arg)),
			"They cannot be told apart, so none was picked.", items, byID)
	case len(byID) == 1:
		return byID[0], nil
	case k.isID(arg):
		return -1, fmt.Errorf("no %s matches %s", k.one, quote(arg))
	}
	for i, it := range items {
		if it.named && sameName(it.name, arg) {
			byName = append(byName, i)
		}
		if len(arg) >= k.minPrefix && strings.HasPrefix(it.id, arg) {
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
	case len(arg) < k.minPrefix:
		return -1, fmt.Errorf("no %s matches %s; an ID prefix needs %d or more characters", k.one, quote(arg), k.minPrefix)
	}
	return -1, fmt.Errorf("no %s matches %s", k.one, quote(arg))
}

// listMatches lists the items at idx by short ID and name.
func listMatches(head, tail string, items []candidate, idx []int) error {
	n := idLenOf(idx, func(j int) string { return items[j].id })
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

// resolvePending returns the waiting device arg names, by its full ID or
// a long prefix of it only: the name of a device waiting to join is not
// authenticated yet.
func resolvePending(arg string, pend []api.PairingSummary) (api.PairingSummary, error) {
	if !isDeviceID(arg) && len(arg) < daemon.MinWaitingPrefix {
		return api.PairingSummary{}, fmt.Errorf("%s is too short to name a waiting device: give the full ID the new device printed "+
			"after \"falar devices approve\"", quote(arg))
	}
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

// resolveProject returns the project arg names; only one that has not ended
// is named by its label.
func resolveProject(arg string, list []daemon.ProjectInfo) (daemon.ProjectInfo, error) {
	items := make([]candidate, len(list))
	for i, p := range list {
		items[i] = candidate{id: p.ID, name: p.Label, named: p.Label != "" && p.State != daemon.ProjectEnded}
	}
	i, err := resolve(arg, kindProject, items)
	if err != nil {
		return daemon.ProjectInfo{}, err
	}
	return list[i], nil
}

// machineKey identifies an own machine across projects: its device ID or, for
// one without a device or a proof of it, its member ID.
func machineKey(m daemon.ProjectMachine) string {
	if m.Unproven || m.Device == (devicekey.ID{}) {
		return m.Member
	}
	return m.Device.String()
}

// resolveMachine returns the machine arg names by its name, its device ID
// or its member ID. A machine that is in ms several times counts once.
func resolveMachine(arg string, ms []daemon.ProjectMachine) (daemon.ProjectMachine, error) {
	var once []daemon.ProjectMachine
	var items []candidate
	for _, m := range ms {
		if m.Member == arg {
			return m, nil
		}
		key := machineKey(m)
		if !slices.ContainsFunc(items, func(c candidate) bool { return c.id == key }) {
			once = append(once, m)
			name := m.Name
			if m.Revoked {
				name = revokedMachine
			}
			items = append(items, candidate{id: key, name: name, named: m.Name != "" && !m.Unproven})
		}
	}
	i, err := resolve(arg, kindMachine, items)
	if err != nil {
		var unproven []string
		for _, m := range ms {
			if m.Unproven && (sameName(m.Name, arg) || len(arg) >= kindMachine.minPrefix && strings.HasPrefix(m.Device.String(), arg)) {
				unproven = append(unproven, m.Member)
			}
		}
		if len(unproven) > 0 {
			err = errors.New(daemon.TextUnprovenMachine(arg, unproven))
		}
		return daemon.ProjectMachine{}, err
	}
	return once[i], nil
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
