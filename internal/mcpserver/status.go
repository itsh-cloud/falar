package mcpserver

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/devicekey"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// kindLinkPending gets a text of its own: the daemon's tells the user
	// which command accepts the link.
	kindLinkPending = "link_pending"
	// kindProjectPending is the same for a project.
	kindProjectPending = "project_pending"

	// namesTimeout bounds the lookup of device names, which can wait on
	// the relay.
	namesTimeout = 2 * time.Second

	timeLayout = "2006-01-02 15:04 -07:00"

	askStatus = "Ask the user to run falar status in a terminal, which shows how to check this."
	askRepair = "Ask the user to pair this device again as a new device, in a terminal."
)

func (t *tools) status(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, statusOut, error) {
	if err := t.bind(ctx, req); err != nil {
		return nil, statusOut{}, err
	}
	st, err := t.c.Status(ctx)
	if err != nil {
		return nil, statusOut{}, toolErr(err)
	}
	st.Warnings = t.projectWarnings(ctx, t.linkPending(ctx, st.Warnings))
	names := t.deviceNames(ctx, st)
	out := statusOut{Session: t.session().Name, Account: st.Account, DeviceName: st.DeviceName,
		Transport: st.Transport, Connected: st.Connected, ChainSeq: st.ChainSeq, Alarms: alarms(st, names), Warnings: warnings(st, names)}
	out.State, out.Detail = stateDetail(st.State)
	if out.State == "running" && !st.Connected {
		out.Detail = "falar is running but not connected to the relay. It reconnects by itself; until then no new messages arrive, and a message you send may wait on this machine."
	}
	if len(out.Alarms) > 0 {
		out.Detail += " Messages are paused. You can neither send nor read any until the alarms are cleared: tell the user what they say."
	}
	if st.DeviceID != (devicekey.ID{}) {
		out.DeviceID = st.DeviceID.String()
	}
	if st.LatestVersion != "" {
		out.Update = daemon.TextUpdate(st.LatestVersion, st.Version)
	}
	out.Unread, out.Notice = t.unread(ctx)
	return nil, out, nil
}

// stateDetail gives the daemon's state the token falar status --json uses
// and says what it means for the agent.
func stateDetail(state string) (token, detail string) {
	switch state {
	case daemon.StateRunning:
		return "running", "falar is running and connected to the relay."
	case daemon.StatePaused:
		return "paused", "This machine is paused, because the account has more machines than its plan allows: no messages can be sent or received on it. " +
			"Messages sent to it wait on the relay for up to 7 days. Ask your user to run falar plan in a terminal, which shows the paused machines and what to do."
	case daemon.StateNotSetUp:
		return "not_set_up", "This device is not logged in to falar, so no messages can be sent or received. Ask the user to run falar login in a terminal."
	case daemon.StateTokenRevoked:
		return "token_refused", "The relay no longer accepts this device's login, so no messages can be sent or received. Ask the user to run falar login in a terminal."
	}
	return "unknown", "The falar daemon reports: " + sentence(state)
}

// linkPending has the warnings about links that wait for the user name the
// link of this session they are about. Those of other sessions' links go.
func (t *tools) linkPending(ctx context.Context, ws []daemon.Warning) []daemon.Warning {
	pending := func(w daemon.Warning) bool { return w.Kind == kindLinkPending }
	if !slices.ContainsFunc(ws, pending) {
		return ws
	}
	links, err := t.c.Links(ctx, daemon.LinksReq{Session: t.session().ID})
	if err != nil {
		return slices.DeleteFunc(ws, pending)
	}
	out := make([]daemon.Warning, 0, len(ws))
	for _, w := range ws {
		if pending(w) {
			i := slices.IndexFunc(links, func(l daemon.LinkInfo) bool { return l.ID == w.Subject })
			if i < 0 {
				continue
			}
			w.Detail = fmt.Sprintf("link %q was redeemed by the other side; ask the user whether to accept it", links[i].Label)
		}
		out = append(out, w)
	}
	return out
}

type deviceNames map[devicekey.ID]string

// of names device id in prose, with its name where one is known.
func (n deviceNames) of(id devicekey.ID) string {
	short := id.String()[:8]
	if name := n[id]; name != "" {
		return "device " + strconv.Quote(name) + " (" + short + ")"
	}
	return "device " + short
}

// deviceNames looks up the names of the account's devices when an alarm or
// a warning may name one. Without the session list only this device's name
// is known.
func (t *tools) deviceNames(ctx context.Context, st daemon.Status) deviceNames {
	names := deviceNames{st.DeviceID: st.DeviceName}
	if len(st.Stops.Claims) == 0 && len(st.Warnings) == 0 {
		return names
	}
	ctx, cancel := context.WithTimeout(ctx, namesTimeout)
	defer cancel()
	list, err := t.c.PeersLastSeen(ctx)
	if err != nil {
		return names
	}
	for _, p := range list {
		names[p.DeviceID] = p.Machine
	}
	return names
}

// alarms describes the stop states, claims by device ID.
func alarms(st daemon.Status, names deviceNames) []string {
	s := st.Stops
	out := []string{}
	if s.Genesis {
		out = append(out, "The relay serves a different device list for this account, as after an account reset. "+
			"Ask the user to check the account's devices on another device of the account.")
	}
	if s.Fork {
		out = append(out, "Two conflicting versions of the account's device list exist, which proves that the relay misbehaved or a device key was misused. "+askRepair)
	}
	if s.Self {
		text := "The device list holds a change signed with this device's key that this device has no record of making, so the key may be in someone else's hands. " + askRepair
		if st.Links > 0 {
			text += " Its link keys are stored with that key, so the user should also end its links."
		}
		out = append(out, text)
	}
	if s.Relay != "" {
		out = append(out, "The relay's device list does not match the one this device has verified. This clears once the relay serves a matching list. "+
			"If it lasts, ask the user to run falar status in a terminal.")
	}
	byID := func(a, b devicekey.ID) int { return cmp.Compare(a.String(), b.String()) }
	for _, id := range slices.SortedFunc(maps.Keys(s.Claims), byID) {
		out = append(out, sentence(names.of(id)+" reported a version of the account's device list that this device cannot verify. "+
			"This clears once the relay serves a matching list or that device is revoked. Ask the user whether that device is still theirs"))
	}
	return out
}

// warningTexts replaces the daemon's text for the kinds whose text speaks
// of protocol details or gives commands for the user; %s is the device the
// warning is about.
var warningTexts = map[string]string{
	"ack_conflict": "%s confirmed messages this device has no record of sending, so the key of one of the two may be in someone else's hands. " + askStatus,
	"ack_missing": "%s has not confirmed messages from this device, although it has sent some since: the relay may be dropping messages or confirmations. " +
		askStatus,
	"bad_control":     "%s sent a message that breaks falar's rules, and it was dropped. Ask the user to run falar status in a terminal for the details.",
	"control_gap":     "Delivery confirmations from %s are missing: they were suppressed, or expired while this device was offline. " + askStatus,
	"control_refused": "For over an hour the relay has refused the delivery confirmations this device owes %s, which may warn that they are missing.",
	"enroll_link":     "%s added an enrollment key, with which new devices can join the account. Ask the user whether they did that.",
	"grant_undelivered": "%s was added to the account but did not receive its access. " +
		"Ask the user to revoke it.",
	"isolated": "This device may be cut off from the account's other devices, either by the relay or because someone else holds its key. " + askStatus,
	"key_squatted": "%s holds or used an encryption key that it should never have had, so it may not be trustworthy. " +
		"Ask the user to run falar status in a terminal for the details and to revoke it from another device.",
	"key_unavailable": "The current encryption key of %s could not be fetched from the relay. Messages to it wait until it can.",
	"late_add":        "%s was added to the account after its pairing had ended. Ask the user to revoke it unless they expect it.",
	"rejoin_kept": "Files from before this device was paired again were kept. " +
		"Ask the user to run falar status in a terminal, which shows where they are, and to decide whether to delete them.",
	"silent_peer": "%s changed the device list, but nothing it sent for a day of this device's connected time shows that change: " +
		"it may be offline or paused, or the relay may be dropping its messages. " + askStatus,
	"held_link":             "A change to the device list is dated in the future and is held back until then. Ask the user to check the clocks of their devices.",
	"refused_link_accepted": "The relay refused a change this device made to the device list and then accepted it. The change took effect.",
}

// warnings lists the stored warnings newest first, then by kind.
func warnings(st daemon.Status, names deviceNames) []string {
	ws := slices.Clone(st.Warnings)
	slices.SortStableFunc(ws, func(a, b daemon.Warning) int {
		return cmp.Or(b.LastAt.Compare(a.LastAt), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Subject, b.Subject))
	})
	out := []string{}
	for _, w := range ws {
		at := w.LastAt.Local().Format(timeLayout)
		count := "once, " + at
		if w.Count != 1 {
			count = daemon.Plural(w.Count, "time", "times") + ", last " + at
		}
		out = append(out, warningText(w, names)+" ("+count+")")
	}
	if n := st.MoreWarnings; n > 0 {
		out = append(out, daemon.Plural(n, "more warning is", "more warnings are")+" not shown.")
	}
	return out
}

func warningText(w daemon.Warning, names deviceNames) string {
	text, ok := warningTexts[w.Kind]
	if !ok {
		return prose(w.Detail, names)
	}
	if !strings.Contains(text, "%s") {
		return text
	}
	id, err := devicekey.ParseID(w.Subject)
	if err != nil {
		return prose(w.Detail, names)
	}
	return sentence(fmt.Sprintf(text, names.of(id)))
}

var (
	deviceIDs = regexp.MustCompile(`\b(device )?([a-z2-7]{26})\b`)
	times     = regexp.MustCompile(`\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)
	singular  = regexp.MustCompile(`\b1 (message|acknowledgement)s\b`)
)

// prose shortens the IDs and times in a daemon text.
func prose(s string, names deviceNames) string {
	s = deviceIDs.ReplaceAllStringFunc(s, func(m string) string {
		raw, named := strings.CutPrefix(m, "device ")
		id, err := devicekey.ParseID(raw)
		switch {
		case err != nil:
			return m
		case named:
			return names.of(id)
		}
		return raw[:8]
	})
	s = times.ReplaceAllStringFunc(s, func(m string) string {
		at, err := time.Parse(time.RFC3339, m)
		if err != nil {
			return m
		}
		return at.Local().Format(timeLayout)
	})
	return sentence(singular.ReplaceAllString(s, "1 $1"))
}

// sentence starts s upper case and ends it with a full stop.
func sentence(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		s = string(s[0]-'a'+'A') + s[1:]
	}
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}
