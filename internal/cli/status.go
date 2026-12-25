package cli

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// alarm is a stop of the daemon as status shows it.
type alarm struct {
	kind   string
	device string
	text   string
}

// alarms lists the daemon's stops, claims sorted by device ID.
func alarms(st daemon.Status) []alarm {
	s := st.Stops
	var out []alarm
	if s.Genesis {
		out = append(out, alarm{kind: "genesis", text: "The relay serves another chain for this account, as after an account reset. " +
			"Check falar devices on another device of the account."})
	}
	if s.Fork {
		out = append(out, alarm{kind: "fork", text: "A fork of the device chain is proven: the relay misbehaved or a device key was misused. " +
			"Pair this device again as a new device with falar login --rejoin."})
	}
	if s.Self {
		text := "A chain link signed with this device's key is not in its own record, so its key may be in someone else's hands. " +
			"Pair this device again as a new device with falar login --rejoin, which revokes its old ID."
		if st.Links > 0 {
			text += " Its link keys sit in the same key store, so also end its links with falar link revoke."
		}
		out = append(out, alarm{kind: "self", text: text})
	}
	if s.Relay != "" {
		out = append(out, alarm{kind: "relay", text: sentence("The relay's chain does not match: " + s.Relay)})
	}
	for _, id := range slices.SortedFunc(maps.Keys(s.Claims), func(a, b devicekey.ID) int { return cmp.Compare(a.String(), b.String()) }) {
		out = append(out, alarm{kind: "claim", device: id.String(),
			text: sentence("Device " + shortID(id.String()) + ": " + s.Claims[id])})
	}
	return out
}

// sentence starts s upper case and ends it with a full stop.
func sentence(s string) string {
	s = capital(s)
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// capital starts s upper case.
func capital(s string) string {
	if s != "" && s[0] >= 'a' && s[0] <= 'z' {
		s = string(s[0]-'a'+'A') + s[1:]
	}
	return s
}

// notWoken says why a session is not woken when idle, or "" when it is.
func notWoken(s daemon.LocalSessionInfo) string {
	switch {
	case s.Wake == daemon.WakeInbox || s.Wake == daemon.WakeCodexQueue:
		return ""
	case s.Wake == daemon.WakePaused:
		return "paused after 5 wakes in a row, until the user prompts"
	case s.Wake == daemon.WakeBypass:
		return "bypass mode (config.json: wake_bypass_sessions)"
	case s.Wake != daemon.WakeNone && s.Wake != "":
		return s.Wake
	case s.HookSeen.IsZero() && s.Harness == api.HarnessClaudeCode:
		return "hooks not seen: run falar setup, then restart the session"
	case s.HookSeen.IsZero() && s.Harness == api.HarnessCodex:
		return "hooks not seen: run falar setup, then choose Review hooks in Codex"
	case s.Harness == api.HarnessClaudeCode:
		return "falar's MCP server is not connected"
	case s.Harness == api.HarnessCodex:
		return "Codex has not reported its session ID yet"
	}
	return "its harness runs no falar hooks"
}

// stateText is the daemon's state as status shows it, with its role, and
// the key JSON gives it.
func stateText(state string) (text string, r role, key string) {
	switch state {
	case daemon.StateRunning:
		return "running", roleOK, "running"
	case daemon.StatePaused:
		return "paused: the account has more machines than its plan allows; falar plan shows which ones are paused and what to do", roleWarn, "paused"
	case daemon.StateNotSetUp:
		return "not set up: run falar login", roleWarn, "not_set_up"
	case daemon.StateTokenRevoked:
		return "logged out: the relay no longer accepts this device's token; run falar login in a terminal", roleBad, "token_refused"
	}
	return state, roleWarn, "unknown"
}

type statusJSON struct {
	State                        string              `json:"state"`
	StateText                    string              `json:"state_text"`
	CLIVersion                   string              `json:"cli_version"`
	DaemonVersion                *string             `json:"daemon_version"`
	LatestVersion                *string             `json:"latest_version"`
	Device                       *deviceRefJSON      `json:"device"`
	AccountID                    *string             `json:"account_id"`
	Relay                        *relayJSON          `json:"relay"`
	ChainSeq                     *uint64             `json:"chain_seq"`
	Unread                       *int                `json:"unread"`
	OpenLinks                    *int                `json:"open_links"`
	Alarms                       []alarmJSON         `json:"alarms"`
	Warnings                     []warningJSON       `json:"warnings"`
	MoreWarnings                 int                 `json:"more_warnings"`
	RecoveryReplacementUnsettled bool                `json:"recovery_replacement_unsettled"`
	Sessions                     []statusSessionJSON `json:"sessions"`
}

type deviceRefJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type relayJSON struct {
	Connected bool    `json:"connected"`
	Transport *string `json:"transport"`
}

type alarmJSON struct {
	Kind     string  `json:"kind"`
	DeviceID *string `json:"device_id"`
	Text     string  `json:"text"`
}

type warningJSON struct {
	Kind    string   `json:"kind"`
	Subject string   `json:"subject"`
	Count   int      `json:"count"`
	FirstAt jsonTime `json:"first_at"`
	LastAt  jsonTime `json:"last_at"`
	Text    string   `json:"text"`
}

type statusSessionJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Harness     string   `json:"harness"`
	Status      string   `json:"status"`
	Directory   *string  `json:"directory"`
	HooksSeenAt jsonTime `json:"hooks_seen_at"`
	WakeMode    string   `json:"wake_mode"`
}

// statusToJSON leaves what a device that is not set up lacks null.
func statusToJSON(st daemon.Status, unsettled bool) statusJSON {
	_, _, state := stateText(st.State)
	out := statusJSON{State: state, StateText: st.State, CLIVersion: Version, DaemonVersion: orNull(st.Version), LatestVersion: orNull(st.LatestVersion),
		MoreWarnings: st.MoreWarnings, RecoveryReplacementUnsettled: unsettled,
		Alarms: []alarmJSON{}, Warnings: []warningJSON{}, Sessions: []statusSessionJSON{}}
	if st.State != daemon.StateNotSetUp {
		seq, unread, links := st.ChainSeq, st.Unread, st.Links
		out.ChainSeq, out.Unread, out.OpenLinks = &seq, &unread, &links
		out.Relay = &relayJSON{Connected: st.Connected, Transport: orNull(st.Transport)}
		out.AccountID = orNull(st.Account)
		if st.DeviceName != "" {
			out.Device = &deviceRefJSON{ID: st.DeviceID.String(), Name: st.DeviceName}
		}
	}
	for _, a := range alarms(st) {
		out.Alarms = append(out.Alarms, alarmJSON{Kind: a.kind, DeviceID: orNull(a.device), Text: a.text})
	}
	for _, w := range st.Warnings {
		out.Warnings = append(out.Warnings, warningJSON{Kind: w.Kind, Subject: w.Subject, Count: w.Count,
			FirstAt: jsonTime(w.FirstAt), LastAt: jsonTime(w.LastAt), Text: w.Detail})
	}
	for _, s := range st.Sessions {
		out.Sessions = append(out.Sessions, statusSessionJSON{ID: s.ID, Name: s.Name, Harness: s.Harness, Status: s.Status, Directory: orNull(s.Dir),
			HooksSeenAt: jsonTime(s.HookSeen), WakeMode: s.Wake})
	}
	return out
}

// status shows the daemon's state, alarms, warnings, the local sessions
// and those not woken when idle.
func (c *CLI) status(ctx context.Context, asJSON bool) error {
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	st, err := d.StatusDirs(ctx)
	if err != nil {
		return err
	}
	unsettled := c.recoveryUnsettled()
	if asJSON {
		return c.writeJSON(statusToJSON(st, unsettled))
	}
	sty := c.outStyles()
	var b block
	text, r, _ := stateText(st.State)
	b.add("State", styledTxt(r, text))
	switch {
	case st.Version == "":
		b.add("Version", styledTxt(roleWarn, Version+"; an older daemon is running: run falar setup to restart it"))
	case st.Version != Version:
		b.add("Version", styledTxt(roleWarn, Version+"; the running daemon is "+st.Version+": run falar setup to restart it"))
	default:
		b.add("Version", txt(Version))
		if st.LatestVersion != "" {
			b.add("Update", styledTxt(roleWarn, st.LatestVersion+" is available; run falar upgrade"))
		}
	}
	if st.State == daemon.StateNotSetUp {
		c.printf("%s", b.render(sty))
		return nil
	}
	if st.DeviceName != "" {
		b.add("Device", txt(st.DeviceName+" ("+shortID(st.DeviceID.String())+")"))
	}
	if st.Account != "" {
		b.add("Account", txt(shortID(st.Account)))
	}
	if st.Connected {
		b.add("Relay", styledTxt(roleOK, "connected ("+st.Transport+")"))
	} else {
		b.add("Relay", styledTxt(roleWarn, "not connected"))
	}
	b.add("Device list", txt(fmt.Sprintf("version %d", st.ChainSeq)))
	b.add("Unread", txt(unreadText(st.Unread)))
	links := "none"
	if st.Links > 0 {
		links = fmt.Sprintf("%d open", st.Links)
	}
	b.add("Links", txt(links))
	b.add("Sessions", txt(sessionSummary(st.Sessions)))
	c.printf("%s", b.render(sty))

	if as := alarms(st); len(as) > 0 {
		c.printf("\n%s\n", sty.bad("Alarms: messages are paused"))
		for _, a := range as {
			c.printf("%s\n", sty.style(roleBad, "  - "+escape(a.text)))
		}
	}
	if len(st.Warnings) > 0 || st.MoreWarnings > 0 || unsettled {
		c.printf("\n%s\n", sty.head("Warnings"))
		for _, w := range st.Warnings {
			when := "once, " + c.when(w.LastAt)
			if w.Count != 1 {
				when = fmt.Sprintf("%d times, last %s", w.Count, c.when(w.LastAt))
			}
			c.printf("%s\n", sty.style(roleWarn, "  - "+escape(capital(w.Detail))+" ("+when+")"))
		}
		if unsettled {
			c.printf("%s\n", sty.style(roleWarn, "  - "+sentence(replacementUnsettled)))
		}
		if st.MoreWarnings > 0 {
			verb := "are"
			if st.MoreWarnings == 1 {
				verb = "is"
			}
			c.printf("%s\n", sty.dim(fmt.Sprintf("  %s %s not shown.", plural(st.MoreWarnings, "older warning", "older warnings"), verb)))
		}
	}
	local := newTable(column{head: "ID"}, column{head: "NAME"}, column{head: "STATUS"}, column{head: "HARNESS"}, column{head: "DIRECTORY"})
	tb := newTable(column{head: "ID"}, column{head: "NAME"}, column{head: "REASON"})
	n := idLenOf(st.Sessions, func(s daemon.LocalSessionInfo) string { return s.ID })
	inbox, quiet := false, 0
	for _, s := range st.Sessions {
		local.add(styledTxt(roleHi, short(s.ID, n)), txt(s.Name), stateCell(sessionStates, s.Status), txt(s.Harness), txt(s.Dir))
		inbox = inbox || (s.Wake == daemon.WakeInbox && s.Harness == api.HarnessClaudeCode)
		if why := notWoken(s); why != "" {
			tb.add(styledTxt(roleHi, short(s.ID, n)), txt(s.Name), styledTxt(roleWarn, why))
			quiet++
		}
	}
	if len(st.Sessions) > 0 {
		c.printf("\n%s\n%s", sty.head("Live sessions on this device"), local.render(sty))
	}
	if quiet > 0 {
		c.printf("\n%s\n%s", sty.head("Not woken when idle"), tb.render(sty))
	}
	if inbox {
		c.printf("\n%s\n", sty.dim("Claude Code may hold or refuse a wake under its crossSessionInbound setting."))
	}
	return nil
}

// sessionSummary counts the local sessions by status and those not
// woken when idle.
func sessionSummary(ss []daemon.LocalSessionInfo) string {
	if len(ss) == 0 {
		return "none on this device"
	}
	counts := map[string]int{}
	quiet := 0
	for _, s := range ss {
		counts[s.Status]++
		if notWoken(s) != "" {
			quiet++
		}
	}
	statuses := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(statusRank(a), statusRank(b)), cmp.Compare(a, b))
	})
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = fmt.Sprintf("%d %s", counts[s], s)
	}
	text := fmt.Sprintf("%d on this device: %s", len(ss), strings.Join(parts, ", "))
	switch quiet {
	case 0:
	case 1:
		text += "; 1 is not woken when idle"
	default:
		text += fmt.Sprintf("; %d are not woken when idle", quiet)
	}
	return text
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
