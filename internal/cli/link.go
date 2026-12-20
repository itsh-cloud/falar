package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"falar.dev/falar/internal/daemon"
)

// errNothingChanged answers a no at a confirmation.
var errNothingChanged = errors.New("nothing was changed")

// The link steps but the list are confirmed on the controlling terminal,
// and the terminal is opened before anything else runs, so a caller
// without one reaches neither socket.

type linkJSON struct {
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	State       string   `json:"state"`
	Role        string   `json:"role"`
	Session     string   `json:"session"`
	HeldBy      *string  `json:"held_by"`
	Fingerprint *string  `json:"fingerprint"`
	FilesIn     bool     `json:"files_in"`
	FilesOut    bool     `json:"files_out"`
	WakeEnabled bool     `json:"wake_enabled"`
	Unread      int      `json:"unread"`
	ExpiresAt   jsonTime `json:"expires_at"`
	EndedReason *string  `json:"ended_reason"`
}

// orNull is s, or null when it is empty.
func orNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func linkToJSON(l daemon.LinkInfo) linkJSON {
	return linkJSON{ID: l.ID, Label: l.Label, State: l.State, Role: l.Role, Session: l.Session, HeldBy: orNull(l.Holder),
		Fingerprint: orNull(l.Fingerprint), FilesIn: l.FilesIn, FilesOut: l.FilesOut, WakeEnabled: l.Wake, Unread: l.Unread,
		ExpiresAt: jsonTime(l.ExpiresAt), EndedReason: orNull(l.Ended)}
}

func (c *CLI) links(ctx context.Context) ([]daemon.LinkInfo, error) {
	d, err := c.daemonClient()
	if err != nil {
		return nil, err
	}
	return d.Links(ctx, daemon.LinksReq{})
}

// listLinks lists the links of this device; ended ones only with all.
func (c *CLI) listLinks(ctx context.Context, all, asJSON bool) error {
	list, err := c.links(ctx)
	if err != nil {
		return err
	}
	var shown []daemon.LinkInfo
	hidden := 0
	for _, l := range list {
		if l.State == daemon.LinkEnded && !all {
			hidden++
			continue
		}
		shown = append(shown, l)
	}
	if asJSON {
		out := struct {
			Links       []linkJSON `json:"links"`
			HiddenEnded int        `json:"hidden_ended"`
		}{Links: []linkJSON{}, HiddenEnded: hidden}
		for _, l := range shown {
			out.Links = append(out.Links, linkToJSON(l))
		}
		return c.writeJSON(out)
	}
	st := c.outStyles()
	switch {
	case len(list) == 0:
		c.printf("No links.\n")
		return nil
	case len(shown) == 0:
		c.printf("No links that have not ended.\n")
	default:
		ids := make([]string, len(shown))
		for i, l := range shown {
			ids[i] = l.ID
		}
		n := idLen(ids...)
		tb := newTable(column{head: "ID"}, column{head: "LABEL"}, column{head: "STATE"}, column{head: "SESSION"},
			column{head: "FILES IN"}, column{head: "FILES OUT"}, column{head: "WAKE"}, column{head: "EXPIRES"})
		var waiting []string
		for _, l := range shown {
			expires := ""
			if !l.ExpiresAt.IsZero() && l.State != daemon.LinkEnded {
				expires = c.stamp(l.ExpiresAt)
			}
			tb.add(styledTxt(roleHi, short(l.ID, n)), txt(l.Label), stateCell(linkStates, l.State), txt(l.Session),
				txt(yesNo(l.FilesIn)), txt(yesNo(l.FilesOut)), txt(onOff(l.Wake)), txt(expires))
			if l.Role == daemon.LinkRoleInviter && l.State == daemon.LinkRedeemed {
				waiting = append(waiting, fmt.Sprintf("%s waits for you: falar link accept %s", escape(l.Label), escape(linkArg(l, list))))
			}
		}
		c.printf("%s", tb.render(st))
		if len(waiting) > 0 || hidden > 0 {
			c.printf("\n")
		}
		for _, w := range waiting {
			c.printf("%s\n", st.warn(w))
		}
	}
	if hidden > 0 {
		c.printf("%s\n", st.dim(plural(hidden, "ended link", "ended links")+" hidden; falar link list --all shows "+pronoun(hidden)))
	}
	return nil
}

// linkArg is how a command names l: by its label when that names it
// alone, else by its ID.
func linkArg(l daemon.LinkInfo, list []daemon.LinkInfo) string {
	if got, err := resolveLink(l.Label, list); err == nil && got.ID == l.ID {
		return shellArg(l.Label)
	}
	return l.ID
}

// showLink shows one link with everything the list leaves out.
func (c *CLI) showLink(ctx context.Context, arg string, asJSON bool) error {
	list, err := c.links(ctx)
	if err != nil {
		return err
	}
	l, err := resolveLink(arg, list)
	if err != nil {
		return err
	}
	if asJSON {
		return c.writeJSON(linkToJSON(l))
	}
	var b block
	b.add("Label", styledTxt(roleHi, l.Label))
	b.add("ID", txt(l.ID))
	b.add("State", stateCell(linkStates, l.State))
	switch l.Role {
	case daemon.LinkRoleInviter:
		b.add("Role", txt("this side sent the invite"))
	case daemon.LinkRoleRedeemer:
		b.add("Role", txt("this side redeemed the invite"))
	default:
		b.add("Role", txt(l.Role))
	}
	switch {
	case l.Holder != "":
		b.add("Session", txt(l.Session+", held by live session "+short(l.Holder, shortLen)))
	case l.State != daemon.LinkEnded:
		b.add("Session", txt(l.Session+"; no live session of that name runs in its directory"))
	default:
		b.add("Session", txt(l.Session))
	}
	if l.Fingerprint != "" {
		b.add("Fingerprint", txt(l.Fingerprint))
	} else if l.State != daemon.LinkEnded {
		b.add("Fingerprint", txt("none yet; it is set when the invite is redeemed"))
	}
	if l.FilesIn {
		b.add("Files in", txt("yes: the other side may send files here"))
	} else {
		b.add("Files in", txt("no: the other side may send text only"))
	}
	if l.FilesOut {
		b.add("Files out", txt("yes: the other side accepts files"))
	} else {
		b.add("Files out", txt("no: the other side accepts text only"))
	}
	if l.Wake {
		b.add("Wake", txt("on: its messages wake the session when idle"))
	} else {
		b.add("Wake", txt("off: its messages wait until the session runs"))
	}
	unread := "none"
	if l.Unread > 0 {
		unread = plural(l.Unread, "message", "messages")
	}
	b.add("Unread", txt(unread))
	switch {
	case l.Ended != "":
		b.add("Ended", styledTxt(roleDim, l.Ended))
	case !l.ExpiresAt.IsZero():
		b.add("Expires", txt(c.stamp(l.ExpiresAt)))
	}
	c.printf("%s", b.render(c.outStyles()))
	return nil
}

// linkResult says what a link step left.
func linkResult(l daemon.LinkInfo) string {
	return fmt.Sprintf("Link %s (%s) is %s; files in %s, wake %s.", quote(l.Label), escape(short(l.ID, shortLen)), escape(l.State),
		yesNo(l.FilesIn), onOff(l.Wake))
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// linkSession returns the live session of this device that arg names by
// its ID or name. Its ID goes to the daemon, so a session that takes the
// name while the prompts wait is not the one linked.
func (c *CLI) linkSession(ctx context.Context, arg string) (daemon.LinkSession, error) {
	a, err := c.admin()
	if err != nil {
		return daemon.LinkSession{}, err
	}
	live, err := a.LinkSessions(ctx)
	if err != nil {
		return daemon.LinkSession{}, err
	}
	return resolveSession(arg, live)
}

// sessionIn names s with its directory for a confirmation.
func sessionIn(s daemon.LinkSession) string {
	dir := s.Dir
	if dir == "" {
		dir = "a directory not reported yet"
	}
	return escape(s.Name) + " in " + escape(dir)
}

// findLink returns the link arg names.
func (c *CLI) findLink(ctx context.Context, arg string) (daemon.LinkInfo, error) {
	list, err := c.links(ctx)
	if err != nil {
		return daemon.LinkInfo{}, err
	}
	return resolveLink(arg, list)
}

// askOn asks for one line on t.
func askOn(ctx context.Context, t terminal, prompt string) (string, error) {
	t.Printf("%s", termStyles(t).ask(prompt))
	answer, err := t.ReadLine(ctx)
	return strings.TrimSpace(answer), err
}

// confirmedAdmin asks question on t and opens the admin socket only after a
// yes, so a no reaches nothing.
func (c *CLI) confirmedAdmin(ctx context.Context, t terminal, question string) (adminAPI, error) {
	ok, err := confirmOn(ctx, t, question)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNothingChanged
	}
	return c.admin()
}

// askScope asks for this side's inbound scope.
func askScope(ctx context.Context, t terminal) (files, wake bool, err error) {
	if files, err = confirmOn(ctx, t, "Accept files over this link?"); err != nil {
		return false, false, err
	}
	wake, err = confirmOn(ctx, t, "Let messages over this link wake an idle session?")
	return files, wake, err
}

// linkInvite asks for the label and the confirmation before the daemon
// creates anything, so a command that stops early leaves nothing behind.
func (c *CLI) linkInvite(ctx context.Context, session string) error {
	term, err := c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	s, err := c.linkSession(ctx, session)
	if err != nil {
		return err
	}
	label, err := askOn(ctx, term, "Label for this link, shown to your agents: ")
	if err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Create a one-time invite for session %s?", sessionIn(s)))
	if err != nil {
		return err
	}
	inv, err := a.LinkInvite(ctx, daemon.LinkInviteReq{Session: s.ID, Dir: s.Dir, Label: label})
	if err != nil {
		return err
	}
	st := termStyles(term)
	term.Printf("Invite for link %s, valid until %s. Send it to the other person; it works once:\n\n%s\n\n",
		quote(label), c.stamp(inv.ExpiresAt), st.hi(escape(inv.Invite)))
	term.Printf("Run %s once they have redeemed it.\n", st.hi("falar link accept "+escape(shellArg(label))))
	return nil
}

func (c *CLI) linkRedeem(ctx context.Context, session string) error {
	term, err := c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	s, err := c.linkSession(ctx, session)
	if err != nil {
		return err
	}
	invite, err := askOn(ctx, term, "Paste the invite: ")
	if err != nil {
		return err
	}
	label, err := askOn(ctx, term, "Label for this link, shown to your agents: ")
	if err != nil {
		return err
	}
	req := daemon.LinkRedeemReq{Session: s.ID, Dir: s.Dir, Invite: invite, Label: label}
	if req.Files, req.Wake, err = askScope(ctx, term); err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Link session %s with the session that sent this invite?", sessionIn(s)))
	if err != nil {
		return err
	}
	l, err := a.LinkRedeem(ctx, req)
	if err != nil {
		return err
	}
	st := termStyles(term)
	term.Printf("Fingerprint: %s\n", st.hi(escape(l.Fingerprint)))
	term.Printf("%s\n", st.warn("The link is active once the other side accepts it. To be sure nobody else used the invite, "+
		"compare this fingerprint with theirs over a second channel, such as a call, not the one the invite came through."))
	term.Printf("%s\n", st.ok(linkResult(l)))
	return nil
}

// linkAccept sends the fingerprint it showed, so the daemon refuses the
// acceptance when its pinned redemption gives another one.
func (c *CLI) linkAccept(ctx context.Context, arg string) error {
	term, err := c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	l, err := c.findLink(ctx, arg)
	if err != nil {
		return err
	}
	if l.Role != daemon.LinkRoleInviter || l.State != daemon.LinkRedeemed || l.Fingerprint == "" {
		return fmt.Errorf("link %s is not waiting to be accepted", quote(l.Label))
	}
	st := termStyles(term)
	term.Printf("Link %s, session %s\nFingerprint: %s\n", quote(l.Label), escape(l.Session), st.hi(escape(l.Fingerprint)))
	term.Printf("%s\n", st.warn("Compare this fingerprint with the one the other side's terminal showed, over a second channel such as a call. "+
		"If it differs, or they were told the invite was already used, do not accept: someone else redeemed it."))
	req := daemon.LinkAcceptReq{Fingerprint: l.Fingerprint}
	if req.Files, req.Wake, err = askScope(ctx, term); err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, "Accept the link?")
	if err != nil {
		return err
	}
	res, err := a.LinkAccept(ctx, l.ID, req)
	if err != nil {
		return err
	}
	term.Printf("%s\n", st.ok(linkResult(res)))
	return nil
}

// linkScope changes the settings its flags name and keeps the others.
func (c *CLI) linkScope(ctx context.Context, p parsed) error {
	set := map[string]bool{}
	for f, v := range p.flags {
		if v != "on" && v != "off" {
			return usagef("%s takes on or off", f)
		}
		set[f] = v == "on"
	}
	if len(set) == 0 {
		return usagef("link scope takes at least one of --files on|off and --wake on|off")
	}
	arg := p.pos[0]
	term, err := c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	l, err := c.findLink(ctx, arg)
	if err != nil {
		return err
	}
	sc := daemon.LinkScope{Files: l.FilesIn, Wake: l.Wake}
	var changes []string
	if on, ok := set["--files"]; ok {
		sc.Files = on
		changes = append(changes, "files "+onOff(on))
	}
	if on, ok := set["--wake"]; ok {
		sc.Wake = on
		changes = append(changes, "wake "+onOff(on))
	}
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Change link %s: %s?", quote(l.Label), strings.Join(changes, ", ")))
	if err != nil {
		return err
	}
	res, err := a.LinkScope(ctx, l.ID, sc)
	if err != nil {
		return err
	}
	term.Printf("%s\n", termStyles(term).ok(linkResult(res)))
	return nil
}

func (c *CLI) linkRevoke(ctx context.Context, arg string) error {
	term, err := c.terminal()
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	l, err := c.findLink(ctx, arg)
	if err != nil {
		return err
	}
	st := termStyles(term)
	if l.Unread > 0 {
		term.Printf("%s\n", st.warn(fmt.Sprintf("This link has %s; ending it deletes %s.", plural(l.Unread, "unread message", "unread messages"),
			pronoun(l.Unread))))
	}
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("End link %s? The other side will see that it ended.", quote(l.Label)))
	if err != nil {
		return err
	}
	if _, err := a.LinkRevoke(ctx, l.ID); err != nil {
		return err
	}
	term.Printf("%s\n", st.ok(fmt.Sprintf("Link %s (%s) ended.", quote(l.Label), short(l.ID, shortLen))))
	return nil
}
