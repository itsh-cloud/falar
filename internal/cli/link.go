package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/xlink"
)

// errNotLinked answers a no at a link prompt.
var errNotLinked = errors.New("nothing was changed")

// link runs falar link. Every step but the list is confirmed on the
// controlling terminal, and the terminal is opened before anything else
// runs, so a caller without one reaches neither socket.
func (c *CLI) link(ctx context.Context, args []string) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch {
	case sub == "list" && len(args) == 0:
		return c.listLinks(ctx)
	case sub == "invite" && len(args) == 1:
		return c.linkInvite(ctx, args[0])
	case sub == "redeem" && len(args) == 1:
		return c.linkRedeem(ctx, args[0])
	case sub == "accept" && len(args) == 1:
		return c.linkAccept(ctx, args[0])
	case sub == "scope" && len(args) >= 1:
		return c.linkScope(ctx, args[0], args[1:])
	case sub == "revoke" && len(args) == 1:
		return c.linkRevoke(ctx, args[0])
	}
	return usagef("link takes list, invite SESSION, redeem SESSION, accept LINK, scope LINK [--files on|off] [--wake on|off] or revoke LINK")
}

func (c *CLI) listLinks(ctx context.Context) error {
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	list, err := d.Links(ctx, daemon.LinksReq{})
	if err != nil {
		return err
	}
	if len(list) == 0 {
		c.printf("No links.\n")
		return nil
	}
	for _, l := range list {
		c.printf("%s\n", styledLinkLine(c.outStyles(), l))
	}
	return nil
}

// linkLine describes a link on one line.
func linkLine(l daemon.LinkInfo) string { return styledLinkLine(styles{}, l) }

// styledLinkLine is linkLine with the link's state in its role.
func styledLinkLine(st styles, l daemon.LinkInfo) string {
	fp := "-"
	if l.Fingerprint != "" {
		fp = escape(l.Fingerprint)
	}
	holder := "no live session holds the name"
	if l.Holder != "" {
		holder = "held by " + escape(l.Holder)
	}
	line := fmt.Sprintf("%s  %q  %s  session %s  in: %s, wake %s  out: %s  %s  %s", escape(l.ID), escape(l.Label), st.state(linkStates, escape(l.State)),
		escape(l.Session), scopeText(l.FilesIn), onOff(l.Wake), scopeText(l.FilesOut), fp, holder)
	switch {
	case l.Ended != "":
		line += "  ended: " + escape(l.Ended)
	case !l.ExpiresAt.IsZero():
		line += "  expires " + l.ExpiresAt.Local().Format(time.DateTime)
	}
	return line
}

func scopeText(files bool) string {
	if files {
		return "text and files"
	}
	return "text"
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
	for _, s := range live {
		if s.ID == arg || s.Name == arg {
			return s, nil
		}
	}
	return daemon.LinkSession{}, fmt.Errorf("no live session %s on this device", arg)
}

// sessionIn names s with its directory for a confirmation.
func sessionIn(s daemon.LinkSession) string {
	dir := s.Dir
	if dir == "" {
		dir = "a directory not reported yet"
	}
	return escape(s.Name) + " in " + escape(dir)
}

// findLink returns the link arg names: an ID when it is 32 lowercase hex
// characters, else the label of a link that has not ended.
func (c *CLI) findLink(ctx context.Context, arg string) (daemon.LinkInfo, error) {
	d, err := c.daemonClient()
	if err != nil {
		return daemon.LinkInfo{}, err
	}
	list, err := d.Links(ctx, daemon.LinksReq{})
	if err != nil {
		return daemon.LinkInfo{}, err
	}
	_, err = xlink.ParseID(arg)
	byID := err == nil
	for _, l := range list {
		if (byID && l.ID == arg) || (!byID && l.Label == arg && l.State != daemon.LinkEnded) {
			return l, nil
		}
	}
	return daemon.LinkInfo{}, fmt.Errorf("no link %q on this device", arg)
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
		return nil, errNotLinked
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
	term.Printf("Invite for link %q, valid until %s. Send it to the other person; it works once:\n\n%s\n\n",
		escape(label), inv.ExpiresAt.Local().Format(time.DateTime), st.hi(escape(inv.Invite)))
	term.Printf("Run %s once they have redeemed it.\n", st.hi(fmt.Sprintf("falar link accept %q", escape(label))))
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
	term.Printf("%s\n", styledLinkLine(st, l))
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
		return fmt.Errorf("link %q is not waiting to be accepted", l.Label)
	}
	st := termStyles(term)
	term.Printf("Link %q, session %s\nFingerprint: %s\n", escape(l.Label), escape(l.Session), st.hi(escape(l.Fingerprint)))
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
	term.Printf("%s\n", styledLinkLine(st, res))
	return nil
}

// linkScope changes the settings its flags name and keeps the others.
func (c *CLI) linkScope(ctx context.Context, arg string, flags []string) error {
	const scopeUsage = "scope takes LINK [--files on|off] [--wake on|off], with at least one of them"
	set := map[string]bool{}
	for ; len(flags) > 0; flags = flags[2:] {
		if len(flags) < 2 || (flags[0] != "--files" && flags[0] != "--wake") || (flags[1] != "on" && flags[1] != "off") {
			return usagef(scopeUsage)
		}
		if _, dup := set[flags[0]]; dup {
			return usagef(scopeUsage)
		}
		set[flags[0]] = flags[1] == "on"
	}
	if len(set) == 0 {
		return usagef(scopeUsage)
	}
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
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Change link %q: %s?", escape(l.Label), strings.Join(changes, ", ")))
	if err != nil {
		return err
	}
	res, err := a.LinkScope(ctx, l.ID, sc)
	if err != nil {
		return err
	}
	term.Printf("%s\n", styledLinkLine(termStyles(term), res))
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
		term.Printf("%s\n", st.warn(fmt.Sprintf("This link has %d unread message(s), which ending it deletes.", l.Unread)))
	}
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("End link %q? The other side will see that it ended.", escape(l.Label)))
	if err != nil {
		return err
	}
	res, err := a.LinkRevoke(ctx, l.ID)
	if err != nil {
		return err
	}
	term.Printf("%s\n", styledLinkLine(st, res))
	return nil
}
