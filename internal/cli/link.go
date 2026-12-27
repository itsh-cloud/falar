package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

// errNothingChanged answers a no at a confirmation.
var errNothingChanged = errors.New("nothing was changed")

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

func linkToJSON(l daemon.LinkInfo) linkJSON {
	return linkJSON{ID: l.ID, Label: l.Label, State: l.State, Role: l.Role, Session: l.Session, HeldBy: orNull(l.Holder),
		Fingerprint: orNull(l.Fingerprint), FilesIn: l.FilesIn, FilesOut: l.FilesOut, WakeEnabled: l.Wake, Unread: l.Unread,
		ExpiresAt: jsonTime(l.ExpiresAt), EndedReason: orNull(l.Ended)}
}

func (c *CLI) links(ctx context.Context) ([]daemon.LinkInfo, error) {
	a, err := c.admin()
	if err != nil {
		return nil, err
	}
	return a.Links(ctx, daemon.LinksReq{})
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
		n := idLenOf(shown, func(l daemon.LinkInfo) string { return l.ID })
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
		c.printf("%s\n", st.dim(hiddenNote(hidden, "ended link", "ended links", "falar link list")))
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

func printFingerprint(term terminal, fp string) {
	st := termStyles(term)
	term.Printf("Fingerprint: %s\n%s\n", st.hi(escape(fp)), st.warn("Read this fingerprint out to the person who sent you the invite, "+
		"over a second channel such as a call; do not send it in the channel the invite came through."))
}

// onUserTerminal has show print a secret of the admin socket on the user's
// terminal, and says for a row of command's output where to see it, or why it
// cannot.
func (c *CLI) onUserTerminal(ctx context.Context, command string, show func(terminal, adminAPI) error) string {
	elsewhere := "shown only to you: run " + command + " in a terminal of your own"
	term, err := c.userTerminal(ctx)
	if err == nil {
		defer func() { _ = term.Close() }()
		var a adminAPI
		if a, err = c.admin(); err == nil {
			err = show(term, a)
		}
	}
	switch {
	case err == nil:
		return "shown above, on your terminal only"
	case errors.Is(err, errUserOnly) || refusedCaller(err):
		return elsewhere
	}
	return "not shown: " + escape(err.Error())
}

// showFingerprint shows the fingerprint of l, which this side redeemed.
func (c *CLI) showFingerprint(ctx context.Context, l daemon.LinkInfo) string {
	return c.onUserTerminal(ctx, "falar link show", func(term terminal, a adminAPI) error {
		fp, err := a.LinkFingerprint(ctx, l.ID)
		if err == nil {
			printFingerprint(term, fp.Fingerprint)
		}
		return err
	})
}

// showInviteAgain shows the invite of l, which nobody redeemed yet.
func (c *CLI) showInviteAgain(ctx context.Context, l daemon.LinkInfo) string {
	return c.onUserTerminal(ctx, "falar link show", func(term terminal, a adminAPI) error {
		inv, err := a.LinkInviteAgain(ctx, l.ID)
		if err == nil {
			c.printInvite(term, l.Label, inv)
		}
		return err
	})
}

// showLink shows one link with everything the list leaves out. An invite
// not redeemed yet, and a fingerprint the user still has to read out, go to
// the terminal only.
func (c *CLI) showLink(ctx context.Context, arg string, asJSON bool) error {
	l, err := c.findLink(ctx, arg)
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
		b.add("Session", txt(l.Session+", held by live session "+shortID(l.Holder)))
	case l.State != daemon.LinkEnded:
		b.add("Session", txt(l.Session+"; no live session of that name runs in its directory"))
	default:
		b.add("Session", txt(l.Session))
	}
	switch {
	case l.State == daemon.LinkActive:
		b.add("Fingerprint", txt(l.Fingerprint))
	case l.State == daemon.LinkEnded:
	case l.State == daemon.LinkInvited:
		b.add("Fingerprint", txt("none yet; the other side's terminal shows it when they redeem the invite"))
	case l.Role == daemon.LinkRoleInviter:
		b.add("Fingerprint", txt("shown on the other side's terminal; ask for it over a second channel such as a call"))
	default:
		b.add("Fingerprint", txt(c.showFingerprint(ctx, l)))
	}
	if l.Role == daemon.LinkRoleInviter && l.State == daemon.LinkInvited {
		b.add("Invite", txt(c.showInviteAgain(ctx, l)))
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
	b.add("Unread", txt(unreadText(l.Unread)))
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
	return fmt.Sprintf("Link %s (%s) is %s; files in %s, wake %s.", quote(l.Label), escape(shortID(l.ID)), escape(l.State),
		yesNo(l.FilesIn), onOff(l.Wake))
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
func sessionIn(s daemon.LinkSession) string { return escape(s.Name) + " in " + dirText(s.Dir) }

func dirText(dir string) string {
	return escape(cmp.Or(dir, "a directory not reported yet"))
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
	return askLine(ctx, t, termStyles(t).ask(prompt))
}

// confirmedAdmin asks question on t and opens the admin socket only after a
// yes, so a no reaches nothing.
func (c *CLI) confirmedAdmin(ctx context.Context, t terminal, question string) (adminAPI, error) {
	if err := requireYes(ctx, t, question); err != nil {
		return nil, err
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

// The questions and answers below are the same whether the user ran the
// command of a link step or confirms one an agent prepared.

// askLabel asks for the label of what, "link" or "project"; with a proposal
// an empty answer takes it.
func askLabel(ctx context.Context, t terminal, what, proposed string) (string, error) {
	prompt := "Label for this " + what + ", shown to your agents"
	if proposed != "" {
		prompt += " (Enter for the proposed label)"
	}
	label, err := askOn(ctx, t, prompt+": ")
	return cmp.Or(label, proposed), err
}

// checkLinkInvite names the right command for an invite to a project. Any
// other fault is left to the daemon.
func checkLinkInvite(invite string) error {
	if _, err := project.ParseInvite(invite); err == nil {
		return errors.New("this invite links a whole project, not a single session: run falar project redeem in the project's folder; nothing was changed")
	}
	return nil
}

func inviteQuestion(s daemon.LinkSession) string {
	return fmt.Sprintf("Create a one-time invite for session %s?", sessionIn(s))
}

func (c *CLI) printInvite(term terminal, label string, inv daemon.LinkInvite) {
	term.Printf("Invite for link %s, valid until %s. Send it to the other person; it works once:\n\n%s\n\n",
		quote(label), c.stamp(inv.ExpiresAt), termStyles(term).hi(escape(inv.Invite)))
}

func (c *CLI) printInvited(term terminal, label string, inv daemon.LinkInvite) {
	c.printInvite(term, label, inv)
	term.Printf("Run %s once they have redeemed it.\n", termStyles(term).hi("falar link accept "+escape(shellArg(label))))
}

// askRedeem asks for the invite and what this side takes in.
func askRedeem(ctx context.Context, t terminal, proposed string) (req daemon.LinkRedeemReq, err error) {
	if req.Invite, err = askOn(ctx, t, "Paste the invite: "); err != nil {
		return req, err
	}
	if err = checkLinkInvite(req.Invite); err != nil {
		return req, err
	}
	if req.Label, err = askLabel(ctx, t, "link", proposed); err != nil {
		return req, err
	}
	req.Files, req.Wake, err = askScope(ctx, t)
	return req, err
}

func redeemQuestion(s daemon.LinkSession) string {
	return fmt.Sprintf("Link session %s with the session that sent this invite?", sessionIn(s))
}

func printRedeemed(term terminal, l daemon.LinkInfo) {
	term.Printf("%s\nThe link is active once the other side accepts it.\n", termStyles(term).ok(linkResult(l)))
	printFingerprint(term, l.Fingerprint)
}

// askTypedFingerprint asks for the fingerprint the other side reads out.
func askTypedFingerprint(ctx context.Context, t terminal) (string, error) {
	t.Printf("%s\n", termStyles(t).warn("Ask the person you sent the invite to for the fingerprint their terminal showed when they redeemed it, "+
		"over a second channel such as a call, not the one the invite went through. If they have none, or were told the invite was already used, "+
		"do not accept: someone else redeemed it."))
	typed, err := askOn(ctx, t, "Type the fingerprint they read out: ")
	if err != nil {
		return "", err
	}
	fp, err := xlink.ParseFingerprint(typed)
	if err != nil {
		return "", errors.New("that is not a fingerprint: it has 20 letters and digits, in 4 groups of 5; nothing was changed")
	}
	return fp, nil
}

const acceptQuestion = "Accept the link?"

func scopeQuestion(label string, changes ...string) string {
	return fmt.Sprintf("Change link %s: %s?", quote(label), strings.Join(changes, ", "))
}

func warnUnread(term terminal, unread int) {
	if unread > 0 {
		term.Printf("%s\n", termStyles(term).warn(fmt.Sprintf("This link has %s; ending it deletes %s.",
			plural(unread, "unread message", "unread messages"), pronoun(unread))))
	}
}

func revokeQuestion(label string) string {
	return fmt.Sprintf("End link %s? The other side will see that it ended.", quote(label))
}

func printLinkResult(term terminal, l daemon.LinkInfo) {
	term.Printf("%s\n", termStyles(term).ok(linkResult(l)))
}

func printRevoked(term terminal, l daemon.LinkInfo) {
	term.Printf("%s\n", termStyles(term).ok(fmt.Sprintf("Link %s (%s) ended.", quote(l.Label), shortID(l.ID))))
}

// The link steps below are confirmed on the controlling terminal, and
// the terminal is opened before anything else runs, so a caller without
// one reaches neither socket. The daemon is then asked whether an agent may
// be running the command, before the link or the session is looked up.

// linkInvite asks for the label and the confirmation before the daemon
// creates anything, so a command that stops early leaves nothing behind.
func (c *CLI) linkInvite(ctx context.Context, session string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	s, err := c.linkSession(ctx, session)
	if err != nil {
		return err
	}
	label, err := askLabel(ctx, term, "link", "")
	if err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, inviteQuestion(s))
	if err != nil {
		return err
	}
	inv, err := a.LinkInvite(ctx, daemon.LinkInviteReq{Session: s.ID, Dir: s.Dir, Label: label})
	if err != nil {
		return err
	}
	c.printInvited(term, label, inv)
	return nil
}

func (c *CLI) linkRedeem(ctx context.Context, session string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	s, err := c.linkSession(ctx, session)
	if err != nil {
		return err
	}
	req, err := askRedeem(ctx, term, "")
	if err != nil {
		return err
	}
	req.Session, req.Dir = s.ID, s.Dir
	a, err := c.confirmedAdmin(ctx, term, redeemQuestion(s))
	if err != nil {
		return err
	}
	l, err := a.LinkRedeem(ctx, req)
	if err != nil {
		return err
	}
	printRedeemed(term, l)
	return nil
}

// linkAccept sends the fingerprint the person typed; this side never shows
// its own, and the daemon refuses one its pinned redemption does not give.
func (c *CLI) linkAccept(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	l, err := c.findLink(ctx, arg)
	if err != nil {
		return err
	}
	if l.Role != daemon.LinkRoleInviter || l.State != daemon.LinkRedeemed {
		return fmt.Errorf("link %s is not waiting to be accepted", quote(l.Label))
	}
	term.Printf("Link %s, session %s\n", quote(l.Label), escape(l.Session))
	fp, err := askTypedFingerprint(ctx, term)
	if err != nil {
		return err
	}
	req := daemon.LinkAcceptReq{Fingerprint: fp}
	if req.Files, req.Wake, err = askScope(ctx, term); err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, acceptQuestion)
	if err != nil {
		return err
	}
	res, err := a.LinkAccept(ctx, l.ID, req)
	if err != nil {
		return err
	}
	printLinkResult(term, res)
	return nil
}

// scopeFlags reads --files and --wake of command, at least one of them.
func scopeFlags(command string, p parsed) (map[string]bool, error) {
	set := map[string]bool{}
	for f, v := range p.flags {
		if v != "on" && v != "off" {
			return nil, usagef("%s takes on or off", f)
		}
		set[f] = v == "on"
	}
	if len(set) == 0 {
		return nil, usagef("%s takes at least one of --files on|off and --wake on|off", command)
	}
	return set, nil
}

// changeScope applies what scopeFlags read and names each change.
func changeScope(set map[string]bool, files, wake *bool) []string {
	var changes []string
	if on, ok := set["--files"]; ok {
		*files = on
		changes = append(changes, "files "+onOff(on))
	}
	if on, ok := set["--wake"]; ok {
		*wake = on
		changes = append(changes, "wake "+onOff(on))
	}
	return changes
}

// linkScope changes the settings its flags name and keeps the others.
func (c *CLI) linkScope(ctx context.Context, p parsed) error {
	set, err := scopeFlags("link scope", p)
	if err != nil {
		return err
	}
	arg := p.pos[0]
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	l, err := c.findLink(ctx, arg)
	if err != nil {
		return err
	}
	sc := daemon.LinkScope{Files: l.FilesIn, Wake: l.Wake}
	changes := changeScope(set, &sc.Files, &sc.Wake)
	a, err := c.confirmedAdmin(ctx, term, scopeQuestion(l.Label, changes...))
	if err != nil {
		return err
	}
	res, err := a.LinkScope(ctx, l.ID, sc)
	if err != nil {
		return err
	}
	printLinkResult(term, res)
	return nil
}

func (c *CLI) linkRevoke(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	l, err := c.findLink(ctx, arg)
	if err != nil {
		return err
	}
	warnUnread(term, l.Unread)
	a, err := c.confirmedAdmin(ctx, term, revokeQuestion(l.Label))
	if err != nil {
		return err
	}
	if _, err := a.LinkRevoke(ctx, l.ID); err != nil {
		return err
	}
	printRevoked(term, l)
	return nil
}
