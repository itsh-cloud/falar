package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

// projectVersion is the first release with project links. An earlier one
// takes a project's invite for a mistyped one.
const projectVersion = "1.1.0"

type projectJSON struct {
	ID            string               `json:"id"`
	Label         *string              `json:"label"`
	State         string               `json:"state"`
	Paused        *string              `json:"paused"`
	Role          string               `json:"role"`
	Folder        *string              `json:"folder"`
	Covers        *string              `json:"covers"`
	FolderName    *string              `json:"folder_name"`
	Problem       *string              `json:"problem"`
	FilesIn       bool                 `json:"files_in"`
	FilesOut      bool                 `json:"files_out"`
	WakeEnabled   bool                 `json:"wake_enabled"`
	Unread        int                  `json:"unread"`
	ExpiresAt     jsonTime             `json:"expires_at"`
	EndedReason   *string              `json:"ended_reason"`
	Machines      []projectMachineJSON `json:"machines"`
	OtherMachines int                  `json:"other_machines"`
	OtherOnline   int                  `json:"other_online"`
	Sessions      []ownSessionJSON     `json:"sessions"`
	OtherSessions []otherSessionJSON   `json:"other_sessions"`
}

type projectMachineJSON struct {
	ID         string  `json:"id"`
	DeviceID   *string `json:"device_id"`
	Name       *string `json:"name"`
	ThisDevice bool    `json:"this_device"`
	Online     bool    `json:"online"`
	Unproven   bool    `json:"unproven"`
}

type ownSessionJSON struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	Hidden       bool   `json:"hidden"`
	NeedsRestart bool   `json:"needs_restart"`
}

type otherSessionJSON struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	SinceAt jsonTime `json:"since_at"`
	CanWake bool     `json:"can_wake"`
}

// projectToJSON leaves the fingerprint out: it is for the terminal only.
func projectToJSON(p daemon.ProjectInfo) projectJSON {
	out := projectJSON{ID: p.ID, Label: orNull(p.Label), State: p.State, Paused: orNull(p.Paused), Role: daemon.LinkRoleInviter,
		Folder: orNull(p.Folder), Covers: orNull(p.Choice), FolderName: orNull(p.CardFolder), Problem: orNull(p.Problem),
		FilesIn: p.Files, FilesOut: p.FilesOut, WakeEnabled: p.Wake, Unread: p.Unread, ExpiresAt: jsonTime(p.ExpiresAt),
		EndedReason: orNull(p.Ended), Machines: []projectMachineJSON{}, OtherMachines: p.OtherMachines, OtherOnline: p.OtherOnline,
		Sessions: []ownSessionJSON{}, OtherSessions: []otherSessionJSON{}}
	if p.Side != 0 {
		out.Role = daemon.LinkRoleRedeemer
	}
	for _, m := range p.Machines {
		j := projectMachineJSON{ID: m.Member, Name: orNull(m.Name), ThisDevice: m.Self, Online: m.Online, Unproven: m.Unproven}
		if m.Device != (devicekey.ID{}) {
			j.DeviceID = new(m.Device.String())
		}
		out.Machines = append(out.Machines, j)
	}
	for _, s := range p.OwnSessions {
		out.Sessions = append(out.Sessions, ownSessionJSON{ID: s.ID, Name: s.Name, Status: s.Status, Hidden: s.Hidden, NeedsRestart: s.Restart})
	}
	for _, s := range p.Sessions {
		out.OtherSessions = append(out.OtherSessions, otherSessionJSON{ID: s.ID, Name: s.Name, Status: s.Status, SinceAt: jsonTime(s.Since), CanWake: s.CanWake})
	}
	return out
}

func (c *CLI) projects(ctx context.Context) ([]daemon.ProjectInfo, error) {
	a, err := c.admin()
	if err != nil {
		return nil, err
	}
	return a.Projects(ctx)
}

// projectArg is how a command names p: by its label when that names it
// alone, else by its ID.
func projectArg(p daemon.ProjectInfo, list []daemon.ProjectInfo) string {
	if got, err := resolveProject(p.Label, list); err == nil && got.ID == p.ID {
		return shellArg(p.Label)
	}
	return p.ID
}

// projectName names p in prose. A project of another machine has no label
// until that machine told this one.
func projectName(p daemon.ProjectInfo) string {
	if p.Label == "" {
		return escape(shortID(p.ID))
	}
	return quote(p.Label)
}

// folderText names a project's folder with what it covers.
func folderText(f daemon.ProjectFolder) string {
	if f.Choice == daemon.ProjectWholeRepository {
		return f.Folder + ", the whole repository with all its worktrees"
	}
	return f.Folder + ", only this folder"
}

// machineName names an own machine, not escaped. One that has left the
// account has no name.
func machineName(m daemon.ProjectMachine) string {
	if m.Revoked {
		return "revoked machine " + shortID(m.Member)
	}
	return cmp.Or(m.Name, "machine "+shortID(m.Member))
}

// revokedMachine is a machine that left the account and is in a project
// until another one has signed its removal.
const revokedMachine = "a revoked machine, being removed"

// sessionWords are the statuses of sessions as project texts name them.
var sessionWords = map[string]string{api.StatusActive: "working", api.StatusIdle: "idle", api.StatusOffline: "away"}

func sessionCell(status string) cell {
	c := stateCell(sessionStates, status)
	c.text = cmp.Or(sessionWords[status], status)
	return c
}

// listProjects shows the account's projects; ended ones only with all.
func (c *CLI) listProjects(ctx context.Context, all, asJSON bool) error {
	list, err := c.projects(ctx)
	if err != nil {
		return err
	}
	var shown []daemon.ProjectInfo
	for _, p := range list {
		if all || p.State != daemon.ProjectEnded {
			shown = append(shown, p)
		}
	}
	hidden := len(list) - len(shown)
	if asJSON {
		out := struct {
			Projects    []projectJSON `json:"projects"`
			HiddenEnded int           `json:"hidden_ended"`
		}{Projects: []projectJSON{}, HiddenEnded: hidden}
		for _, p := range shown {
			out.Projects = append(out.Projects, projectToJSON(p))
		}
		return c.writeJSON(out)
	}
	st := c.outStyles()
	switch {
	case len(list) == 0:
		c.printf("No projects.\n%s\n", st.dim("falar project invite, run in a project's folder, links it with another person's."))
		return nil
	case len(shown) == 0:
		c.printf("No projects that have not ended.\n")
	}
	n := idLenOf(shown, func(p daemon.ProjectInfo) string { return p.ID })
	for i, p := range shown {
		if i > 0 {
			c.printf("\n")
		}
		b := c.projectHead(p, short(p.ID, n), projectArg(p, list))
		if inProject(p) && p.Unread > 0 {
			b.add("Unread", txt(unreadText(p.Unread)))
		}
		c.printf("%s", c.withSessions(b, p, false))
	}
	if hidden > 0 {
		if len(shown) > 0 {
			c.printf("\n")
		}
		c.printf("%s\n", st.dim(hiddenNote(hidden, "ended project", "ended projects", "falar project list")))
	}
	return nil
}

// inProject reports whether this machine is in p, so that p has sessions
// and settings of it.
func inProject(p daemon.ProjectInfo) bool {
	return p.State == daemon.ProjectActive || p.State == daemon.ProjectPaused
}

// projectNotes say what p waits for or what holds it back, and what to do.
// arg names p in a command.
func projectNotes(p daemon.ProjectInfo, arg string) []string {
	switch p.State {
	case daemon.ProjectInvited:
		return []string{"nobody has redeemed the invite yet", "falar project show " + arg + " shows it again"}
	case daemon.ProjectRedeeming:
		return []string{"the relay has not confirmed yet that you redeemed the invite"}
	case daemon.ProjectRedeemed:
		if p.Side == 0 {
			return []string{"waits for you: falar project accept " + arg}
		}
		return []string{"waits until the other person accepts it", "falar project show " + arg + " shows the fingerprint to read out to them"}
	case daemon.ProjectAvailable:
		return append(pauseNotes(p, arg), "this machine is not in it", "to add it, run falar project add "+arg+" in the project's folder here")
	case daemon.ProjectJoining:
		return []string{"this machine joins as soon as another of your machines in the project is online"}
	case daemon.ProjectPaused:
		return pauseNotes(p, arg)
	}
	return nil
}

// pauseNotes say which account pauses p and what to do, if one does.
func pauseNotes(p daemon.ProjectInfo, arg string) []string {
	switch p.Paused {
	case daemon.ProjectPausedOther:
		return []string{"the other person's account has more project links than its plan allows, so no session can send or get messages",
			"only they can change that; falar project keep gives its place to another of your projects"}
	case daemon.ProjectPausedOwn:
		return []string{"your account has more project links than its plan allows, so no session can send or get messages",
			"falar project keep " + arg + " puts this one first, falar plan upgrade allows more"}
	}
	return nil
}

// projectHead is what the list and the detail view of p have in common.
// It goes to standard output, so it holds no invite and no fingerprint.
func (c *CLI) projectHead(p daemon.ProjectInfo, id, arg string) *block {
	b := &block{}
	if p.Label == "" {
		b.add("Project", styledTxt(roleDim, "its label is not known here yet"))
	} else {
		b.add("Project", styledTxt(roleHi, p.Label))
	}
	b.add("ID", txt(id))
	if p.State == daemon.ProjectElsewhere {
		b.add("State", styledTxt(roleWarn, "being set up on another of your machines, finish it there"))
	} else {
		b.add("State", stateCell(projectStates, p.State))
	}
	for _, n := range projectNotes(p, arg) {
		b.add("", styledTxt(roleWarn, n))
	}
	switch {
	case p.Ended != "":
		b.add("Ended", styledTxt(roleDim, p.Ended))
	case !p.ExpiresAt.IsZero():
		b.add("Expires", txt(c.stamp(p.ExpiresAt)))
	}
	switch {
	case p.Folder != "":
		b.add("Folder", txt(folderText(daemon.ProjectFolder{Choice: p.Choice, Folder: p.Folder})))
	case p.CardFolder != "":
		b.add("Folder", txt("named "+p.CardFolder+" on your other machine"))
	}
	if p.Problem != "" {
		b.add("Problem", styledTxt(roleWarn, p.Problem))
	}
	if len(p.Machines) > 0 {
		b.add("Your machines", txt(machineList(p.Machines)))
	}
	if inProject(p) {
		b.add("Their machines", txt(otherMachines(p)))
	}
	return b
}

// withSessions renders b and under it the sessions of both people, with
// their IDs when ids is set.
func (c *CLI) withSessions(b *block, p daemon.ProjectInfo, ids bool) string {
	st := c.outStyles()
	if !inProject(p) {
		return b.render(st)
	}
	id := func(s string) cell {
		if !ids {
			return txt("")
		}
		return styledTxt(roleHi, s)
	}
	own := newTable(column{head: "YOUR SESSIONS HERE"}, column{head: "ID"}, column{head: "STATUS"}, column{head: "NOTE"})
	for _, s := range p.OwnSessions {
		own.add(txt(s.Name), id(s.ID), sessionCell(s.Status), styledTxt(roleWarn, ownSessionNote(s, p.OwnSessions)))
	}
	theirs := newTable(column{head: "THEIR SESSIONS"}, column{head: "ID"}, column{head: "STATUS"}, column{head: "SINCE"}, column{head: "CAN WAKE"})
	for _, s := range p.Sessions {
		since := ""
		if !s.Since.IsZero() {
			since = c.when(s.Since)
		}
		theirs.add(txt(s.Name), id(s.ID), sessionCell(s.Status), txt(since), txt(yesNo(s.CanWake)))
	}
	if len(own.rows) == 0 {
		b.add("Your sessions", txt("none open in this folder on this machine"))
	}
	if len(theirs.rows) == 0 {
		b.add("Their sessions", txt("none"))
	}
	out := b.render(st)
	for _, tb := range []*table{own, theirs} {
		if len(tb.rows) > 0 {
			out += "\n" + tb.render(st)
		}
	}
	return out
}

// ownSessionNote says why s takes no part, or nothing when it does.
func ownSessionNote(s daemon.ProjectOwnSession, all []daemon.ProjectOwnSession) string {
	var notes []string
	if s.Hidden {
		arg := shellArg(s.Name)
		if slices.ContainsFunc(all, func(o daemon.ProjectOwnSession) bool { return o.ID != s.ID && sameName(o.Name, s.Name) }) {
			arg = s.ID
		}
		notes = append(notes, "hidden: falar project unhide "+arg+" undoes it")
	}
	if s.Restart {
		notes = append(notes, "takes no part until you restart it: it still runs an older falar")
	}
	return strings.Join(notes, "; ")
}

func machineList(ms []daemon.ProjectMachine) string {
	names := make([]string, len(ms))
	for i, m := range ms {
		switch {
		case m.Self:
			names[i] = machineName(m) + " (this machine)"
		case m.Unproven && m.Device == (devicekey.ID{}):
			names[i] = machineName(m) + " (ID " + m.Member + ", which the relay no longer knows, probably since it was revoked)"
		case m.Unproven:
			names[i] = machineName(m) + " (ID " + m.Member + ", and only the relay says so far which machine it is)"
		case m.Revoked:
			names[i] = revokedMachine
		case m.Online:
			names[i] = machineName(m) + " (online)"
		default:
			names[i] = machineName(m) + " (away)"
		}
	}
	return strings.Join(names, ", ")
}

func otherMachines(p daemon.ProjectInfo) string {
	switch {
	case p.OtherMachines == 0:
		return "none"
	case p.OtherOnline == 0:
		return fmt.Sprintf("%d, none online", p.OtherMachines)
	}
	return fmt.Sprintf("%d, %d online", p.OtherMachines, p.OtherOnline)
}

// showProject shows one project in full. An invite nobody redeemed yet and
// a fingerprint the user still has to read out go to the terminal only.
func (c *CLI) showProject(ctx context.Context, arg string, asJSON bool) error {
	list, err := c.projects(ctx)
	if err != nil {
		return err
	}
	p, err := resolveProject(arg, list)
	if err != nil {
		return err
	}
	if asJSON {
		return c.writeJSON(projectToJSON(p))
	}
	b := c.projectHead(p, p.ID, projectArg(p, list))
	if p.Side == 0 {
		b.add("Role", txt("you sent the invite"))
	} else {
		b.add("Role", txt("you redeemed the invite"))
	}
	const command = "falar project show"
	switch {
	case p.Side == 0 && p.State == daemon.ProjectInvited:
		b.add("Invite", txt(c.onUserTerminal(ctx, command, func(t terminal, a adminAPI) error {
			inv, err := a.ProjectInviteAgain(ctx, p.ID)
			if err == nil {
				c.printProjectInvite(t, p.Label, inv)
			}
			return err
		})))
	case p.Side == 0 && p.State == daemon.ProjectRedeemed:
		b.add("Fingerprint", txt("shown on the other person's terminal; ask for it over a second channel such as a call"))
	case p.Side != 0 && (p.State == daemon.ProjectRedeeming || p.State == daemon.ProjectRedeemed):
		b.add("Fingerprint", txt(c.onUserTerminal(ctx, command, func(t terminal, a adminAPI) error {
			fp, err := a.ProjectFingerprint(ctx, p.ID)
			if err == nil {
				printFingerprint(t, fp.Fingerprint)
			}
			return err
		})))
	}
	if !inProject(p) {
		c.printf("%s", b.render(c.outStyles()))
		return nil
	}
	if p.Files {
		b.add("Files in", txt("yes: the other person may send files to this machine"))
	} else {
		b.add("Files in", txt("no: this machine takes text only"))
	}
	if p.FilesOut {
		b.add("Files out", txt("yes: the other person takes files"))
	} else {
		b.add("Files out", txt("no: the other person takes text only"))
	}
	if p.Wake {
		b.add("Wake", txt("on: their messages wake idle sessions on this machine"))
	} else {
		b.add("Wake", txt("off: their messages wait until a session runs"))
	}
	b.add("Unread", txt(unreadText(p.Unread)))
	c.printf("%s", c.withSessions(b, p, true))
	return nil
}

// projectResult says what a step left.
func projectResult(p daemon.ProjectInfo) string {
	return fmt.Sprintf("Project %s (%s) is %s; files in %s, wake %s.", projectName(p), escape(shortID(p.ID)), escape(p.State),
		yesNo(p.Files), onOff(p.Wake))
}

func printProjectResult(t terminal, p daemon.ProjectInfo) {
	t.Printf("%s\n", termStyles(t).ok(projectResult(p)))
}

// workingDir asks the system for the current folder: $PWD, which os.Getwd
// prefers, can spell it differently, on macOS even in case.
func workingDir() (string, error) {
	dir, err := unix.Getwd()
	if err != nil {
		return "", fmt.Errorf("the current folder cannot be read: %w", err)
	}
	return dir, nil
}

// choose lists items on t under head and asks for the number of one. An
// empty answer is a no.
func choose(ctx context.Context, t terminal, head string, items []string) (int, error) {
	t.Printf("%s\n", head)
	for i, it := range items {
		t.Printf("  %d  %s\n", i+1, escape(it))
	}
	answer, err := askOn(ctx, t, "Type its number (Enter changes nothing): ")
	if err != nil {
		return 0, err
	}
	if answer == "" {
		return 0, errNothingChanged
	}
	n, err := strconv.Atoi(answer)
	if err != nil || n < 1 || n > len(items) {
		return 0, fmt.Errorf("%s is not a number of the list; nothing was changed", quote(answer))
	}
	return n - 1, nil
}

// askFolder has the person choose one of folders. A single one is only
// shown: the question that follows is about it. proposed is the choice an
// agent proposed, if any.
func askFolder(ctx context.Context, t terminal, folders []daemon.ProjectFolder, proposed string) (daemon.ProjectFolder, error) {
	switch len(folders) {
	case 0:
		return daemon.ProjectFolder{}, errors.New("the falar daemon named no folder for the project, so nothing was changed")
	case 1:
		t.Printf("Project folder: %s\n", escape(folderText(folders[0])))
		return folders[0], nil
	}
	items := make([]string, len(folders))
	for i, f := range folders {
		items[i] = folderText(f)
		if f.Choice == proposed {
			items[i] += " (proposed by your agent)"
		}
	}
	i, err := choose(ctx, t, "Which folder is the project?", items)
	if err != nil {
		return daemon.ProjectFolder{}, err
	}
	return folders[i], nil
}

// askPlace has the person choose what a project set up in the current
// folder covers.
func (c *CLI) askPlace(ctx context.Context, t terminal) (daemon.ProjectPlace, error) {
	dir, err := workingDir()
	if err != nil {
		return daemon.ProjectPlace{}, err
	}
	a, err := c.admin()
	if err != nil {
		return daemon.ProjectPlace{}, err
	}
	folders, err := a.ProjectFolders(ctx, dir)
	if err != nil {
		return daemon.ProjectPlace{}, err
	}
	f, err := askFolder(ctx, t, folders, "")
	return daemon.ProjectPlace{Dir: dir, ProjectFolder: f}, err
}

// The questions and answers below are the same whether the user ran the
// command of a step or confirms one an agent prepared.

const theySee = "The other person will see the names of your sessions in this folder (a session is named after its folder unless your agent renames it), whether each one is working, idle or away and since when, " +
	"whether a message can wake it, and how many of your machines take part."

const (
	projectInviteQuestion = "Create a one-time invite to this project?"
	projectRedeemQuestion = "Link this folder with the project the invite is for?"
	projectAcceptQuestion = "Accept the project link?"
)

// askProjectScope asks what this machine lets in.
func askProjectScope(ctx context.Context, t terminal) (files, wake bool, err error) {
	if files, err = confirmOn(ctx, t, "Accept files over this project on this machine?"); err != nil {
		return false, false, err
	}
	wake, err = confirmOn(ctx, t, "Let messages over this project wake idle sessions on this machine?")
	return files, wake, err
}

// askProjectInvite asks for the label and says what the invite gives away.
func askProjectInvite(ctx context.Context, t terminal, proposed string) (string, error) {
	label, err := askLabel(ctx, t, "project", proposed)
	if err != nil {
		return "", err
	}
	t.Printf("%s\nThey need falar %s or later. An older one says that the invite is mistyped.\n", theySee, projectVersion)
	return label, nil
}

func (c *CLI) printProjectInvite(t terminal, label string, inv daemon.ProjectInvite) {
	t.Printf("Invite for project %s, valid until %s. Send it to the other person; it works once:\n\n%s\n\n",
		quote(label), c.stamp(inv.ExpiresAt), termStyles(t).hi(escape(inv.Invite)))
}

func (c *CLI) printProjectInvited(t terminal, label string, inv daemon.ProjectInvite) {
	c.printProjectInvite(t, label, inv)
	st := termStyles(t)
	t.Printf("They run %s in their folder of the project. Then run %s.\n", st.hi("falar project redeem"),
		st.hi("falar project accept "+escape(shellArg(label))))
}

// checkProjectInvite names the right command for an invite to a session
// link. Any other fault is left to the daemon.
func checkProjectInvite(invite string) error {
	if _, err := project.ParseInvite(invite); errors.Is(err, project.ErrLinkInvite) {
		return errors.New("this invite links a single session, not a project: run falar link redeem SESSION; nothing was changed")
	}
	return nil
}

// askProjectRedeem asks for the invite and what this machine lets in.
func askProjectRedeem(ctx context.Context, t terminal, proposed string) (req daemon.ProjectRedeemReq, err error) {
	if req.Invite, err = askOn(ctx, t, "Paste the invite: "); err != nil {
		return req, err
	}
	if err = checkProjectInvite(req.Invite); err != nil {
		return req, err
	}
	if req.Label, err = askLabel(ctx, t, "project", proposed); err != nil {
		return req, err
	}
	if req.Files, req.Wake, err = askProjectScope(ctx, t); err == nil {
		t.Printf("%s\n", theySee)
	}
	return req, err
}

func printProjectRedeemed(t terminal, p daemon.ProjectInfo) {
	st := termStyles(t)
	t.Printf("%s\nThe project link is active once the other person accepts it.\n", st.ok(projectResult(p)))
	if p.Fingerprint == "" {
		t.Printf("They need its fingerprint: %s shows it.\n", st.hi("falar project show "+escape(shellArg(cmp.Or(p.Label, p.ID)))))
		return
	}
	printFingerprint(t, p.Fingerprint)
}

// askProjectAdd asks how this machine takes part in p, with folder as the
// one chosen here. offered is the label Enter takes, which has to be free on
// this machine; without one the person has to type a label.
func askProjectAdd(ctx context.Context, t terminal, p daemon.ProjectInfo, folder, offered string) (req daemon.ProjectAddReq, err error) {
	req.Project = p.ID
	if here := filepath.Base(folder); p.CardFolder != "" && !sameName(p.CardFolder, here) {
		t.Printf("%s\n", termStyles(t).warn(fmt.Sprintf("The folder of project %s is named %s on your other machine, and %s here.",
			projectName(p), quote(p.CardFolder), quote(here))))
	}
	prompt := "Label for this project on this machine, shown to your agents"
	switch {
	case offered != "":
		prompt += " (Enter for " + quote(offered) + ")"
	case p.Label != "":
		t.Printf("Another project here has the label %s, so this one needs its own.\n", quote(p.Label))
	}
	if req.Label, err = askOn(ctx, t, prompt+": "); err != nil {
		return req, err
	}
	if req.Label == "" && offered == "" {
		return req, errors.New("the project needs a label on this machine; nothing was changed")
	}
	if req.Files, req.Wake, err = askProjectScope(ctx, t); err == nil {
		t.Printf("%s\n", theySee)
	}
	return req, err
}

func addQuestion(p daemon.ProjectInfo) string {
	return fmt.Sprintf("Add this machine to project %s?", projectName(p))
}

// printProjectAdded says how the join goes on; before is the project as it
// was listed.
func printProjectAdded(t terminal, before, p daemon.ProjectInfo) {
	if p.State != daemon.ProjectJoining {
		printProjectResult(t, p)
		return
	}
	var online []string
	for _, m := range before.Machines {
		if m.Online && !m.Self && !m.Revoked {
			online = append(online, quote(machineName(m)))
		}
	}
	st := termStyles(t)
	if len(online) == 0 {
		t.Printf("%s\n", st.warn("None of your machines in the project is online. This one joins by itself as soon as one is."))
	} else {
		t.Printf("%s\n", st.ok("This machine joins by itself in a moment, through "+strings.Join(online, " or ")+"."))
	}
	t.Printf("falar project shows when it is in.\n")
}

// warnProjectUnread says that step, such as "ending it", deletes the unread
// messages.
func warnProjectUnread(t terminal, unread int, step string) {
	if unread > 0 {
		t.Printf("%s\n", termStyles(t).warn(fmt.Sprintf("This project has %s on this machine; %s deletes %s.",
			plural(unread, "unread message", "unread messages"), step, pronoun(unread))))
	}
}

func endQuestion(p daemon.ProjectInfo) string {
	if p.State == daemon.ProjectJoining {
		return fmt.Sprintf("Stop waiting to join project %s? It goes on without this machine.", projectName(p))
	}
	return fmt.Sprintf("End project link %s for both of you, on all machines?", projectName(p))
}

// printProjectEnded says what ending p did; p is the project as it was
// before.
func printProjectEnded(t terminal, p daemon.ProjectInfo) {
	if p.State == daemon.ProjectJoining {
		t.Printf("%s\n", termStyles(t).ok(fmt.Sprintf("This machine no longer waits to join project %s, which goes on without it.", projectName(p))))
		return
	}
	t.Printf("%s\n", termStyles(t).ok(fmt.Sprintf("Project link %s (%s) ended.", projectName(p), escape(shortID(p.ID)))))
}

// The steps below open the terminal first, as those of links do, so a
// caller without one and one below an agent reach and learn nothing.

// projectInvite asks everything before the daemon creates the invite.
func (c *CLI) projectInvite(ctx context.Context) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	place, err := c.askPlace(ctx, term)
	if err != nil {
		return err
	}
	label, err := askProjectInvite(ctx, term, "")
	if err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, projectInviteQuestion)
	if err != nil {
		return err
	}
	inv, err := a.ProjectInvite(ctx, daemon.ProjectInviteReq{Place: place, Label: label})
	if err != nil {
		return err
	}
	c.printProjectInvited(term, label, inv)
	return nil
}

func (c *CLI) projectRedeem(ctx context.Context) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	place, err := c.askPlace(ctx, term)
	if err != nil {
		return err
	}
	req, err := askProjectRedeem(ctx, term, "")
	if err != nil {
		return err
	}
	req.Place = place
	a, err := c.confirmedAdmin(ctx, term, projectRedeemQuestion)
	if err != nil {
		return err
	}
	p, err := a.ProjectRedeem(ctx, req)
	if err != nil {
		return err
	}
	printProjectRedeemed(term, p)
	return nil
}

// pickProject returns the project arg names or, without arg, the one that
// fits; the person chooses when several do.
func pickProject(ctx context.Context, t terminal, arg string, list []daemon.ProjectInfo, fits func(daemon.ProjectInfo) bool,
	head, none string) (daemon.ProjectInfo, error) {
	if arg != "" {
		return resolveProject(arg, list)
	}
	list = slices.DeleteFunc(slices.Clone(list), func(p daemon.ProjectInfo) bool { return !fits(p) })
	switch len(list) {
	case 0:
		return daemon.ProjectInfo{}, errors.New(none)
	case 1:
		return list[0], nil
	}
	n := idLenOf(list, func(p daemon.ProjectInfo) string { return p.ID })
	items := make([]string, len(list))
	for i, p := range list {
		items[i] = cmp.Or(p.Label, "label not known here yet") + " (" + short(p.ID, n) + ")"
		if p.CardFolder != "" {
			items[i] += ", folder " + p.CardFolder
		}
	}
	i, err := choose(ctx, t, head, items)
	if err != nil {
		return daemon.ProjectInfo{}, err
	}
	return list[i], nil
}

// projectAccept sends the fingerprint the person typed, as linkAccept does.
func (c *CLI) projectAccept(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	list, err := c.projects(ctx)
	if err != nil {
		return err
	}
	waits := func(p daemon.ProjectInfo) bool { return p.Side == 0 && p.State == daemon.ProjectRedeemed }
	p, err := pickProject(ctx, term, arg, list, waits, "Which project do you want to accept?",
		"no project waits for you to accept it; falar project shows your projects")
	if err != nil {
		return err
	}
	if p.State == daemon.ProjectElsewhere {
		return errSetUpElsewhere(p)
	}
	if !waits(p) {
		return fmt.Errorf("project %s is not waiting for you to accept it", projectName(p))
	}
	term.Printf("Project %s, folder %s\n", projectName(p), escape(p.Folder))
	fp, err := askTypedFingerprint(ctx, term)
	if err != nil {
		return err
	}
	req := daemon.ProjectAcceptReq{Fingerprint: fp}
	if req.Files, req.Wake, err = askProjectScope(ctx, term); err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, projectAcceptQuestion)
	if err != nil {
		return err
	}
	res, err := a.ProjectAccept(ctx, p.ID, req)
	if err != nil {
		return err
	}
	printProjectResult(term, res)
	return nil
}

// projectAdd has this machine join a project of the account in the current
// folder.
func (c *CLI) projectAdd(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	list, err := c.projects(ctx)
	if err != nil {
		return err
	}
	p, err := pickProject(ctx, term, arg, list, func(p daemon.ProjectInfo) bool { return p.State == daemon.ProjectAvailable },
		"Which project is this folder?", "your account has no project to add this machine to; falar project shows your projects")
	if err != nil {
		return err
	}
	if err := addable(p); err != nil {
		return err
	}
	term.Printf("Project %s\n", projectName(p))
	place, err := c.askPlace(ctx, term)
	if err != nil {
		return err
	}
	offered := p.Label
	if slices.ContainsFunc(list, func(o daemon.ProjectInfo) bool { return o.Label == p.Label && heldHere(o) }) {
		offered = ""
	}
	req, err := askProjectAdd(ctx, term, p, place.Folder, offered)
	if err != nil {
		return err
	}
	req.Place = place
	a, err := c.confirmedAdmin(ctx, term, addQuestion(p))
	if err != nil {
		return err
	}
	res, err := a.ProjectAdd(ctx, req)
	if err != nil {
		return err
	}
	printProjectAdded(term, p, res)
	return nil
}

// heldHere reports whether p takes up its label on this machine.
func heldHere(p daemon.ProjectInfo) bool {
	return p.State != daemon.ProjectEnded && p.State != daemon.ProjectAvailable && p.State != daemon.ProjectElsewhere
}

func errSetUpElsewhere(p daemon.ProjectInfo) error {
	return fmt.Errorf("project %s is being set up on another of your machines; finish it there", projectName(p))
}

func addable(p daemon.ProjectInfo) error {
	switch p.State {
	case daemon.ProjectElsewhere:
		return errSetUpElsewhere(p)
	case daemon.ProjectAvailable:
		return nil
	case daemon.ProjectJoining:
		return fmt.Errorf("this machine already waits to join project %s; falar project shows when it is in", projectName(p))
	case daemon.ProjectEnded:
		return fmt.Errorf("project %s has ended", projectName(p))
	}
	return fmt.Errorf("this machine is already in project %s", projectName(p))
}

// projectHere returns the project arg names when this machine can change
// it.
func (c *CLI) projectHere(ctx context.Context, arg string) (daemon.ProjectInfo, error) {
	list, err := c.projects(ctx)
	if err != nil {
		return daemon.ProjectInfo{}, err
	}
	p, err := resolveProject(arg, list)
	if err != nil {
		return p, err
	}
	switch p.State {
	case daemon.ProjectElsewhere:
		return p, errSetUpElsewhere(p)
	case daemon.ProjectAvailable:
		return p, fmt.Errorf("this machine is not in project %s; run the command on one that is, or add this one with falar project add", projectName(p))
	case daemon.ProjectEnded:
		return p, fmt.Errorf("project %s has ended already", projectName(p))
	}
	return p, nil
}

// projectScope changes what this machine lets in and keeps what no flag
// names.
func (c *CLI) projectScope(ctx context.Context, p parsed) error {
	set, err := scopeFlags("project scope", p)
	if err != nil {
		return err
	}
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	pr, err := c.projectHere(ctx, p.pos[0])
	if err != nil {
		return err
	}
	sc := daemon.ProjectScope{Files: pr.Files, Wake: pr.Wake}
	changes := changeScope(set, &sc.Files, &sc.Wake)
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Change project %s on this machine: %s?", projectName(pr), strings.Join(changes, ", ")))
	if err != nil {
		return err
	}
	res, err := a.ProjectScope(ctx, pr.ID, sc)
	if err != nil {
		return err
	}
	printProjectResult(term, res)
	return nil
}

// machineProject returns the own machine arg names and the project to
// remove it from: the one named or, with named empty, the only one the
// machine is in.
func machineProject(arg, named string, list []daemon.ProjectInfo) (daemon.ProjectInfo, daemon.ProjectMachine, error) {
	if named != "" {
		p, err := resolveProject(named, list)
		if err == nil && !inProject(p) {
			err = fmt.Errorf("this machine cannot change project %s now; falar project shows its state", projectName(p))
		}
		if err != nil {
			return p, daemon.ProjectMachine{}, err
		}
		m, err := resolveMachine(arg, p.Machines)
		return p, m, err
	}
	var all []daemon.ProjectMachine
	for _, p := range list {
		if inProject(p) {
			all = append(all, p.Machines...)
		}
	}
	m, err := resolveMachine(arg, all)
	if err != nil {
		return daemon.ProjectInfo{}, m, err
	}
	// Each project knows the machine by another member ID.
	var in []daemon.ProjectInfo
	for _, p := range list {
		i := slices.IndexFunc(p.Machines, func(o daemon.ProjectMachine) bool { return machineKey(o) == machineKey(m) })
		if inProject(p) && i >= 0 {
			in, m = append(in, p), p.Machines[i]
		}
	}
	if len(in) == 1 {
		return in[0], m, nil
	}
	le := &listError{lines: []string{fmt.Sprintf("%s is in %d projects:", quote(machineName(m)), len(in))}}
	for _, p := range in {
		le.lines = append(le.lines, "  "+projectArg(p, list))
	}
	le.lines = append(le.lines, "Name one with --project.")
	return daemon.ProjectInfo{}, m, le
}

func (c *CLI) projectRemove(ctx context.Context, arg, named string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	list, err := c.projects(ctx)
	if err != nil {
		return err
	}
	p, m, err := machineProject(arg, named, list)
	if err != nil {
		return err
	}
	st := termStyles(term)
	name := quote(machineName(m))
	if m.Unproven {
		name = quote("machine " + shortID(m.Member))
		text := fmt.Sprintf("Only the relay says that it is %s.", quote(machineName(m)))
		if m.Device == (devicekey.ID{}) {
			text = "The relay no longer knows it, probably since it was revoked."
		}
		term.Printf("%s\n", st.warn("falar has no proof yet which of your machines this is. "+text))
	}
	// One that has left the account cannot join again.
	if !m.Self && !m.Revoked && !m.Unproven && m.Device != (devicekey.ID{}) {
		term.Printf("%s\n", st.warn(fmt.Sprintf("If %s is lost or stolen, remove it from your account with falar devices revoke %s. "+
			"As long as it is in the account, it can join this project again.", name, escape(shellArg(cmp.Or(m.Name, m.Device.String()))))))
	}
	ends := len(p.Machines) == 1
	if ends {
		term.Printf("%s\n", st.warn("It is your only machine in the project, so the project link ends for both of you."))
	}
	if ends || m.Self {
		warnProjectUnread(term, p.Unread, "removing this machine")
	}
	question := fmt.Sprintf("Remove %s from project %s?", name, projectName(p))
	if m.Self {
		question = fmt.Sprintf("Remove this machine from project %s?", projectName(p))
	}
	a, err := c.confirmedAdmin(ctx, term, question)
	if err != nil {
		return err
	}
	info, err := a.ProjectRemove(ctx, p.ID, m.Member, ends)
	if err != nil {
		return err
	}
	if ends {
		printProjectEnded(term, p)
		return nil
	}
	if info.RemovePending {
		term.Printf("%s\n", st.warn(fmt.Sprintf("The relay has not confirmed yet that %s is out of project %s. "+
			"falar keeps trying while this machine is connected, and falar status warns you if it cannot be done from here.", name, projectName(p))))
		return nil
	}
	term.Printf("%s\n", st.ok(fmt.Sprintf("%s was removed from project %s.", name, projectName(p))))
	return nil
}

// projectHide takes a session out of all projects. It asks nothing: it only
// narrows what the other person sees, and can be undone.
func (c *CLI) projectHide(ctx context.Context, arg string) error {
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
	if err := a.HideFromProjects(ctx, s.ID); err != nil {
		return err
	}
	term.Printf("%s\nfalar project unhide %s undoes it.\n", termStyles(term).ok("Session "+quote(s.Name)+" is hidden from all your projects. "+
		"It neither gets nor sends project messages."), escape(shellArg(s.Name)))
	return nil
}

func (c *CLI) projectUnhide(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	s, err := c.linkSession(ctx, arg)
	if err != nil {
		return err
	}
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Let session %s take part in its projects again? The other person can then see it and write to it.", sessionIn(s)))
	if err != nil {
		return err
	}
	if err := a.ShowInProjects(ctx, s.ID); err != nil {
		return err
	}
	term.Printf("%s\n", termStyles(term).ok("Session "+quote(s.Name)+" takes part in its projects again."))
	return nil
}

func (c *CLI) projectKeep(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	list, err := c.projects(ctx)
	if err != nil {
		return err
	}
	p, err := resolveProject(arg, list)
	if err != nil {
		return err
	}
	if p.State == daemon.ProjectEnded {
		return fmt.Errorf("project %s has ended already", projectName(p))
	}
	term.Printf("When your plan allows fewer project links than you have, this one stays active first, then the oldest ones. " +
		"The others are paused, and nothing is deleted.\n")
	a, err := c.confirmedAdmin(ctx, term, fmt.Sprintf("Keep project %s first?", projectName(p)))
	if err != nil {
		return err
	}
	if _, err := a.ProjectKeep(ctx, p.ID); err != nil {
		return err
	}
	term.Printf("%s\n", termStyles(term).ok("Your choice was saved. falar project shows which projects are active."))
	return nil
}

func (c *CLI) projectEnd(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	p, err := c.projectHere(ctx, arg)
	if err != nil {
		return err
	}
	warnProjectUnread(term, p.Unread, "ending it")
	a, err := c.confirmedAdmin(ctx, term, endQuestion(p))
	if err != nil {
		return err
	}
	if _, err := a.ProjectEnd(ctx, p.ID, p.State == daemon.ProjectJoining); err != nil {
		return err
	}
	printProjectEnded(term, p)
	return nil
}
