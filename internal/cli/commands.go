package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/mcpserver"
)

// flagSpec is a flag of a command; arg names its value, empty for a flag
// that stands alone.
type flagSpec struct{ name, arg, desc string }

// command is one falar command as help shows it and dispatch runs it.
type command struct {
	// path is the words that name it; name is how the overview writes
	// them with their arguments.
	path, name string
	group      string
	summary    string
	// usage are its synopses after "falar ", by default name. details
	// replaces summary in its own help.
	usage   []string
	details string
	flags   []flagSpec
	// minArgs and maxArgs bound its positional arguments.
	minArgs, maxArgs int
	// raw commands parse their own arguments.
	raw bool
	run func(c *CLI, ctx context.Context, p parsed) error
}

var jsonFlag = flagSpec{"--json", "", "Print JSON instead of text"}

const (
	groupSessions = "Sessions and links"
	groupDevices  = "Devices"
	groupAccount  = "Account and this machine"
	groupInternal = "Run by the plugins and other commands"
)

var groups = []string{groupSessions, groupDevices, groupAccount, groupInternal}

// commands lists every command in the order help shows them. init fills
// it, since commands reach help, which reads it.
var commands []*command

func init() {
	commands = []*command{
		{path: "sessions", name: "sessions [--all]", group: groupSessions, summary: "List the account's agent sessions",
			usage: []string{"sessions [--all] [--json]"},
			flags: []flagSpec{{"--all", "", "Also list offline sessions"}, jsonFlag},
			run: func(c *CLI, ctx context.Context, p parsed) error {
				return c.sessions(ctx, p.has("--all"), p.has("--json"))
			}},
		{path: "sessions end", name: "sessions end SESSION", group: groupSessions, summary: "End a live session on this device",
			details: "End SESSION, a live session on this device, after a confirmation on the terminal. Its agent\n" +
				"can no longer use falar: Claude Code and other programs until they are restarted, Codex in\n" +
				"that conversation.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.endSession(ctx, p.pos[0]) }},
		{path: "sessions allow-asking", name: "sessions allow-asking SESSION", group: groupSessions,
			summary: "Let a session prepare operations again",
			details: "Let SESSION, a live session on this device, prepare operations for you to confirm again after\n" +
				"you told it to stop asking, or within the 15 minutes after a no. It needs a terminal of\n" +
				"your own.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.allowAsking(ctx, p.pos[0]) }},
		{path: "confirm", name: "confirm [CODE]", group: groupSessions, summary: "Confirm an operation your agent prepared",
			details: "Show the operation your agent prepared under CODE and ask you to confirm it, on the terminal.\n" +
				"Without a code, list the operations that wait for you. Each waits for 10 minutes.",
			maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error {
				if len(p.pos) == 0 {
					return c.listOps(ctx)
				}
				return c.confirm(ctx, p.pos[0])
			}},
		{path: "link list", name: "link [list] [--all]", group: groupSessions, summary: "List this device's links to other accounts",
			usage: []string{"link [list] [--all] [--json]"},
			flags: []flagSpec{{"--all", "", "Also list ended links"}, jsonFlag},
			run: func(c *CLI, ctx context.Context, p parsed) error {
				return c.listLinks(ctx, p.has("--all"), p.has("--json"))
			}},
		{path: "link show", name: "link show LINK", group: groupSessions, summary: "Show one link",
			details: "Show one link. An invite nobody has redeemed yet shows only on the terminal, and so does the\n" +
				"fingerprint of a link you redeemed until it is active, for you to read out to the person who\n" +
				"sent the invite.",
			usage: []string{"link show LINK [--json]"}, flags: []flagSpec{jsonFlag}, minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.showLink(ctx, p.pos[0], p.has("--json")) }},
		{path: "link invite", name: "link invite SESSION", group: groupSessions, summary: "Create a one-time invite to link a session",
			details: "Create a one-time invite to link SESSION, a live session on this device, with a session of\n" +
				"another account. The label and the confirmation are asked on the terminal.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.linkInvite(ctx, p.pos[0]) }},
		{path: "link redeem", name: "link redeem SESSION", group: groupSessions, summary: "Link a session with an invite you received",
			details: "Link SESSION, a live session on this device, with the session that sent an invite. The invite,\n" +
				"the label and what this side accepts are asked on the terminal.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.linkRedeem(ctx, p.pos[0]) }},
		{path: "link accept", name: "link accept LINK", group: groupSessions, summary: "Accept a redeemed link by its fingerprint",
			details: "Accept LINK once the other side has redeemed your invite. Ask them for the fingerprint their\n" +
				"terminal showed, over a second channel such as a call; it is typed on the terminal.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.linkAccept(ctx, p.pos[0]) }},
		{path: "link scope", name: "link scope LINK FLAGS", group: groupSessions,
			summary: "Change what this side accepts: --files on|off, --wake on|off",
			usage:   []string{"link scope LINK [--files on|off] [--wake on|off]"},
			details: "Change what this side of a link accepts. Give at least one flag; the other setting stays.",
			flags: []flagSpec{
				{"--files", "on|off", "Accept files over the link"},
				{"--wake", "on|off", "Let messages over the link wake an idle session"},
			},
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.linkScope(ctx, p) }},
		{path: "link revoke", name: "link revoke LINK", group: groupSessions, summary: "End a link for both sides",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.linkRevoke(ctx, p.pos[0]) }},
		{path: "project list", name: "project [list] [--all]", group: groupSessions, summary: "List the projects linked with other people",
			usage: []string{"project [list] [--all] [--json]"},
			details: "List the account's project links, each with its folder, your machines, your sessions in it on\n" +
				"this machine and the other person's sessions. A session or folder that takes no part says why.\n" +
				"A project this machine is not in is listed with the command that adds it.",
			flags: []flagSpec{{"--all", "", "Also list ended projects"}, jsonFlag},
			run: func(c *CLI, ctx context.Context, p parsed) error {
				return c.listProjects(ctx, p.has("--all"), p.has("--json"))
			}},
		{path: "project show", name: "project show PROJECT", group: groupSessions, summary: "Show one project",
			details: "Show one project in full. An invite nobody has redeemed yet shows only on the terminal, and so\n" +
				"does the fingerprint of a project you redeemed until it is accepted, for you to read out to\n" +
				"the person who sent the invite.",
			usage: []string{"project show PROJECT [--json]"}, flags: []flagSpec{jsonFlag}, minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error {
				return c.showProject(ctx, p.pos[0], p.has("--json"))
			}},
		{path: "project invite", group: groupSessions, summary: "Invite another person to link this folder's project",
			details: "Create a one-time invite that links the project in the current folder with another person's.\n" +
				"In a git repository you choose between all of it, with its worktrees, and the current folder.\n" +
				"Every session in it then takes part. Everything is asked and shown on the terminal.",
			run: func(c *CLI, ctx context.Context, _ parsed) error { return c.projectInvite(ctx) }},
		{path: "project redeem", group: groupSessions, summary: "Link this folder's project with an invite you received",
			details: "Link the project in the current folder with the one an invite is for. The invite, the label\n" +
				"and what this machine accepts are asked on the terminal, which then shows the fingerprint to\n" +
				"read out to the person who sent the invite.",
			run: func(c *CLI, ctx context.Context, _ parsed) error { return c.projectRedeem(ctx) }},
		{path: "project accept", name: "project accept [PROJECT]", group: groupSessions, summary: "Accept a redeemed project by its fingerprint",
			details: "Accept PROJECT once the other person has redeemed your invite. Ask them for the fingerprint\n" +
				"their terminal showed, over a second channel such as a call; it is typed on the terminal.\n" +
				"PROJECT may be left out: with several waiting, you choose one.",
			maxArgs: 1,
			run:     func(c *CLI, ctx context.Context, p parsed) error { return c.projectAccept(ctx, p.first()) }},
		{path: "project add", name: "project add [PROJECT]", group: groupSessions, summary: "Add this machine to a project of your account",
			details: "Add this machine to PROJECT, a project link that others of your machines are in. Run it in the\n" +
				"project's folder on this machine. The other person does not have to do anything. One of your\n" +
				"machines in the project has to be online for it, and until then this one waits.\n" +
				"PROJECT may be left out: with several to choose from, you are asked.",
			maxArgs: 1,
			run:     func(c *CLI, ctx context.Context, p parsed) error { return c.projectAdd(ctx, p.first()) }},
		{path: "project scope", name: "project scope PROJECT FLAGS", group: groupSessions,
			summary: "Change what this machine accepts: --files on|off, --wake on|off",
			usage:   []string{"project scope PROJECT [--files on|off] [--wake on|off]"},
			details: "Change what this machine accepts over a project. Give at least one flag; the other setting\n" +
				"stays. Your other machines have settings of their own.",
			flags: []flagSpec{
				{"--files", "on|off", "Accept files over the project"},
				{"--wake", "on|off", "Let messages over the project wake idle sessions"},
			},
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.projectScope(ctx, p) }},
		{path: "project hide", name: "project hide SESSION", group: groupSessions, summary: "Take a session out of its projects",
			details: "Take SESSION, a live session on this device, out of all its projects. The other person no\n" +
				"longer sees it, and it neither gets nor sends project messages.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.projectHide(ctx, p.pos[0]) }},
		{path: "project unhide", name: "project unhide SESSION", group: groupSessions, summary: "Let a hidden session take part again",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.projectUnhide(ctx, p.pos[0]) }},
		{path: "project remove", name: "project remove MACHINE", group: groupSessions, summary: "Remove one of your machines from a project",
			usage: []string{"project remove MACHINE [--project PROJECT]"},
			details: "Remove MACHINE, one of your own, from a project. The project goes on with your other machines.\n" +
				"A lost machine has to be removed from the account, with falar devices revoke: as long as it is\n" +
				"in the account, it can join again. MACHINE is a name, an ID or an ID prefix, as DEVICE is.",
			flags:   []flagSpec{{"--project", "PROJECT", "The project, when the machine is in several"}},
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error {
				return c.projectRemove(ctx, p.pos[0], p.flags["--project"])
			}},
		{path: "project keep", name: "project keep PROJECT", group: groupSessions, summary: "Choose the project that stays active if the plan allows fewer",
			details: "Choose the project link that stays active first when the account has more than its plan\n" +
				"allows. After it the oldest ones stay, and the others are paused.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.projectKeep(ctx, p.pos[0]) }},
		{path: "project end", name: "project end PROJECT", group: groupSessions, summary: "End a project link for both of you",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.projectEnd(ctx, p.pos[0]) }},

		{path: "devices list", name: "devices [list]", group: groupDevices, summary: "List the account's devices and those waiting to join",
			usage: []string{"devices [list] [--json]"}, flags: []flagSpec{jsonFlag},
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.listDevices(ctx, p.has("--json")) }},
		{path: "devices show", name: "devices show DEVICE", group: groupDevices, summary: "Show one device: key, rotations, last contact",
			usage: []string{"devices show DEVICE [--json]"}, flags: []flagSpec{jsonFlag}, minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.showDevice(ctx, p.pos[0], p.has("--json")) }},
		{path: "devices approve", name: "devices approve [ID]", group: groupDevices, summary: "Approve a joining device by its 6-digit code",
			details: "Approve a device waiting to join, after it shows the code. ID is the full device ID the\n" +
				"new device printed, or its first 16 characters or more; it may be left out while only one\n" +
				"device waits.",
			maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error {
				id := ""
				if len(p.pos) == 1 {
					id = p.pos[0]
				}
				return c.approve(ctx, id)
			}},
		{path: "devices revoke", name: "devices revoke DEVICE", group: groupDevices, summary: "Remove a device from the account",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.revoke(ctx, p.pos[0]) }},
		{path: "devices keep", name: "devices keep MACHINE...", group: groupDevices,
			summary: "Choose the machines that stay active if the plan allows fewer",
			usage:   []string{"devices keep MACHINE...", "devices keep --reset"},
			details: "Choose the machines that keep working when the account has more than its plan allows; the\n" +
				"others are paused. On a paid plan this counts from the day it ends. Machines you do not name\n" +
				"fill the free places, those that joined first before the others. MACHINE is a name, an ID or\n" +
				"an ID prefix, as DEVICE is.",
			flags:   []flagSpec{{"--reset", "", "Remove your choice: the machines that joined first stay active"}},
			maxArgs: maxMachines,
			run: func(c *CLI, ctx context.Context, p parsed) error {
				return c.keepMachines(ctx, p.pos, p.has("--reset"))
			}},
		{path: "devices rotations", name: "devices rotations DEVICE", group: groupDevices,
			summary: "List a device's key rotations, to compare across devices",
			usage:   []string{"devices rotations DEVICE [--json]"}, flags: []flagSpec{jsonFlag},
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.rotations(ctx, p.pos[0], p.has("--json")) }},
		{path: "devices activity", name: "devices activity DEVICE", group: groupDevices,
			summary: "Count the envelopes exchanged with a device, per day",
			usage:   []string{"devices activity DEVICE [--json]", "devices activity DEVICE --entries [--days N]"},
			flags: []flagSpec{
				jsonFlag,
				{"--entries", "", "Print the envelopes as the block devices activity compare reads"},
				{"--days", "N", "With --entries, cover the last N days, 1 to 30 (default 30)"},
			},
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.activity(ctx, p) }},
		{path: "devices activity compare", name: "devices activity compare DEVICE", group: groupDevices,
			summary: "Compare a block DEVICE printed (on stdin) with this device",
			usage:   []string{"devices activity compare DEVICE < BLOCK"},
			details: "Compare the block falar devices activity DEVICE --entries printed on DEVICE for this device,\n" +
				"read from standard input, with this device's records.",
			minArgs: 1, maxArgs: 1,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.compareActivity(ctx, p.pos[0]) }},

		{path: "login", group: groupAccount, summary: "Log in, then create the account or join it",
			usage: []string{
				"login [--email ADDR] [--name NAME] [--relay URL]",
				"login --rejoin",
				"login [--rejoin] --recover [--keep-devices]",
			},
			details: "Log in, then create the account or join it from a device already in it.",
			flags: []flagSpec{
				{"--email", "ADDR", "Log in with a code mailed to ADDR instead of GitHub"},
				{"--name", "NAME", "This device's name (default: the host name)"},
				{"--relay", "URL", "The relay (default: FALAR_RELAY, then config.json, then https://relay.falar.dev)"},
				{"--rejoin", "", "Pair this device again as a new device of its account"},
				{"--recover", "", "Add this device with the account's recovery string"},
				{"--keep-devices", "", "With --recover, keep the account's other devices"},
			},
			raw: true,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.login(ctx, p.pos) }},
		{path: "setup", name: "setup [--remove]", group: groupAccount, summary: "Install or remove the Claude Code and Codex plugins",
			usage: []string{"setup [--remove | --refresh]"},
			flags: []flagSpec{
				{"--remove", "", "Remove the plugins instead"},
				{"--refresh", "", "Only update the plugins that are installed, as falar upgrade does"},
			},
			raw: true,
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.setupCmd(ctx, p.pos) }},
		{path: "status", group: groupAccount, summary: "Show the connection, alarms, warnings and local sessions",
			usage: []string{"status [--json]"}, flags: []flagSpec{jsonFlag},
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.status(ctx, p.has("--json")) }},
		{path: "plan", group: groupAccount, summary: "Show the account's plan, its limits and how much is used",
			usage: []string{"plan [--json]"}, flags: []flagSpec{jsonFlag},
			run: func(c *CLI, ctx context.Context, p parsed) error { return c.plan(ctx, p.has("--json")) }},
		{path: "plan upgrade", name: "plan upgrade [--yearly]", group: groupAccount, summary: "Buy the Pro plan",
			details: "Open the payment page of the Pro plan, in the browser where there is one, and wait until the\n" +
				"payment is through. The plan applies on all machines, also if this command ends before that.\n" +
				"It needs a terminal of your own.",
			flags: []flagSpec{{"--yearly", "", "Pay once a year instead of monthly"}},
			run:   func(c *CLI, ctx context.Context, p parsed) error { return c.planUpgrade(ctx, p.has("--yearly")) }},
		{path: "plan manage", group: groupAccount, summary: "Change how a paid plan is paid, see invoices or cancel it",
			details: "Open the customer page of a paid plan, in the browser where there is one: change the payment\n" +
				"method, see invoices, switch between monthly and yearly, or cancel. It needs a terminal of\n" +
				"your own.",
			run: func(c *CLI, ctx context.Context, _ parsed) error { return c.planManage(ctx) }},
		{path: "withdraw", group: groupAccount, summary: "Withdraw from contract here",
			run: func(c *CLI, ctx context.Context, _ parsed) error { return c.withdraw(ctx) }},
		{path: "upgrade", name: "upgrade [--check]", group: groupAccount, summary: "Install the latest version of falar",
			details: "Install the latest released version of falar in the place of this one, checked against the\n" +
				"release's checksums, then update the plugins and restart the daemon.",
			flags: []flagSpec{{"--check", "", "Only say which version runs and which is the latest"}},
			run:   func(c *CLI, ctx context.Context, p parsed) error { return c.upgrade(ctx, p.has("--check")) }},
		{path: "version", group: groupAccount, summary: "Print the version",
			run: func(c *CLI, _ context.Context, _ parsed) error {
				_, _ = fmt.Fprintln(c.Out, "falar", c.outStyles().hi(Version))
				return nil
			}},

		{path: "daemon", group: groupInternal, summary: "Run the per-machine daemon; other commands start it",
			usage: []string{"daemon [--spawn]"},
			flags: []flagSpec{{"--spawn", "", "Start the daemon in the background and exit"}},
			run: func(c *CLI, ctx context.Context, p parsed) error {
				if p.has("--spawn") {
					return c.SpawnDaemon()
				}
				return daemon.Run(ctx, c.Dirs)
			}},
		{path: "mcp", group: groupInternal, summary: "Serve the MCP tools on stdio",
			run: func(c *CLI, ctx context.Context, _ parsed) error { return mcpserver.Run(ctx, c.Dirs) }},
		{path: "hook", name: "hook EVENT --harness HARNESS", group: groupInternal, summary: "Handle one harness hook",
			raw: true,
			run: func(c *CLI, ctx context.Context, p parsed) error {
				c.hook(ctx, p.pos)
				return nil
			}},
	}
}

// listAliases are the groups whose bare word runs their list command.
var listAliases = map[string]string{"devices": "devices list", "link": "link list", "project": "project list"}

func (cmd *command) display() string {
	if cmd.name != "" {
		return cmd.name
	}
	return cmd.path
}

func (cmd *command) synopses() []string {
	if len(cmd.usage) > 0 {
		return cmd.usage
	}
	return []string{cmd.display()}
}

func commandAt(path string) *command {
	for _, cmd := range commands {
		if cmd.path == path {
			return cmd
		}
	}
	return nil
}

// findCommand returns the command args start with and the arguments after
// its words: the longest path matches, and a list alias takes the place
// of its list command when no other word of the group follows.
func findCommand(args []string) (*command, []string) {
	for n := min(len(args), 3); n > 0; n-- {
		if cmd := commandAt(strings.Join(args[:n], " ")); cmd != nil {
			return cmd, args[n:]
		}
	}
	if path, ok := listAliases[args[0]]; ok && (len(args) == 1 || strings.HasPrefix(args[1], "-")) {
		return commandAt(path), args[1:]
	}
	return nil, nil
}

// inGroup picks the commands under prefix, such as "devices".
func inGroup(prefix string) func(*command) bool {
	return func(cmd *command) bool { return strings.HasPrefix(cmd.path, prefix+" ") }
}

func isGroup(prefix string) bool { return slices.ContainsFunc(commands, inGroup(prefix)) }

func isHelp(arg string) bool { return arg == "--help" || arg == "-h" }

// asksHelp reports whether args ask for the command's help. A harness
// passes its own arguments to hook, so only a lone --help asks for help
// there.
func (cmd *command) asksHelp(args []string) bool {
	if cmd.path == "hook" {
		return len(args) == 1 && isHelp(args[0])
	}
	return slices.ContainsFunc(args, isHelp)
}

// parsed holds a command's positional arguments and the flags it was
// given, a flag without a value mapped to "".
type parsed struct {
	pos   []string
	flags map[string]string
}

// first is the first positional argument, or "" without one.
func (p parsed) first() string {
	if len(p.pos) == 0 {
		return ""
	}
	return p.pos[0]
}

func (p parsed) has(flag string) bool {
	_, ok := p.flags[flag]
	return ok
}

// parseArgs parses args against the command's flags. A flag given twice,
// one it does not take or one without its value is a usage error.
func (cmd *command) parseArgs(args []string) (parsed, error) {
	p := parsed{flags: map[string]string{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			p.pos = append(p.pos, a)
			continue
		}
		j := slices.IndexFunc(cmd.flags, func(f flagSpec) bool { return f.name == a })
		switch {
		case j < 0:
			return p, usagef("%s does not take %s", cmd.path, a)
		case p.has(a):
			return p, usagef("%s is given twice", a)
		case cmd.flags[j].arg == "":
			p.flags[a] = ""
		case i+1 == len(args):
			return p, usagef("%s takes %s", a, cmd.flags[j].arg)
		default:
			i++
			p.flags[a] = args[i]
		}
	}
	argNames := strings.TrimSpace(strings.TrimPrefix(cmd.display(), cmd.path))
	switch {
	case len(p.pos) > cmd.maxArgs && cmd.maxArgs == 0:
		return p, usagef("%s takes no arguments", cmd.path)
	case len(p.pos) > cmd.maxArgs:
		return p, usagef("%s takes only %s", cmd.path, argNames)
	case len(p.pos) < cmd.minArgs:
		return p, usagef("%s needs %s", cmd.path, argNames)
	}
	return p, nil
}

// usageText is the overview of every command.
func usageText() string {
	var b strings.Builder
	b.WriteString("falar connects your AI agent sessions, on this machine and across machines.\n\n")
	b.WriteString("Usage: falar COMMAND [ARGS]\n")
	for _, g := range groups {
		b.WriteString("\n" + g + "\n")
		b.WriteString(overview(func(cmd *command) bool { return cmd.group == g }))
	}
	b.WriteString("\nDEVICE, LINK, PROJECT and SESSION take a name or label, a full ID, or a unique ID\n" +
		"prefix of 4 or more characters. Lists and detail views take --json.\n" +
		"Run \"falar help COMMAND\" for a command's flags.\n")
	return b.String()
}

// overviewWidth is the width of the overview's command column.
func overviewWidth() int {
	w := 0
	for _, cmd := range commands {
		w = max(w, len(cmd.display()))
	}
	return w
}

// overview lists the commands pick picks, one line each.
func overview(pick func(*command) bool) string {
	w := overviewWidth()
	var b strings.Builder
	for _, cmd := range commands {
		if pick(cmd) {
			fmt.Fprintf(&b, "  %-*s  %s\n", w, cmd.display(), cmd.summary)
		}
	}
	return b.String()
}

// usageLines writes the command's synopses under "Usage:".
func (cmd *command) usageLines() string {
	var b strings.Builder
	for i, u := range cmd.synopses() {
		lead := "Usage: "
		if i > 0 {
			lead = "       "
		}
		b.WriteString(lead + "falar " + u + "\n")
	}
	return b.String()
}

func (cmd *command) flagLines() string {
	w := 0
	for _, f := range cmd.flags {
		w = max(w, len(f.flag()))
	}
	var b strings.Builder
	for _, f := range cmd.flags {
		fmt.Fprintf(&b, "  %-*s  %s\n", w, f.flag(), f.desc)
	}
	return b.String()
}

func (f flagSpec) flag() string {
	if f.arg == "" {
		return f.name
	}
	return f.name + " " + f.arg
}

// helpText is a command's own help.
func (cmd *command) helpText() string {
	desc := cmd.details
	if desc == "" {
		desc = cmd.summary + "."
	}
	text := cmd.usageLines() + "\n" + desc + "\n"
	if len(cmd.flags) > 0 {
		text += "\n" + cmd.flagLines()
	}
	return text
}

// groupHelp is the help of the commands under prefix: their overview,
// then the synopses and flags of each that takes flags.
func groupHelp(prefix string) string {
	in := inGroup(prefix)
	text := commands[slices.IndexFunc(commands, in)].group + "\n" + overview(in)
	for _, cmd := range commands {
		if in(cmd) && len(cmd.flags) > 0 {
			text += "\n" + cmd.usageLines() + cmd.flagLines()
		}
	}
	return text + "\nRun \"falar help COMMAND\" for a command's details.\n"
}

// help prints the help of the command words name, or the overview.
func (c *CLI) help(words []string) error {
	path := strings.Join(words, " ")
	switch cmd := commandAt(path); {
	case path == "":
		c.printf("%s", usageText())
	case cmd != nil:
		c.printf("%s", cmd.helpText())
	case isGroup(path):
		c.printf("%s", groupHelp(path))
	default:
		return usagef("unknown command %q", path)
	}
	return nil
}

func (c *CLI) dispatch(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("")
	}
	if args[0] == "help" {
		return c.help(args[1:])
	}
	if isHelp(args[0]) && len(args) == 1 {
		return c.help(nil)
	}
	cmd, rest := findCommand(args)
	if cmd == nil {
		words := args[:1]
		if len(args) > 1 && isGroup(args[0]) {
			words = args[:2]
		}
		return usagef("unknown command %q", strings.Join(words, " "))
	}
	if cmd.asksHelp(rest) {
		words := args[:len(args)-len(rest)]
		if listAliases[strings.Join(words, " ")] == cmd.path {
			return c.help(words)
		}
		return c.help(strings.Fields(cmd.path))
	}
	p := parsed{pos: rest}
	if !cmd.raw {
		var err error
		if p, err = cmd.parseArgs(rest); err != nil {
			return withCommand(err, cmd)
		}
	}
	return withCommand(cmd.run(c, ctx, p), cmd)
}

// withCommand names cmd in a usage error that names no command.
func withCommand(err error, cmd *command) error {
	var ue *usageError
	if errors.As(err, &ue) && ue.cmd == nil {
		ue.cmd = cmd
	}
	return err
}
