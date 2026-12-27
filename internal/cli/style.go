package cli

import (
	"io"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
)

// styles styles falar's output on one stream. On a plain stream every
// helper returns its text unchanged. On a styled one a helper escapes its
// text line by line before styling it, so no style ever wraps raw relay or
// peer text; escape leaves text it already escaped as it is. A line feed
// stays a line break, so call sites still escape untrusted text.
type styles struct{ on bool }

// role is what a part of the output means; it picks the style.
type role int

const (
	roleOK role = iota
	roleWarn
	roleBad
	roleAsk
	roleHi
	roleDim
	roleHead
	roleLink
)

// Only the 16 basic colors, so the terminal's theme picks the shades.
var roleStyles = [...]lipgloss.Style{
	roleOK:   lipgloss.NewStyle().Foreground(lipgloss.Green),
	roleWarn: lipgloss.NewStyle().Foreground(lipgloss.Yellow),
	roleBad:  lipgloss.NewStyle().Foreground(lipgloss.Red),
	roleAsk:  lipgloss.NewStyle().Foreground(lipgloss.Cyan),
	roleHi:   lipgloss.NewStyle().Bold(true),
	roleDim:  lipgloss.NewStyle().Faint(true),
	roleHead: lipgloss.NewStyle().Bold(true),
	roleLink: lipgloss.NewStyle().Underline(true),
}

var markers = [roleLink + 1]string{roleOK: "✓ ", roleWarn: "! ", roleBad: "✗ "}

var secretBox = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1).Bold(true)

// styleEnv is what falar's detection passes to colorprofile. TMUX is left
// out, so it never runs tmux; falar uses no color tmux would upgrade.
// Importing lipgloss still detects once on stdout at init, which can run
// `tmux info` inside tmux when stdout is a terminal.
var styleEnv = []string{"NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "TERM", "COLORTERM"}

// detectStyles styles w when it takes at least the 16 basic colors.
// NO_COLOR wins over CLICOLOR_FORCE, which colorprofile lets force a
// stream that is not a terminal.
func detectStyles(w io.Writer, getenv func(string) string) styles {
	if getenv == nil || getenv("NO_COLOR") != "" {
		return styles{}
	}
	var env []string
	for _, k := range styleEnv {
		if v := getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return styles{on: colorprofile.Detect(w, env) >= colorprofile.ANSI}
}

// style renders text in role r line by line, without a marker.
func (s styles) style(r role, text string) string {
	if !s.on {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = roleStyles[r].Render(escape(l))
		}
	}
	return strings.Join(lines, "\n")
}

// line renders text in role r behind the role's marker, if it has one.
func (s styles) line(r role, text string) string {
	if !s.on {
		return text
	}
	return s.style(r, markers[r]+text)
}

func (s styles) ok(text string) string   { return s.line(roleOK, text) }
func (s styles) warn(text string) string { return s.line(roleWarn, text) }
func (s styles) bad(text string) string  { return s.line(roleBad, text) }
func (s styles) hi(text string) string   { return s.style(roleHi, text) }
func (s styles) dim(text string) string  { return s.style(roleDim, text) }
func (s styles) head(text string) string { return s.style(roleHead, text) }
func (s styles) link(text string) string { return s.style(roleLink, text) }

// ask marks a question the user answers.
func (s styles) ask(question string) string {
	if !s.on {
		return question
	}
	return s.style(roleAsk, "?") + " " + s.hi(question)
}

// secret shows a recovery string after its label; styled, on a line of
// its own in a rounded box.
func (s styles) secret(label, value string) string {
	if !s.on {
		return label + " " + value
	}
	return s.head(label) + "\n" + secretBox.Render(escape(value))
}

// The roles of the states falar lists.
var (
	sessionStates = map[string]role{api.StatusActive: roleOK, api.StatusIdle: roleDim, api.StatusOffline: roleDim}
	linkStates    = map[string]role{
		daemon.LinkActive: roleOK, daemon.LinkInvited: roleWarn, daemon.LinkRedeeming: roleWarn,
		daemon.LinkRedeemed: roleWarn, daemon.LinkEnded: roleDim,
	}
	projectStates = map[string]role{
		daemon.ProjectActive: roleOK, daemon.ProjectInvited: roleWarn, daemon.ProjectRedeeming: roleWarn,
		daemon.ProjectRedeemed: roleWarn, daemon.ProjectAvailable: roleWarn, daemon.ProjectJoining: roleWarn,
		daemon.ProjectPaused: roleWarn, daemon.ProjectEnded: roleDim,
	}
)

// stateCell is a state in its role from roles; an unknown one unstyled.
func stateCell(roles map[string]role, state string) cell {
	if r, ok := roles[state]; ok {
		return styledTxt(r, state)
	}
	return txt(state)
}

// styledTerm is the controlling terminal with its own styles.
type styledTerm struct {
	terminal
	st styles
}

// termStyles returns the styles of a terminal c.terminal opened; any
// other terminal is plain.
func termStyles(t terminal) styles {
	if s, ok := t.(styledTerm); ok {
		return s.st
	}
	return styles{}
}

// outStyles and errStyles are the styles of standard output and standard
// error, detected on first use.
func (c *CLI) outStyles() styles {
	if c.outSt == nil {
		st := detectStyles(c.Out, c.Getenv)
		c.outSt = &st
	}
	return *c.outSt
}

func (c *CLI) errStyles() styles {
	if c.errSt == nil {
		st := detectStyles(c.Err, c.Getenv)
		c.errSt = &st
	}
	return *c.errSt
}
