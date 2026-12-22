package mcpserver

import (
	"regexp"
	"strings"

	"charm.land/lipgloss/v2"
	"falar.dev/falar/internal/textsafe"
)

// Claude Code shows only the first three lines of a dialog's message, each
// cut at the window's width less 6, so whatever the person decides on has
// to be in those. It cuts field and choice titles at 48 columns, and in a
// window of 80 the longest title of a form and a description share 72.
const (
	maxLines = 3
	maxLine  = 80 - 6
)

// message joins the lines of a dialog, leaving out empty ones. Values in
// them are escaped, so none adds a line.
func message(lines ...string) string {
	kept := make([]string, 0, maxLines)
	for _, l := range lines {
		if l != "" {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n")
}

// minName is what a name keeps of a line it shares with a directory.
const minName = 24

// nameAndDir fills the rest of a line that has left columns for a quoted
// name, between and a directory.
func nameAndDir(left int, name, between, dir string) string {
	left -= lipgloss.Width(between)
	dir = textsafe.Escape(dir)
	n := quotedIn(name, max(minName, left-lipgloss.Width(dir)))
	return n + between + dirIn(dir, left-lipgloss.Width(n))
}

// quotedIn quotes name in at most width columns, cut at its end.
func quotedIn(name string, width int) string {
	return `"` + cutEnd(textsafe.Escape(name), width-2) + `"`
}

// dirIn is the escaped directory dir in at most width columns, cut from the
// left to whole names where that leaves one.
func dirIn(dir string, width int) string {
	if lipgloss.Width(dir) <= width {
		return dir
	}
	u := units.FindAllString(dir, -1)
	tail := ""
	for i := len(u) - 1; i >= 0 && lipgloss.Width("…"+u[i]+tail) <= width; i-- {
		tail = u[i] + tail
	}
	if i := strings.Index(tail, "/"); i >= 0 && i < len(tail)-1 {
		tail = tail[i:]
	}
	return "…" + tail
}

// cutEnd is the escaped text s in at most width columns.
func cutEnd(s string, width int) string {
	if lipgloss.Width(s) <= width {
		return s
	}
	head := ""
	for _, u := range units.FindAllString(s, -1) {
		if lipgloss.Width(head+u+"…") > width {
			break
		}
		head += u
	}
	return head + "…"
}

// units are what a cut leaves whole: an escape, or a character with its
// marks.
var units = regexp.MustCompile(`(?s)\\u\{[0-9a-f]+\}|\P{M}\p{M}*|\p{M}+`)
