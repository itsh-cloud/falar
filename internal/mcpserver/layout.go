package mcpserver

import (
	"regexp"
	"slices"
	"strings"

	"charm.land/lipgloss/v2"
	"falar.dev/falar/internal/textsafe"
)

// maxLine is the width of a dialog's line. Claude Code shows only the first
// three lines of a message, each cut at the window's width less 6, so
// whatever the person decides on has to be in those. It cuts field and
// choice titles at 48 columns, and in a window of 80 the longest title of a
// form and a description share 72.
const maxLine = 80 - 6

// message joins the lines of a dialog, leaving out empty ones. Values in
// them are escaped, so none adds a line.
func message(lines ...string) string {
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return l == "" }), "\n")
}

// minName is what a quoted name keeps of a line it shares with a directory:
// 32 columns and its quotes.
const minName = 32 + 2

// nameAndDir writes the quoted name, the text between and the directory
// in left columns, cutting name and directory to fit.
func nameAndDir(left int, name, between, dir string) string {
	left -= lipgloss.Width(between)
	dir = textsafe.Escape(dir)
	n := quotedIn(name, max(minName, left-lipgloss.Width(dir)))
	return n + between + dirIn(dir, left-lipgloss.Width(n))
}

// quotedIn quotes name in at most width columns, cut at its end. A mark at
// its start can widen the quote before it, so both are measured together.
func quotedIn(name string, width int) string {
	return cutEnd(`"`+textsafe.Escape(name), width-1) + `"`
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
