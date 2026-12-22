package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"charm.land/lipgloss/v2"

	"falar.dev/falar/internal/textsafe"
)

// timeLayout writes a time that is not recent, in local time.
const timeLayout = "2006-01-02 15:04"

func (c *CLI) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *CLI) loc() *time.Location {
	if c.Location != nil {
		return c.Location
	}
	return time.Local
}

// stamp writes t in local time to the minute.
func (c *CLI) stamp(t time.Time) string { return t.In(c.loc()).Format(timeLayout) }

// when writes a past time relative to now when it is less than a day old,
// else as stamp. A future time is always a stamp, but for a minute of
// clock skew.
func (c *CLI) when(t time.Time) string {
	d := c.now().Sub(t)
	switch {
	case d < -time.Minute || d >= 24*time.Hour:
		return c.stamp(t)
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	}
	return fmt.Sprintf("%d h ago", int(d/time.Hour))
}

// plural writes n with the noun's form for it.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// pronoun is how a sentence refers back to n things.
func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// hiddenNote is the footer of a list that leaves n things out until the
// list command runs with --all.
func hiddenNote(n int, one, many, list string) string {
	return plural(n, one, many) + " hidden; " + list + " --all shows " + pronoun(n)
}

// unreadText counts unread messages for a block.
func unreadText(n int) string {
	if n > 0 {
		return plural(n, "message", "messages")
	}
	return "none"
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

// orNull is s, or null when it is empty.
func orNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// quote quotes a name for prose; cells of tables and blocks are unquoted.
func quote(name string) string { return textsafe.Quote(name) }

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// shellArg quotes s for a command the user types, only when it needs it.
func shellArg(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shortLen is how many characters of an ID human output shows.
const shortLen = 8

// idLen is the shortest length, from shortLen on, at which ids differ.
func idLen(ids ...string) int {
	for n := shortLen; ; n++ {
		seen := map[string]string{}
		clash := false
		for _, id := range ids {
			p := short(id, n)
			if o, ok := seen[p]; ok && o != id {
				clash = true
				break
			}
			seen[p] = id
		}
		if !clash {
			return n
		}
	}
}

// idLenOf is idLen of the IDs id gives for items.
func idLenOf[T any](items []T, id func(T) string) int {
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = id(it)
	}
	return idLen(ids...)
}

// shortID is id as human output shows it on its own.
func shortID(id string) string { return short(id, shortLen) }

// short cuts id to its first n characters.
func short(id string, n int) string {
	i := 0
	for j := range id {
		if i == n {
			return id[:j]
		}
		i++
	}
	return id
}

// cell is a cell of a table or a block. Its text may come from a peer or
// the relay: rendering escapes it.
type cell struct {
	text   string
	r      role
	styled bool
}

func txt(text string) cell               { return cell{text: text} }
func styledTxt(r role, text string) cell { return cell{text: text, r: r, styled: true} }

func (c cell) render(st styles) string {
	if c.styled {
		return st.style(c.r, escape(c.text))
	}
	return escape(c.text)
}

// column is a column of a table; right aligns it to the right.
type column struct {
	head  string
	right bool
}

// table is a list with a header row. Columns are 2 spaces apart and
// padded by display width; a column with no text in any row is left out.
type table struct {
	cols []column
	rows [][]cell
}

func newTable(cols ...column) *table { return &table{cols: cols} }

func (t *table) add(cells ...cell) { t.rows = append(t.rows, cells) }

func (t *table) render(st styles) string {
	keep := make([]bool, len(t.cols))
	width := make([]int, len(t.cols))
	for j, col := range t.cols {
		width[j] = lipgloss.Width(col.head)
	}
	for _, row := range t.rows {
		for j, c := range row {
			if c.text != "" {
				keep[j] = true
				width[j] = max(width[j], lipgloss.Width(escape(c.text)))
			}
		}
	}
	head := make([]cell, len(t.cols))
	for j, col := range t.cols {
		head[j] = styledTxt(roleHead, col.head)
	}
	var b strings.Builder
	for _, row := range append([][]cell{head}, t.rows...) {
		var parts []string
		for j, c := range row {
			if !keep[j] {
				continue
			}
			pad := strings.Repeat(" ", width[j]-lipgloss.Width(escape(c.text)))
			if t.cols[j].right {
				parts = append(parts, pad+c.render(st))
			} else {
				parts = append(parts, c.render(st)+pad)
			}
		}
		b.WriteString(strings.TrimRight(strings.Join(parts, "  "), " "))
		b.WriteString("\n")
	}
	return b.String()
}

// block shows one thing as aligned label and value lines. A row with an
// empty label continues the value above it.
type block struct {
	labels []string
	values []cell
}

func (b *block) add(label string, value cell) {
	b.labels = append(b.labels, label)
	b.values = append(b.values, value)
}

func (b *block) render(st styles) string {
	w := 0
	for _, l := range b.labels {
		w = max(w, lipgloss.Width(l))
	}
	var s strings.Builder
	for i, l := range b.labels {
		s.WriteString(l + strings.Repeat(" ", w-lipgloss.Width(l)) + "  " + b.values[i].render(st) + "\n")
	}
	return s.String()
}

// jsonTime is a time in JSON output: RFC 3339 in UTC, null when zero.
type jsonTime time.Time

func (t jsonTime) MarshalJSON() ([]byte, error) {
	tt := time.Time(t)
	if tt.IsZero() {
		return []byte("null"), nil
	}
	return []byte(`"` + tt.UTC().Format(time.RFC3339) + `"`), nil
}

// writeJSON writes v as one indented JSON document. The control and
// format characters escape handles are written as \u escapes, so the
// document is safe to print on a terminal.
func (c *CLI) writeJSON(v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := c.Out.Write(escapeJSON(buf.Bytes()))
	return err
}

// escapeJSON escapes the control and format characters in encoded JSON.
// The encoder already escapes those below U+0020 inside strings, so raw
// ones there are the document's own line breaks.
func escapeJSON(b []byte) []byte {
	var out bytes.Buffer
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		switch {
		case r >= 0x7f && unicode.In(r, unicode.Cc, unicode.Cf):
			if r > 0xffff {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
			} else {
				fmt.Fprintf(&out, `\u%04x`, r)
			}
		default:
			out.Write(b[:n])
		}
		b = b[n:]
	}
	return out.Bytes()
}
