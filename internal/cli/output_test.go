package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTableAligned(t *testing.T) {
	tb := newTable(column{head: "NAME"}, column{head: "N", right: true}, column{head: "EMPTY"}, column{head: "NOTE"})
	tb.add(txt("日本"), txt("7"), txt(""), txt(""))
	tb.add(txt("abcde"), txt("12"), txt(""), styledTxt(roleWarn, "late"))
	want := "NAME    N  NOTE\n" +
		"日本    7\n" +
		"abcde  12  late\n"
	if got := tb.render(styles{}); got != want {
		t.Fatalf("table:\n%q\nwant\n%q", got, want)
	}
	if got := unstyled(tb.render(styles{on: true})); got != want {
		t.Fatalf("styled table reads:\n%q\nwant\n%q", got, want)
	}
}

func TestTableEscapes(t *testing.T) {
	tb := newTable(column{head: "A"}, column{head: "B"})
	tb.add(txt(hostile), styledTxt(roleBad, hostile))
	tb.add(txt("x"), txt("y"))
	plain := tb.render(styles{})
	checkNoRawControls(t, "plain", plain)
	if strings.Count(plain, escape(hostile)) != 2 {
		t.Fatalf("not escaped:\n%q", plain)
	}
	lines := strings.Split(plain, "\n")
	if w := len(escape(hostile)); !strings.HasPrefix(lines[2], "x"+strings.Repeat(" ", w+1)+"y") {
		t.Fatalf("not aligned:\n%s", plain)
	}
	styled := tb.render(styles{on: true})
	checkNoRawControls(t, "styled", styled)
	if unstyled(styled) != plain {
		t.Fatalf("styled table reads:\n%q\nplain\n%q", unstyled(styled), plain)
	}
}

func TestBlockAligned(t *testing.T) {
	var b block
	b.add("State", styledTxt(roleOK, "running"))
	b.add("Fingerprint", txt(hostile))
	b.add("", txt("more"))
	want := "State        running\n" +
		"Fingerprint  " + escape(hostile) + "\n" +
		"             more\n"
	if got := b.render(styles{}); got != want {
		t.Fatalf("block:\n%q\nwant\n%q", got, want)
	}
	styled := b.render(styles{on: true})
	checkNoRawControls(t, "styled", styled)
	if unstyled(styled) != want {
		t.Fatalf("styled block reads:\n%q", unstyled(styled))
	}
}

func TestWhen(t *testing.T) {
	c := &CLI{Now: func() time.Time { return testNow }, Location: time.UTC}
	for d, want := range map[time.Duration]string{
		-2 * time.Minute:                "2026-12-20 22:42",
		-30 * time.Second:               "just now",
		0:                               "just now",
		59 * time.Second:                "just now",
		time.Minute:                     "1 min ago",
		59*time.Minute + 59*time.Second: "59 min ago",
		time.Hour:                       "1 h ago",
		23*time.Hour + 59*time.Minute:   "23 h ago",
		24 * time.Hour:                  "2026-12-19 22:40",
	} {
		if got := c.when(testNow.Add(-d)); got != want {
			t.Errorf("%v ago: %q, want %q", d, got, want)
		}
	}
	berlin := time.FixedZone("CET", 3600)
	c.Location = berlin
	if got := c.stamp(testNow); got != "2026-12-20 23:40" {
		t.Errorf("stamp in CET: %q", got)
	}
}

func TestPluralShellArgIDs(t *testing.T) {
	if plural(1, "rotation", "rotations") != "1 rotation" || plural(0, "rotation", "rotations") != "0 rotations" {
		t.Error("plural")
	}
	for in, want := range map[string]string{"acme": "acme", "dev/proj-2": "dev/proj-2", "two words": "'two words'", "it's": `'it'\''s'`, "": "''"} {
		if got := shellArg(in); got != want {
			t.Errorf("shellArg(%q) = %q, want %q", in, got, want)
		}
	}
	if n := idLen("0123456789", "0123456799", "abc"); n != 9 {
		t.Errorf("idLen of IDs that differ at 9: %d", n)
	}
	if n := idLen("01234567aa", "01234568aa", "01234567aa"); n != 8 {
		t.Errorf("idLen of distinct prefixes: %d", n)
	}
	if short("abc", 8) != "abc" || short("日本語", 2) != "日本" {
		t.Error("short")
	}
}

func TestWriteJSONEscapes(t *testing.T) {
	type doc struct {
		Text string   `json:"text"`
		At   jsonTime `json:"at"`
		None jsonTime `json:"none"`
	}
	in := "a\u0085b\U000E0001c\u202ed\x1b<&>\u00e9"
	var out strings.Builder
	c := &CLI{Out: &out}
	at := time.Date(2026, 12, 20, 23, 40, 5, 0, time.FixedZone("CET", 3600))
	if err := c.writeJSON(doc{Text: in, At: jsonTime(at)}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	checkNoRawControls(t, "json", got)
	for _, part := range []string{`\u0085`, `\udb40\udc01`, `\u202e`, `\u001b`, "<&>", "\u00e9", `"at": "2026-12-20T22:40:05Z"`, `"none": null`} {
		if !strings.Contains(got, part) {
			t.Errorf("json lacks %q:\n%s", part, got)
		}
	}
	var back struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(got), &back); err != nil || back.Text != in {
		t.Fatalf("round trip %q, %v", back.Text, err)
	}
}
