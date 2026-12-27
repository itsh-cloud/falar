package mcpserver

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/devicekey"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var everyKind = []string{daemon.OpLinkInvite, daemon.OpLinkRedeem, daemon.OpLinkAccept, daemon.OpLinkScope, daemon.OpLinkRevoke,
	daemon.OpDeviceApprove, daemon.OpDeviceRevoke,
	daemon.OpProjectInvite, daemon.OpProjectRedeem, daemon.OpProjectAccept, daemon.OpProjectAdd, daemon.OpProjectScope, daemon.OpProjectEnd}

// view is an operation's view with what a test changes of it.
type view struct{ daemon.OpView }

func viewOf(t *testing.T, kind string) view {
	switch kind {
	case daemon.OpDeviceApprove, daemon.OpDeviceRevoke:
		return view{newDeviceHarness(t, multiRound, kind).admin.view}
	}
	return view{testView(kind)}
}

// set replaces the values of the fact label with values.
func (v view) set(label string, values ...string) view {
	v.Facts = slices.DeleteFunc(slices.Clone(v.Facts), func(f daemon.OpFact) bool { return f.Label == label })
	for _, value := range values {
		v.Facts = append(v.Facts, daemon.OpFact{Label: label, Value: value})
	}
	return v
}

func (v view) form(t *testing.T) *mcp.ElicitParams {
	t.Helper()
	r, ok := askRound(v.OpView)
	if !ok {
		t.Fatalf("%s: no form for %+v", v.Kind, v)
	}
	return r.params()
}

func TestDialogLines(t *testing.T) {
	id := testJoiner.String()
	const dir = "/home/anna/projects/shop"
	link := func(kind string) view {
		v := viewOf(t, kind)
		v.SessionDir, v.Proposed.Link = dir, "Ben"
		if v.HolderDir != "" {
			v.HolderDir = dir
		}
		return v
	}
	scope := func(filesNow, wakeNow string, files, wake bool) view {
		v := link(daemon.OpLinkScope).set(daemon.FactFilesNow, filesNow).set(daemon.FactWakeNow, wakeNow)
		v.Proposed.Files, v.Proposed.Wake = &files, &wake
		return v
	}
	held := link(daemon.OpLinkRevoke)
	held.HolderDir = "/srv/held"
	deep := link(daemon.OpLinkInvite)
	deep.SessionDir = "/home/anna/projects/clients/2026/december/shop-relaunch/live-dialogs/work"
	deepRedeem := link(daemon.OpLinkRedeem)
	deepRedeem.SessionDir = deep.SessionDir
	long := link(daemon.OpLinkAccept)
	long.HolderDir, long.Proposed.Link = deep.SessionDir, "Ben-from-the-warehouse-team-2026"
	revoke := viewOf(t, daemon.OpDeviceRevoke)
	for name, c := range map[string]struct {
		v    view
		want string
	}{
		"invite": {link(daemon.OpLinkInvite), "falar: create a link invite for this session\nSession: /home/anna/projects/shop (claude-code)\n" +
			"Whoever redeems it can message this session once you accept the link."},
		"invite, a deep directory": {deep, "falar: create a link invite for this session\nSession: …/projects/clients/2026/december/shop-relaunch/live-dialogs/work\n" +
			"Whoever redeems it can message this session once you accept the link."},
		"redeem": {link(daemon.OpLinkRedeem), "falar: redeem a link invite for /home/anna/projects/shop\nPaste only an invite a person you know gave you directly."},
		"redeem, a deep directory": {deepRedeem, "falar: redeem a link invite for …/december/shop-relaunch/live-dialogs/work\n" +
			"Paste only an invite a person you know gave you directly."},
		"accept": {link(daemon.OpLinkAccept), "falar: accept link \"Ben\" of /home/anna/projects/shop\nGet the fingerprint on a call, not in the channel the invite went through.\n" +
			"Choose No if the person you invited has none, or was told it was used."},
		"accept, a label of 32 columns": {long, "falar: accept link \"Ben-from-the-warehouse-team-2026\" of …/work\nGet the fingerprint on a call, not in the channel the invite went through.\n" +
			"Choose No if the person you invited has none, or was told it was used."},
		"scope, wake off": {scope("yes", "on", true, false), "falar: change link \"Ben\" of /home/anna/projects/shop\nFiles from the other side: on, stays on\nMessages wake the session: on, will be off"},
		"scope, wake on":  {scope("no", "off", false, true), "falar: change link \"Ben\" of /home/anna/projects/shop\nFiles from the other side: off, stays off\nMessages wake the session: off, will be on"},
		"revoke, 12 unread": {link(daemon.OpLinkRevoke).set(daemon.FactUnread, "12"), "falar: end link \"Ben\" of /home/anna/projects/shop\nThe other side will see that it ended.\n" +
			"12 unread messages over this link will be deleted."},
		"revoke, one unread": {link(daemon.OpLinkRevoke).set(daemon.FactUnread, "1"), "falar: end link \"Ben\" of /home/anna/projects/shop\nThe other side will see that it ended.\n" +
			"1 unread message over this link will be deleted."},
		"revoke, held elsewhere": {held.set(daemon.FactUnread, "0"), "falar: end link \"Ben\" of /srv/held\nThe other side will see that it ended."},
		"approve": {viewOf(t, daemon.OpDeviceApprove).set(daemon.FactWaiting, "1"), "falar: add device " + id + " to your account\n" +
			"Compare the ID with the line \"This device:\" on the new machine.\nChoose No unless you just ran falar login on a machine in front of you."},
		"approve, several wait": {viewOf(t, daemon.OpDeviceApprove).set(daemon.FactWaiting, "12"), "falar: add device " + id + " to your account\n" +
			"12 devices wait. Compare the ID with \"This device:\" on the new machine.\nChoose No unless you just ran falar login on a machine in front of you."},
		"device": {revoke, "falar: revoke device \"phone\"\nID: " + id + "\nIt can no longer use falar with this account."},
		"this device": {revoke.set(daemon.FactThisDevice, "yes"), "falar: revoke device \"phone\"\nID: " + id + "\n" +
			"This is the device you are on: falar stops working here."},
		"device with enrolled ones": {revoke.set(daemon.FactEnrolled, "a", "b"), "falar: revoke device \"phone\"\nID: " + id + "\n" +
			"2 devices it added with its keys stay active; falar confirm lists them."},
		"this device with an enrolled one": {revoke.set(daemon.FactThisDevice, "yes").set(daemon.FactEnrolled, "a"), "falar: revoke device \"phone\"\nID: " + id + " (this device)\n" +
			"1 device it added with its keys stays active; falar confirm lists it."},
	} {
		if got := c.v.form(t).Message; got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, c.want)
		}
	}
}

// TestDialogsFit: every form of every kind fits the lines, columns and rows
// the client shows, whatever its values, and never cuts what the user compares.
func TestDialogsFit(t *testing.T) {
	wide := strings.Repeat("\u7d42", 21)
	names := []string{"x", strings.Repeat("W", 64), "\ufe0f" + strings.Repeat("W", 61), wide, "e" + strings.Repeat("\u0301", 31), strings.Repeat("\u202e", 21), strings.Repeat("\U0001f1e9", 16), "a\nb\nc\nd", `\u{202e}` + strings.Repeat(`\u{`, 18)}
	dirs := []string{"/", "/w", "/" + strings.Repeat("d", 255), "/" + strings.Repeat("abcdefg/", 200), "/" + strings.Repeat(wide+"/", 9) + wide, "/w/" + strings.Repeat("\u2028\n", 60), "/w/" + strings.Repeat("\u0301", 90)}
	counts := []string{"0", "1", "2", "9999"}
	longID := devicekey.ID{0xff, 0xff, 0xff}.String()
	check := func(what string, p *mcp.ElicitParams, whole ...string) {
		t.Helper()
		lines := strings.Split(p.Message, "\n")
		if len(lines) > 3 {
			t.Errorf("%s: %d lines:\n%s", what, len(lines), p.Message)
		}
		for _, l := range lines {
			if w := lipgloss.Width(l); w > 74 {
				t.Errorf("%s: %d columns: %s", what, w, l)
			}
		}
		for _, s := range whole {
			if !strings.Contains(p.Message, s) {
				t.Errorf("%s: %q is not whole:\n%s", what, s, p.Message)
			}
		}
		fields, longest := formOf(t, p), 0
		rows := len(lines)
		for _, f := range fields.Properties {
			rows++
			if f.Description != "" {
				rows++
			}
		}
		if rows > 12 { // with 13 a window of 24 rows does not show the decision
			t.Errorf("%s: %d rows", what, rows)
		}
		for name, f := range fields.Properties {
			w := lipgloss.Width(f.Title)
			if slices.Contains(fields.Required, name) {
				w++ // its mark
			}
			longest = max(longest, w)
		}
		for name, f := range fields.Properties {
			titles := []string{f.Title}
			for _, c := range f.OneOf {
				titles = append(titles, c.Title)
			}
			for _, s := range titles {
				if w := lipgloss.Width(s); w > 48 {
					t.Errorf("%s, %s: a title of %d columns: %s", what, name, w, s)
				}
			}
			if w := lipgloss.Width(f.Description); w > 72-longest {
				t.Errorf("%s, %s: a description of %d columns: %s", what, name, w, f.Description)
			}
		}
	}
	for _, kind := range everyKind {
		for _, name := range names {
			for _, dir := range dirs {
				for i, n := range counts {
					v := viewOf(t, kind)
					v.SessionName, v.SessionDir, v.Proposed.Label = name, dir, name
					v.Harness = cmp.Or(map[int]string{1: name}[i], v.Harness)
					if v.HolderDir != "" {
						v.HolderName, v.HolderDir, v.Proposed.Link = name, dir, name
					}
					var whole []string
					switch kind {
					case daemon.OpLinkRevoke:
						v = v.set(daemon.FactUnread, n)
					case daemon.OpDeviceApprove, daemon.OpDeviceRevoke:
						v = v.set(daemon.FactDeviceID, longID).set(daemon.FactWaiting, n)
						whole = []string{longID}
					}
					if daemon.IsProjectOp(kind) {
						v.OpView = projectViewWith(v.OpView, name, dir)
						if kind == daemon.OpProjectEnd {
							v = v.set(daemon.FactUnread, n)
							if i%2 == 1 {
								v = v.set(daemon.FactJoining, "waits")
							}
						}
						if len(v.Folders) > 0 && i%2 == 1 {
							v.Folders = append(v.Folders, daemon.ProjectFolder{Choice: daemon.ProjectOneFolder, Folder: dir + "/" + name})
						}
						if kind == daemon.OpProjectAdd && i > 1 {
							v = v.set(daemon.FactProject)
							whole = []string{testLinkID}
						}
					}
					if kind == daemon.OpDeviceRevoke {
						v.Chosen[0].Value = name
						v = v.set(daemon.FactThisDevice, []string{"no", "yes"}[i%2]).set(daemon.FactEnrolled, slices.Repeat([]string{"x"}, []int{0, 1, 120, 0}[i])...)
					}
					check(fmt.Sprintf("%s, name %q, directory %.20q, %s", kind, name, dir, n), v.form(t), whole...)
				}
			}
			second := codeRound(daemon.Approving{SAS: testSAS, JoinerName: name + strings.Repeat("y", 500), JoinerID: testJoiner})
			check("the code form", second.params(), testSAS+"\n", testJoiner.String())
		}
	}
	r, _ := outcomeRound(testView(daemon.OpLinkRedeem), testResult(daemon.OpLinkRedeem))
	check("the fingerprint form", r.params(), testPrint)
}

func TestCuts(t *testing.T) {
	for _, c := range []struct {
		got, want string
	}{
		{cutEnd("abcdef", 6), "abcdef"},
		{cutEnd("abcdefg", 6), "abcde…"},
		{cutEnd(`abc\u{202e}`, 10), `abc…`},
		{cutEnd(`\u{202e}abc`, 9), `\u{202e}…`},
		{cutEnd("\u7d42\u7d42\u7d42", 5), "\u7d42\u7d42…"},
		{cutEnd("ae\u0301\u0301bc", 3), "ae\u0301\u0301…"},
		{dirIn("/home/anna/live-dialogs/work", 28), "/home/anna/live-dialogs/work"},
		{dirIn("/home/anna/live-dialogs/work", 23), "…/live-dialogs/work"},
		{dirIn("/home/anna/live-dialogs/work", 12), "…/work"},
		{dirIn("/home/abcdefghij", 6), "…fghij"},
		{dirIn(`/home/a\u{a}bc`, 6), "…bc"},
		{nameAndDir(40, "Ben", " of ", "/home/anna/projects/shop"), `"Ben" of /home/anna/projects/shop`},
		{nameAndDir(40, strings.Repeat("n", 40), " of ", "/w"), `"` + strings.Repeat("n", 31) + `…" of /w`},
		{nameAndDir(46, strings.Repeat("n", 32), " of ", "/home/anna/projects/shop"), `"` + strings.Repeat("n", 32) + `" of …/shop`},
		{nameAndDir(46, strings.Repeat("n", 33), " of ", "/home/anna/projects/shop"), `"` + strings.Repeat("n", 31) + `…" of …/shop`},
		{nameAndDir(46, strings.Repeat("n", 64), " of ", "/home/anna/relaunch-spring"), `"` + strings.Repeat("n", 31) + `…" of …-spring`},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

// TestScopeSetsWhatTheFormSays: what runs is what the two lines say.
func TestScopeSetsWhatTheFormSays(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for _, now := range []bool{false, true} {
			for _, files := range []bool{false, true} {
				for i, wake := range []bool{false, true, false, true} {
					kind := []string{daemon.OpLinkScope, daemon.OpProjectScope}[i/2]
					h := newDialogHarness(t, version, kind).answer(accept(map[string]any{"answer1": "yes", "files1": !files, "wake1": !wake}))
					v := view{h.admin.view}.set(daemon.FactFilesNow, map[bool]string{true: "yes", false: "no"}[now]).set(daemon.FactWakeNow, map[bool]string{true: "on", false: "off"}[now])
					v.Proposed.Files, v.Proposed.Wake = &files, &wake
					h.admin.view = v.OpView
					if out, res := h.change(); res.IsError || out.Status != opDone {
						t.Fatalf("out %+v, %+v", out, res.Content)
					}
					if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{{Digest: testDigest, Dialog: true, Files: files, Wake: wake}}) {
						t.Errorf("confirmed %+v", h.admin.confirms)
					}
					lines := strings.Split(h.asked[0].Message, "\n")
					for i, next := range []bool{files, wake} {
						if want := map[bool]string{true: "on", false: "off"}[next]; !strings.HasSuffix(lines[i+1], " "+want) {
							t.Errorf("line %q, want %s", lines[i+1], want)
						}
					}
				}
			}
		}
	})
}

// A view without a fact its form states gets no form.
func TestFormNeedsItsFacts(t *testing.T) {
	for kind, labels := range map[string][]string{
		daemon.OpLinkScope: {daemon.FactFilesNow, daemon.FactWakeNow}, daemon.OpLinkRevoke: {daemon.FactUnread},
		daemon.OpProjectScope: {daemon.FactProject, daemon.FactFilesNow, daemon.FactWakeNow}, daemon.OpProjectEnd: {daemon.FactProject, daemon.FactUnread},
		daemon.OpProjectAccept: {daemon.FactProject},
		daemon.OpDeviceApprove: {daemon.FactDeviceID, daemon.FactWaiting}, daemon.OpDeviceRevoke: {daemon.FactDeviceID, daemon.FactThisDevice},
	} {
		for _, label := range labels {
			if _, ok := askRound(viewOf(t, kind).set(label).OpView); ok {
				t.Errorf("%s: a form without %q", kind, label)
			}
		}
	}
}
