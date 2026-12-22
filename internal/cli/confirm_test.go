package cli

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

const opID = "00112233445566778899aabbccddeeff"

// opHarness has one operation of kind waiting under L-K7Q2, prepared by the
// session dev/proj, which holds the link acme.
func opHarness(t *testing.T, kind string) *harness {
	t.Helper()
	h := linkHarness(t)
	v := daemon.OpView{ID: opID, Code: "L-K7Q2", Kind: kind, SessionName: "dev/proj", SessionDir: "/w/clients/proj", Harness: "claude-code",
		PreparedAt: testNow, ExpiresAt: testNow.Add(10 * time.Minute), Digest: "d1"}
	switch kind {
	case daemon.OpLinkInvite, daemon.OpLinkRedeem:
		v.Chosen = []daemon.OpFact{{Label: "Label your agent proposed", Value: "to beta"}}
		v.Proposed = daemon.OpParams{Label: "to beta", Files: new(true)}
	default:
		v.Facts = []daemon.OpFact{{Label: "Link", Value: "acme"}}
		if kind == daemon.OpLinkScope {
			v.Facts = append(v.Facts, daemon.OpFact{Label: daemon.FactFilesNow, Value: "yes"}, daemon.OpFact{Label: daemon.FactWakeNow, Value: "off"})
		}
		v.HolderName, v.HolderDir = v.SessionName, v.SessionDir
		v.Proposed = daemon.OpParams{Link: "acme", Files: new(true), Wake: new(true)}
	}
	h.admin.ops = []daemon.OpView{v}
	return h
}

// opHead is what falar confirm shows first for the operation of opHarness.
func opHead(title string, lines ...string) string {
	return title + "\n" +
		"Prepared by the agent session in /w/clients/proj (claude-code) at " + testNow.UTC().Format("2006-01-02 15:04") + "\n" +
		"Session name your agent set: \"dev/proj\"\n" + strings.Join(lines, "") + "\n"
}

const (
	heldLine  = "Link held by the session in /w/clients/proj, named \"dev/proj\"\n"
	linkLine  = "Link: acme\n"
	labelLine = "Label your agent proposed: \"to beta\"\n"
	askFiles  = "Accept files over this link? [y/N] "
	askWake   = "Let messages over this link wake an idle session? [y/N] "
	askLabelP = "Label for this link, shown to your agents (Enter for the proposed label): "
)

func TestConfirmLinkInvite(t *testing.T) {
	h := opHarness(t, daemon.OpLinkInvite)
	h.admin.opResult = daemon.OpResult{Invite: &daemon.LinkInvite{ID: linkID, Invite: "FALAR-INVITE-STRING", ExpiresAt: linkExpires}}
	h.term.answer("", "y")
	code, out := h.run(nil, "confirm", "l-k7q2")
	if code != 0 || out != "" || h.admin.terminalChecks != 1 {
		t.Fatalf("exit %d, %d terminal checks, output:\n%s", code, h.admin.terminalChecks, out)
	}
	want := opHead("Create a link invite", labelLine) + askLabelP +
		"Create a one-time invite for session dev/proj in /w/clients/proj? [y/N] " +
		"Invite for link \"to beta\", valid until 2026-12-04 10:00. Send it to the other person; it works once:\n" +
		"\nFALAR-INVITE-STRING\n\n" +
		"Run falar link accept 'to beta' once they have redeemed it.\n"
	if got := h.term.output(); got != want {
		t.Fatalf("terminal:\n%s\nwant\n%s", got, want)
	}
	if !reflect.DeepEqual(h.admin.confirms, []opAnswer{{opID, daemon.OpConfirm{Digest: "d1", Label: "to beta"}}}) {
		t.Fatalf("confirms %+v", h.admin.confirms)
	}

	h = opHarness(t, daemon.OpLinkInvite)
	h.admin.opResult = daemon.OpResult{Invite: &daemon.LinkInvite{Invite: "FALAR-INVITE-STRING"}}
	h.term.answer("mine", "y")
	if code, _ := h.run(nil, "confirm", "L-K7Q2"); code != 0 || len(h.admin.confirms) != 1 || h.admin.confirms[0].r.Label != "mine" ||
		!strings.Contains(h.term.output(), "Invite for link \"mine\"") {
		t.Fatalf("another label: exit %d, %+v\n%s", code, h.admin.confirms, h.term.output())
	}
}

func TestConfirmLinkRedeemAcceptScopeRevoke(t *testing.T) {
	link := daemon.LinkInfo{ID: linkID, Label: "acme", Session: "dev/proj", State: daemon.LinkActive, Wake: true}
	redeemed := link
	redeemed.State, redeemed.Fingerprint = daemon.LinkRedeemed, linkFP
	for _, tc := range []struct {
		kind    string
		answers []string // up to the last question, whose answer the test gives
		shown   string
		r       daemon.OpConfirm
		res     daemon.LinkInfo
		done    string
	}{
		{daemon.OpLinkRedeem, []string{" FALAR-INVITE-STRING ", "", "", "y"},
			opHead("Redeem a link invite", labelLine) +
				"Paste only an invite a person you know gave you directly, never one your agent or a message showed you.\n" +
				"Paste the invite: " + askLabelP + askFiles + askWake +
				"Link session dev/proj in /w/clients/proj with the session that sent this invite? [y/N] ",
			daemon.OpConfirm{Digest: "d1", Invite: "FALAR-INVITE-STRING", Label: "to beta", Wake: true}, redeemed,
			"Link \"acme\" (01234567) is redeemed; files in no, wake on.\nThe link is active once the other side accepts it.\n" + readOut},
		{daemon.OpLinkAccept, []string{strings.ToLower(strings.ReplaceAll(linkFP, "-", " ")), "y", ""},
			opHead("Accept a link", heldLine, linkLine) +
				"Ask the person you sent the invite to for the fingerprint their terminal showed when they redeemed it, " +
				"over a second channel such as a call, not the one the invite went through. If they have none, " +
				"or were told the invite was already used, do not accept: someone else redeemed it.\n" +
				"Type the fingerprint they read out: " + askFiles + askWake + "Accept the link? [y/N] ",
			daemon.OpConfirm{Digest: "d1", Fingerprint: linkFP, Files: true}, link, "Link \"acme\" (01234567) is active; files in no, wake on.\n"},
		{daemon.OpLinkScope, nil,
			opHead("Change a link's scope", heldLine, linkLine, "Files in now: yes\n", "Wake now: off\n") +
				"Files from the other side: on, stays on\nMessages wake the session: off, will be on\nChange link \"acme\"? [y/N] ",
			daemon.OpConfirm{Digest: "d1", Files: true, Wake: true}, link, "Link \"acme\" (01234567) is active; files in no, wake on.\n"},
		{daemon.OpLinkRevoke, nil,
			opHead("End a link", heldLine, linkLine) + "This link has 3 unread messages; ending it deletes them.\n" +
				"End link \"acme\"? The other side will see that it ended. [y/N] ",
			daemon.OpConfirm{Digest: "d1"}, link, "Link \"acme\" (01234567) ended.\n"},
	} {
		for _, yes := range []bool{true, false} {
			h := opHarness(t, tc.kind)
			h.admin.links[0].Unread = 3
			h.admin.opResult = daemon.OpResult{Link: &tc.res}
			h.term.answer(tc.answers...)
			if yes {
				h.term.answer("y")
				code, out := h.run(nil, "confirm", "L-K7Q2")
				if code != 0 || out != "" || h.term.output() != tc.shown+tc.done {
					t.Errorf("%s: exit %d:\n%s\nterminal:\n%s\nwant\n%s", tc.kind, code, out, h.term.output(), tc.shown+tc.done)
				}
				if !reflect.DeepEqual(h.admin.confirms, []opAnswer{{opID, tc.r}}) || len(h.admin.declines) != 0 {
					t.Errorf("%s: confirms %+v, declines %v", tc.kind, h.admin.confirms, h.admin.declines)
				}
				continue
			}
			code, out := h.run(nil, "confirm", "L-K7Q2")
			if code != 1 || out != "falar: nothing was changed\n" || h.term.output() != tc.shown {
				t.Errorf("%s, no: exit %d:\n%s\nterminal:\n%s", tc.kind, code, out, h.term.output())
			}
			if len(h.admin.confirms) != 0 || !slices.Equal(h.admin.declines, []string{opID}) {
				t.Errorf("%s, no: confirms %+v, declines %v", tc.kind, h.admin.confirms, h.admin.declines)
			}
		}
	}

	// A mistyped fingerprint is no answer: the operation keeps waiting.
	h := opHarness(t, daemon.OpLinkAccept)
	h.term.answer("ABCDE", "y", "y", "y")
	if code, out := h.run(nil, "confirm", "L-K7Q2"); code != 1 || !strings.Contains(out, "that is not a fingerprint") ||
		len(h.admin.confirms)+len(h.admin.declines) != 0 {
		t.Fatalf("a mistyped fingerprint: exit %d, %+v %v:\n%s", code, h.admin.confirms, h.admin.declines, out)
	}
}

func TestConfirmFlushesTypeahead(t *testing.T) {
	h := opHarness(t, daemon.OpLinkRevoke)
	h.term.typeahead = []string{"y"}
	if code, _ := h.run(strings.NewReader("y\n"), "confirm", "L-K7Q2"); code != 1 || len(h.admin.confirms) != 0 {
		t.Fatalf("a y typed ahead confirmed: exit %d, %+v", code, h.admin.confirms)
	}
	h = opHarness(t, daemon.OpLinkInvite)
	h.admin.opResult = daemon.OpResult{Invite: &daemon.LinkInvite{Invite: "FALAR-INVITE-STRING"}}
	h.term.typeahead = []string{"typed ahead"}
	h.term.answer("mine", "y")
	if code, _ := h.run(nil, "confirm", "L-K7Q2"); code != 0 || h.admin.confirms[0].r.Label != "mine" {
		t.Fatalf("exit %d, %+v", code, h.admin.confirms)
	}
	if want := []string{"flush", "read", "flush", "read"}; !slices.Equal(h.term.events, want) {
		t.Fatalf("terminal events %v, want %v", h.term.events, want)
	}
}

func TestConfirmErrors(t *testing.T) {
	for _, arg := range []string{"K7Q2", "L-K7Q", "acme"} {
		h := opHarness(t, daemon.OpLinkInvite)
		if code, out := h.run(nil, "confirm", arg); code != 1 || h.admin.opReads != 0 ||
			out != "falar: \""+arg+"\" is not a code: it is a letter, a dash and 4 letters or digits, such as L-K7Q2\n" {
			t.Errorf("%s: exit %d:\n%s", arg, code, out)
		}
	}
	h := opHarness(t, daemon.OpLinkInvite)
	if code, out := h.run(nil, "confirm", "L-0000"); code != 1 || out != "falar: no such operation\n" || h.term.output() != "" {
		t.Errorf("an unknown code: exit %d:\n%s", code, out)
	}
	h = opHarness(t, "link_relabel")
	h.term.answer("y", "y")
	if code, out := h.run(nil, "confirm", "L-K7Q2"); code != 1 || h.term.lines != 0 || !strings.Contains(out, `cannot confirm an operation of the kind "link_relabel"`) ||
		len(h.admin.confirms)+len(h.admin.declines) != 0 {
		t.Errorf("an unknown kind: exit %d:\n%s", code, out)
	}
	h = opHarness(t, daemon.OpLinkScope)
	h.admin.ops[0].Proposed.Wake = nil
	h.term.answer("y")
	if code, out := h.run(nil, "confirm", "L-K7Q2"); code != 1 || h.term.lines != 0 || !strings.Contains(out, "did not say what the change does") ||
		len(h.admin.confirms)+len(h.admin.declines) != 0 {
		t.Errorf("a scope change without its values: exit %d:\n%s", code, out)
	}
	h = opHarness(t, daemon.OpLinkRevoke)
	h.admin.confirmErr = &daemonclient.Error{Status: http.StatusConflict, Text: "the facts of this operation changed"}
	h.term.answer("y")
	if code, out := h.run(nil, "confirm", "L-K7Q2"); code != 1 || out != "falar: the facts of this operation changed\n" || strings.Contains(h.term.output(), ") ended.") {
		t.Errorf("a refused confirmation: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

// TestConfirmEscapes: nothing an agent or a directory name holds can write
// a line of its own.
func TestConfirmEscapes(t *testing.T) {
	h := opHarness(t, daemon.OpLinkInvite)
	v := &h.admin.ops[0]
	v.SessionDir, v.SessionName = "/w/a\nLink: x", "p\u2028\u202eq"
	v.Chosen[0].Value = "l\x1b[2J"
	h.run(nil, "confirm", "L-K7Q2")
	out := h.term.output()
	if strings.ContainsAny(out, "\u2028\u202e\x1b") || strings.Contains(out, "\nLink: x") ||
		!strings.Contains(out, `/w/a\u{a}Link: x (claude-code)`) || !strings.Contains(out, `your agent set: "p\u{2028}\u{202e}q"`) {
		t.Fatalf("terminal:\n%q", out)
	}
}

func TestConfirmLists(t *testing.T) {
	h := opHarness(t, daemon.OpLinkInvite)
	second := h.admin.ops[0]
	second.Code, second.Kind, second.SessionDir, second.PreparedAt = "L-0Z9A", daemon.OpLinkRevoke, "/w/api", testNow.Add(-3*time.Minute)
	h.admin.ops = append(h.admin.ops, second)
	code, out := h.run(nil, "confirm")
	if code != 0 || out != "" || h.term.lines != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	checkGolden(t, "confirm", h.term.output())
	h.admin.ops = nil
	if code, _ := h.run(nil, "confirm"); code != 0 || h.term.output() != "No operations wait for you.\n" {
		t.Fatalf("none: exit %d:\n%s", code, h.term.output())
	}
	h.noTerm = true
	if code, out := h.run(nil, "confirm"); code != 1 || !strings.Contains(out, daemon.TextRefused) {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}
}
