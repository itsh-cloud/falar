package cli

import (
	"context"
	"errors"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

// linkStep is a request to one link's admin route.
type linkStep struct {
	step, link string
	body       any
}

func (f *fakeAdmin) record(r any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.linkReqs = append(f.linkReqs, r)
}

func (f *fakeAdmin) LinkSessions(context.Context) ([]daemon.LinkSession, error) {
	return f.sessions, nil
}

func (f *fakeAdmin) Links(context.Context, daemon.LinksReq) ([]daemon.LinkInfo, error) {
	return f.links, nil
}

func (f *fakeAdmin) LinkFingerprint(_ context.Context, link string) (daemon.LinkFingerprint, error) {
	fp, ok := f.fingerprints[link]
	if f.fingerprintErr != nil {
		return daemon.LinkFingerprint{}, f.fingerprintErr
	}
	if f.terminalErr != nil || !ok {
		return daemon.LinkFingerprint{}, errors.New("refused")
	}
	return daemon.LinkFingerprint{Fingerprint: fp}, nil
}

func (f *fakeAdmin) LinkInvite(_ context.Context, r daemon.LinkInviteReq) (daemon.LinkInvite, error) {
	f.record(r)
	return f.invite, nil
}
func (f *fakeAdmin) LinkRedeem(_ context.Context, r daemon.LinkRedeemReq) (daemon.LinkInfo, error) {
	f.record(r)
	return f.linkInfo, nil
}
func (f *fakeAdmin) LinkAccept(_ context.Context, link string, r daemon.LinkAcceptReq) (daemon.LinkInfo, error) {
	f.record(linkStep{daemon.LinkStepAccept, link, r})
	return f.linkInfo, f.acceptErr
}
func (f *fakeAdmin) LinkScope(_ context.Context, link string, s daemon.LinkScope) (daemon.LinkInfo, error) {
	f.record(linkStep{daemon.LinkStepScope, link, s})
	return f.linkInfo, nil
}
func (f *fakeAdmin) LinkRevoke(_ context.Context, link string) (daemon.LinkInfo, error) {
	f.record(linkStep{daemon.LinkStepRevoke, link, nil})
	return f.linkInfo, nil
}

const (
	linkID = "0123456789abcdef0123456789abcdef"
	linkFP = "ABCDE-FGHJK-MNPQR-STVWX"
)

// readOut is how the redeemer's terminal shows the fingerprint.
const readOut = "Fingerprint: " + linkFP + "\n" +
	"Read this fingerprint out to the person who sent you the invite, over a second channel such as a call; " +
	"do not send it in the channel the invite came through.\n"

var linkExpires = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

// linkHarness has one live session, dev/proj with ID s1, and one link
// waiting for acceptance.
func linkHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{
		st: daemon.Status{State: daemon.StateRunning, Version: Version, Sessions: []daemon.LocalSessionInfo{{ID: "s1", Name: "dev/proj"}}},
	}
	h.admin.links = []daemon.LinkInfo{{ID: linkID, Label: "acme", Session: "dev/proj", Holder: "s1", Role: daemon.LinkRoleInviter,
		State: daemon.LinkRedeemed, ExpiresAt: linkExpires}}
	h.admin.sessions = []daemon.LinkSession{{ID: "s1", Name: "dev/proj", Dir: "/w/clients/proj"}}
	return h
}

func TestLinkNeedsTerminal(t *testing.T) {
	for _, args := range [][]string{
		{"invite", "s1"}, {"redeem", "s1"}, {"accept", "acme"}, {"scope", "acme", "--wake", "on"}, {"revoke", "acme"},
	} {
		h := linkHarness(t)
		h.noTerm = true
		code, out := h.run(nil, append([]string{"link"}, args...)...)
		if code != 1 || !strings.Contains(out, daemon.TextRefused) {
			t.Fatalf("%v: exit %d:\n%s", args, code, out)
		}
		if h.daemon.calls != 0 || h.admin.terminalChecks != 0 || len(h.admin.linkReqs) != 0 {
			t.Fatalf("%v: %d daemon calls, link requests %+v", args, h.daemon.calls, h.admin.linkReqs)
		}
	}
}

func TestLinkInvite(t *testing.T) {
	h := linkHarness(t)
	h.admin.invite = daemon.LinkInvite{ID: linkID, Invite: "FALAR-INVITE-STRING", ExpiresAt: linkExpires}
	h.term.answer("acme", "y")
	code, out := h.run(nil, "link", "invite", "s1")
	if code != 0 || out != "" {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	want := "Label for this link, shown to your agents: " +
		"Create a one-time invite for session dev/proj in /w/clients/proj? [y/N] " +
		"Invite for link \"acme\", valid until 2026-12-04 10:00. Send it to the other person; it works once:\n" +
		"\nFALAR-INVITE-STRING\n\n" +
		"Run falar link accept acme once they have redeemed it.\n"
	if got := h.term.output(); got != want {
		t.Fatalf("terminal:\n%q\nwant\n%q", got, want)
	}
	if !reflect.DeepEqual(h.admin.linkReqs, []any{daemon.LinkInviteReq{Session: "s1", Dir: "/w/clients/proj", Label: "acme"}}) {
		t.Fatalf("requests %+v", h.admin.linkReqs)
	}

	// The default answer is no, and a no reaches nothing.
	h = linkHarness(t)
	h.term.answer("acme", "")
	if code, out := h.run(nil, "link", "invite", "dev/proj"); code != 1 || len(h.admin.linkReqs) != 0 {
		t.Fatalf("a no: exit %d, requests %+v:\n%s", code, h.admin.linkReqs, out)
	}
	h = linkHarness(t)
	if code, out := h.run(nil, "link", "invite", "dev/other"); code != 1 || !strings.Contains(out, "no live session") || h.term.output() != "" {
		t.Fatalf("an unknown session: exit %d:\n%s", code, out)
	}
}

func TestLinkRedeem(t *testing.T) {
	h := linkHarness(t)
	h.admin.linkInfo = daemon.LinkInfo{ID: linkID, Label: "globex", Fingerprint: linkFP, State: daemon.LinkRedeemed, Wake: true}
	h.term.answer(" FALAR-INVITE-STRING ", "globex", "y", "y", "y")
	code, out := h.run(nil, "link", "redeem", "dev/proj")
	if code != 0 || out != "" {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	want := "Paste the invite: " +
		"Label for this link, shown to your agents: " +
		"Accept files over this link? [y/N] " +
		"Let messages over this link wake an idle session? [y/N] " +
		"Link session dev/proj in /w/clients/proj with the session that sent this invite? [y/N] " +
		"Link \"globex\" (01234567) is redeemed; files in no, wake on.\n" +
		"The link is active once the other side accepts it.\n" + readOut
	if got := h.term.output(); got != want {
		t.Fatalf("terminal:\n%q\nwant\n%q", got, want)
	}
	wantReq := daemon.LinkRedeemReq{Session: "s1", Dir: "/w/clients/proj", Invite: "FALAR-INVITE-STRING", Label: "globex", Files: true, Wake: true}
	if !reflect.DeepEqual(h.admin.linkReqs, []any{wantReq}) {
		t.Fatalf("requests %+v", h.admin.linkReqs)
	}

	// Every prompt defaults to no: files and the wake are off, and the link
	// is not made.
	h = linkHarness(t)
	h.term.answer("FALAR-INVITE-STRING", "globex", "", "", "y")
	if code, out := h.run(nil, "link", "redeem", "s1"); code != 0 || h.admin.linkReqs[0].(daemon.LinkRedeemReq).Wake ||
		h.admin.linkReqs[0].(daemon.LinkRedeemReq).Files {
		t.Fatalf("default wake: exit %d, requests %+v:\n%s", code, h.admin.linkReqs, out)
	}
	h = linkHarness(t)
	h.term.answer("FALAR-INVITE-STRING", "globex", "y", "y", "")
	if code, _ := h.run(nil, "link", "redeem", "s1"); code != 1 || len(h.admin.linkReqs) != 0 {
		t.Fatalf("default no: exit %d, requests %+v", code, h.admin.linkReqs)
	}
}

func TestLinkAcceptTypesFingerprint(t *testing.T) {
	h := linkHarness(t)
	h.admin.linkInfo = daemon.LinkInfo{ID: linkID, Label: "acme", Session: "dev/proj", State: daemon.LinkActive}
	h.term.answer(" "+strings.ToLower(strings.ReplaceAll(linkFP, "-", " ")), "", "y", "y")
	code, out := h.run(nil, "link", "accept", "acme")
	if code != 0 || out != "" {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	want := "Link \"acme\", session dev/proj\n" +
		"Ask the person you sent the invite to for the fingerprint their terminal showed when they redeemed it, " +
		"over a second channel such as a call, not the one the invite went through. If they have none, " +
		"or were told the invite was already used, do not accept: someone else redeemed it.\n" +
		"Type the fingerprint they read out: " +
		"Accept files over this link? [y/N] " +
		"Let messages over this link wake an idle session? [y/N] " +
		"Accept the link? [y/N] "
	if got := h.term.output(); !strings.HasPrefix(got, want) {
		t.Fatalf("terminal:\n%q\nwant it to start with\n%q", got, want)
	}
	wantReq := linkStep{daemon.LinkStepAccept, linkID, daemon.LinkAcceptReq{Fingerprint: linkFP, Wake: true}}
	if !reflect.DeepEqual(h.admin.linkReqs, []any{wantReq}) {
		t.Fatalf("requests %+v", h.admin.linkReqs)
	}

	h = linkHarness(t)
	h.term.answer(linkFP, "y", "y", "n")
	if code, _ := h.run(nil, "link", "accept", linkID); code != 1 || len(h.admin.linkReqs) != 0 {
		t.Fatalf("a no: exit %d, requests %+v", code, h.admin.linkReqs)
	}

	// A link that is not waiting for this side's acceptance asks nothing.
	for _, edit := range []func(*daemon.LinkInfo){
		func(l *daemon.LinkInfo) { l.State = daemon.LinkInvited },
		func(l *daemon.LinkInfo) { l.Role = daemon.LinkRoleRedeemer },
	} {
		h = linkHarness(t)
		edit(&h.admin.links[0])
		if code, out := h.run(nil, "link", "accept", "acme"); code != 1 || !strings.Contains(out, `link "acme" is not waiting to be accepted`) ||
			h.term.output() != "" {
			t.Fatalf("%+v: exit %d:\n%s", h.admin.links[0], code, out)
		}
	}
}

func TestLinkAcceptBadFingerprintSendsNothing(t *testing.T) {
	for _, typed := range []string{"ABCDE", "", "y", linkFP + "-Z"} {
		h := linkHarness(t)
		h.term.answer(typed, "y", "y", "y")
		code, out := h.run(nil, "link", "accept", "acme")
		if code != 1 || len(h.admin.linkReqs) != 0 || strings.Contains(h.term.output(), "[y/N]") ||
			!strings.Contains(out, "that is not a fingerprint: it has 20 letters and digits, in 4 groups of 5; nothing was changed") {
			t.Fatalf("%q: exit %d, requests %+v:\n%s\nterminal:\n%s", typed, code, h.admin.linkReqs, out, h.term.output())
		}
	}
}

func TestLinkAcceptMismatchShowsInterception(t *testing.T) {
	const text = "the fingerprint you typed is not this link's: someone other than the person you sent the invite to may hold the invite; do not accept the link"
	h := linkHarness(t)
	h.admin.acceptErr = &daemonclient.Error{Status: http.StatusConflict, Text: text}
	h.term.answer(linkFP, "", "", "y")
	if code, out := h.run(nil, "link", "accept", "acme"); code != 1 || out != "falar: "+text+"\n" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestLinkShowFingerprint(t *testing.T) {
	setup := func() *harness {
		h := linkHarness(t)
		h.admin.links[0].Role = daemon.LinkRoleRedeemer
		h.admin.fingerprints = map[string]string{linkID: linkFP}
		return h
	}
	const hidden = "\nFingerprint  shown only to you: run falar link show in a terminal of your own\n"
	h := setup()
	code, out := h.run(nil, "link", "show", "acme")
	if code != 0 || h.term.output() != readOut || strings.Contains(out, linkFP) ||
		!strings.Contains(out, "\nFingerprint  shown above, on your terminal only\n") {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}

	h = setup()
	h.noTerm = true
	if code, out := h.run(nil, "link", "show", "acme"); code != 0 || !strings.Contains(out, hidden) {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}
	h = setup()
	h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
	if code, out := h.run(nil, "link", "show", "acme"); code != 0 || !strings.Contains(out, hidden) || h.term.output() != "" {
		t.Fatalf("refused: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	for what, fail := range map[string]func(*fakeAdmin, error){
		"the terminal check": func(a *fakeAdmin, err error) { a.terminalErr = err },
		"the fingerprint":    func(a *fakeAdmin, err error) { a.fingerprintErr = err },
	} {
		h = setup()
		fail(h.admin, &daemonclient.Error{Status: http.StatusServiceUnavailable, Text: daemon.StateNotSetUp})
		if code, out := h.run(nil, "link", "show", "acme"); code != 0 || !strings.Contains(out, "\nFingerprint  not shown: "+daemon.StateNotSetUp+"\n") || h.term.output() != "" {
			t.Fatalf("%s fails: exit %d:\n%s\nterminal:\n%s", what, code, out, h.term.output())
		}
	}
	h = setup()
	if code, out := h.run(nil, "link", "show", "acme", "--json"); code != 0 || !strings.Contains(out, `"fingerprint": null`) || h.term.output() != "" {
		t.Fatalf("json: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}

	// The inviter's side has none to show.
	h = linkHarness(t)
	h.admin.fingerprints = map[string]string{linkID: linkFP}
	if code, out := h.run(nil, "link", "show", "acme"); code != 0 || strings.Contains(out, linkFP) || h.term.output() != "" ||
		!strings.Contains(out, "\nFingerprint  shown on the other side's terminal; ask for it over a second channel such as a call\n") {
		t.Fatalf("inviter: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	h.admin.links[0].State = daemon.LinkInvited
	if _, out := h.run(nil, "link", "show", "acme"); !strings.Contains(out, "\nFingerprint  none yet; the other side's terminal shows it when they redeem the invite\n") {
		t.Fatalf("invited:\n%s", out)
	}
}

func TestLinkShowInvite(t *testing.T) {
	const invite = "FALAR-INVITE-STRING"
	setup := func() *harness {
		h := linkHarness(t)
		h.admin.links[0].State = daemon.LinkInvited
		h.admin.invites = map[string]daemon.LinkInvite{linkID: {ID: linkID, Invite: invite, ExpiresAt: linkExpires}}
		return h
	}
	h := setup()
	code, out := h.run(nil, "link", "show", "acme")
	want := "Invite for link \"acme\", valid until 2026-12-04 10:00. Send it to the other person; it works once:\n\n" + invite + "\n\n"
	if code != 0 || h.term.output() != want || strings.Contains(out, invite) || !strings.Contains(out, "\nInvite       shown above, on your terminal only\n") {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	const hidden = "\nInvite       shown only to you: run falar link show in a terminal of your own\n"
	h = setup()
	h.noTerm = true
	if code, out := h.run(nil, "link", "show", "acme"); code != 0 || !strings.Contains(out, hidden) || strings.Contains(out, invite) {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}
	h = setup()
	h.admin.terminalErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
	if code, out := h.run(nil, "link", "show", "acme"); code != 0 || !strings.Contains(out, hidden) || h.term.output() != "" {
		t.Fatalf("refused: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	h = setup()
	if code, out := h.run(nil, "link", "show", "acme", "--json"); code != 0 || strings.Contains(strings.ToLower(out), "invite\"") || h.term.output() != "" {
		t.Fatalf("json: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	// The redeemer's side and a redeemed link have none.
	h = setup()
	h.admin.links[0].State = daemon.LinkRedeemed
	if _, out := h.run(nil, "link", "show", "acme"); strings.Contains(out, "\nInvite") || h.term.output() != "" {
		t.Fatalf("redeemed:\n%s\nterminal:\n%s", out, h.term.output())
	}
}

func TestLinkScopeRevoke(t *testing.T) {
	h := linkHarness(t)
	h.admin.links[0].State = daemon.LinkActive
	h.term.answer("y")
	if code, out := h.run(nil, "link", "scope", "acme", "--wake", "on"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.term.output(); !strings.HasPrefix(got, "Change link \"acme\": wake on? [y/N] ") {
		t.Fatalf("terminal:\n%s", got)
	}
	h.term.answer("y")
	if code, out := h.run(nil, "link", "revoke", linkID); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.term.output(); !strings.HasPrefix(got, "End link \"acme\"? The other side will see that it ended. [y/N] ") {
		t.Fatalf("terminal:\n%s", got)
	}
	want := []any{
		linkStep{daemon.LinkStepScope, linkID, daemon.LinkScope{Wake: true}},
		linkStep{daemon.LinkStepRevoke, linkID, nil},
	}
	if !reflect.DeepEqual(h.admin.linkReqs, want) {
		t.Fatalf("requests %+v", h.admin.linkReqs)
	}

	// --files changes the files scope and keeps the wake, and the other way
	// round.
	h = linkHarness(t)
	h.admin.links[0].Wake = true
	h.term.answer("y")
	if code, out := h.run(nil, "link", "scope", "acme", "--files", "on"); code != 0 || !strings.HasPrefix(h.term.output(), "Change link \"acme\": files on? [y/N] ") {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	h.admin.links[0].FilesIn = true
	h.term.answer("y")
	if code, out := h.run(nil, "link", "scope", "acme", "--wake", "off", "--files", "off"); code != 0 ||
		!strings.HasPrefix(h.term.output(), "Change link \"acme\": files off, wake off? [y/N] ") {
		t.Fatalf("exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	want = []any{
		linkStep{daemon.LinkStepScope, linkID, daemon.LinkScope{Files: true, Wake: true}},
		linkStep{daemon.LinkStepScope, linkID, daemon.LinkScope{}},
	}
	if !reflect.DeepEqual(h.admin.linkReqs, want) {
		t.Fatalf("requests %+v", h.admin.linkReqs)
	}

	// IDs match as given, so a label that is another link's ID in upper
	// case names its own link only.
	h = linkHarness(t)
	h.admin.links = append(h.admin.links, daemon.LinkInfo{ID: "ffffffffffffffffffffffffffffffff", Label: strings.ToUpper(linkID)})
	h.term.answer("y")
	if code, out := h.run(nil, "link", "revoke", strings.ToUpper(linkID)); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.admin.linkReqs; len(got) != 1 || got[0].(linkStep).link != "ffffffffffffffffffffffffffffffff" {
		t.Fatalf("requests %+v", got)
	}
	h = linkHarness(t)
	if code, out := h.run(nil, "link", "revoke", "ffffffffffffffffffffffffffffffff"); code != 1 || !strings.Contains(out, "no link") {
		t.Fatalf("an unknown ID: exit %d:\n%s", code, out)
	}

	h = linkHarness(t)
	h.term.answer("")
	if code, _ := h.run(nil, "link", "revoke", "acme"); code != 1 || len(h.admin.linkReqs) != 0 {
		t.Fatalf("a no: exit %d, requests %+v", code, h.admin.linkReqs)
	}
	for _, args := range [][]string{{"scope", "acme"}, {"scope", "acme", "--wake"}, {"scope", "acme", "--wake", "yes"},
		{"scope", "acme", "--wake", "on", "--wake", "off"}, {"scope", "acme", "--files", "on", "--files", "on"}, {"scope", "acme", "--files"}, {"revoke"}, {"accept", "a", "b"}} {
		if code, _ := linkHarness(t).run(nil, append([]string{"link"}, args...)...); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

func TestLinkRevokeDropsUnread(t *testing.T) {
	h := linkHarness(t)
	h.admin.links[0].State, h.admin.links[0].Unread = daemon.LinkActive, 3
	h.term.answer("y")
	if code, out := h.run(nil, "link", "revoke", "acme"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.term.output(); !strings.HasPrefix(got, "This link has 3 unread messages; ending it deletes them.\nEnd link \"acme\"? ") ||
		!strings.HasSuffix(got, "Link \"acme\" (01234567) ended.\n") {
		t.Fatalf("terminal:\n%s", got)
	}
}

func TestLinkList(t *testing.T) {
	h := newHarness(t, nil)
	h.admin.links = fixtureLinks()
	for name, args := range map[string][]string{
		"link": {"link"}, "link-all": {"link", "list", "--all"}, "link-show": {"link", "show", "acme"},
		"link-show-ended": {"link", "show", "ffff"}, "link-show-active": {"link", "show", "bridge"},
	} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
	if _, again, _ := h.runSplit(nil, "link", "list"); again != mustRead(t, "testdata/link.golden") {
		t.Fatalf("link list:\n%s", again)
	}

	h.env["CLICOLOR_FORCE"] = "1"
	code, out, errOut := h.runSplit(nil, "link", "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("json: exit %d, %s", code, errOut)
	}
	checkJSON(t, out)
	checkGolden(t, "link.json", out)
	code, out, _ = h.runSplit(nil, "link", "show", "initech", "--json")
	if code != 0 || !strings.Contains(out, `"fingerprint": null`) || !strings.Contains(out, `"expires_at": "2026-12-21T09:30:00Z"`) {
		t.Fatalf("show json: exit %d:\n%s", code, out)
	}
	checkJSON(t, out)

	delete(h.env, "CLICOLOR_FORCE")
	h.admin.links = h.admin.links[2:3]
	if _, out, _ := h.runSplit(nil, "link"); out != "No links that have not ended.\n1 ended link hidden; falar link list --all shows it\n" {
		t.Fatalf("only ended links:\n%s", out)
	}
	h.admin.links = nil
	if code, out := h.run(nil, "link"); code != 0 || out != "No links.\n" {
		t.Fatalf("no links: exit %d:\n%s", code, out)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestLinkByPrefix: a link step takes a unique ID prefix, and refuses a
// label that is also another link's ID prefix.
func TestLinkByPrefix(t *testing.T) {
	h := linkHarness(t)
	h.admin.links[0].State = daemon.LinkActive
	h.term.answer("y")
	if code, out := h.run(nil, "link", "revoke", "0123"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.admin.linkReqs; len(got) != 1 || got[0].(linkStep).link != linkID {
		t.Fatalf("requests %+v", got)
	}

	h = linkHarness(t)
	h.admin.links = append(h.admin.links, daemon.LinkInfo{ID: "abcd0000000000000000000000000000", Label: "0123", State: daemon.LinkActive})
	code, out := h.run(nil, "link", "revoke", "0123")
	if code != 1 || len(h.admin.linkReqs) != 0 ||
		!strings.Contains(out, `"0123" is the label of link abcd0000 and an ID prefix of link 01234567; give the full ID`) {
		t.Fatalf("label and prefix: exit %d, requests %+v:\n%s", code, h.admin.linkReqs, out)
	}
	h = linkHarness(t)
	h.admin.links = append(h.admin.links, daemon.LinkInfo{ID: "0123456799999999999999999999999f", Label: "other"})
	code, out = h.run(nil, "link", "revoke", "01234567")
	if code != 1 || !strings.Contains(out, "\"01234567\" matches 2 links:\n  012345678  acme\n  012345679  other\nGive more of the ID.\n") {
		t.Fatalf("ambiguous prefix: exit %d:\n%s", code, out)
	}
}

// TestLinkCommandsDropTypeahead: what was typed before a question answers
// none.
func TestLinkCommandsDropTypeahead(t *testing.T) {
	for name, c := range map[string]struct {
		args  []string
		ahead []string
	}{
		"invite": {[]string{"invite", "s1"}, []string{"acme", "y"}},
		"scope":  {[]string{"scope", "acme", "--files", "on"}, []string{"y"}},
		"revoke": {[]string{"revoke", "acme"}, []string{"y"}},
	} {
		h := linkHarness(t)
		h.admin.links[0].State = daemon.LinkActive
		h.term.typeahead = c.ahead
		if code, _ := h.run(nil, append([]string{"link"}, c.args...)...); code != 1 || len(h.admin.linkReqs) != 0 {
			t.Errorf("link %s: a y typed ahead confirmed: exit %d, requests %+v", name, code, h.admin.linkReqs)
		}
	}
}
