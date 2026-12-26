package mcpserver

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

var opExpires = time.Date(2026, 12, 20, 10, 10, 0, 0, time.UTC)

func (f *fakeDaemon) PrepareOp(_ context.Context, r daemon.OpPrepare) (daemon.OpPrepared, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prepares = append(f.prepares, r)
	return daemon.OpPrepared{ID: "op-secret-id", Code: "L-K7Q2", ExpiresAt: opExpires, PermissionMode: "auto"}, f.prepareErr
}

func (f *fakeDaemon) DeclineOp(_ context.Context, id string, r daemon.OpDecline) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.declines = append(f.declines, opDecline{id, r})
	return f.declineErr
}

func (f *fakeDaemon) OpWaits(_ context.Context, session, id string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waitsAsked = append(f.waitsAsked, session+" "+id)
	return !f.over, f.waitsErr
}

type opDecline struct {
	id string
	r  daemon.OpDecline
}

func TestLinkChangePending(t *testing.T) {
	f := &fakeDaemon{unread: 1}
	cs := connect(t, f)
	var out opOut
	res := callTool(t, cs, "falar_link_change", map[string]any{"action": "invite", "label": "to beta"}, &out)
	if res.IsError {
		t.Fatalf("error %+v", res.Content)
	}
	want := opOut{Status: "pending", Code: "L-K7Q2", ExpiresAt: "2026-12-20T11:10:00+01:00",
		Text:   "Only the user confirms this, with falar confirm L-K7Q2 in a terminal of their own, outside any program an agent runs in, within 10 minutes.",
		Unread: 1, Notice: "You have 1 unread falar message. Read it with falar_read."}
	if out != want {
		t.Fatalf("out %+v", out)
	}
	if !reflect.DeepEqual(f.prepares, []daemon.OpPrepare{{Session: self.ID, Kind: daemon.OpLinkInvite, Params: daemon.OpParams{Label: "to beta"}}}) {
		t.Fatalf("prepared %+v", f.prepares)
	}
	if raw := resultText(t, res); strings.Contains(raw, "op-secret-id") {
		t.Fatalf("the result holds the operation's ID: %s", raw)
	}

	f.prepareErr = &daemonclient.Error{Status: 429, Text: "this session has 3 operations waiting for the user"}
	if res := callTool(t, cs, "falar_link_change", map[string]any{"action": "invite", "label": "x"}, nil); !res.IsError ||
		toolText(res) != "this session has 3 operations waiting for the user" {
		t.Fatalf("a refused prepare: %+v", res.Content)
	}
	f.prepareErr = daemonclient.ErrOldDaemon
	if res := callTool(t, cs, "falar_link_change", map[string]any{"action": "invite", "label": "x"}, nil); !res.IsError ||
		toolText(res) != "the running falar daemon is older than this tool; ask the user to run falar setup in a terminal, which restarts it" {
		t.Fatalf("an older daemon: %+v", res.Content)
	}
}

func TestLinkChangeActions(t *testing.T) {
	f := &fakeDaemon{}
	cs := connect(t, f)
	for _, c := range []struct {
		args map[string]any
		want daemon.OpPrepare
	}{
		{map[string]any{"action": "redeem", "label": "to alpha", "files_in": true, "wake": true},
			daemon.OpPrepare{Kind: daemon.OpLinkRedeem, Params: daemon.OpParams{Label: "to alpha", Files: new(true), Wake: new(true)}}},
		{map[string]any{"action": "accept", "link": "to beta"}, daemon.OpPrepare{Kind: daemon.OpLinkAccept, Params: daemon.OpParams{Link: "to beta"}}},
		{map[string]any{"action": "scope", "link": "to beta", "wake": true},
			daemon.OpPrepare{Kind: daemon.OpLinkScope, Params: daemon.OpParams{Link: "to beta", Wake: new(true)}}},
		{map[string]any{"action": "scope", "link": "to beta", "files_in": false},
			daemon.OpPrepare{Kind: daemon.OpLinkScope, Params: daemon.OpParams{Link: "to beta", Files: new(false)}}},
		{map[string]any{"action": "revoke", "link": "to beta", "files_in": false}, daemon.OpPrepare{Kind: daemon.OpLinkRevoke, Params: daemon.OpParams{Link: "to beta"}}},
	} {
		f.prepares = nil
		c.want.Session = self.ID
		if res := callTool(t, cs, "falar_link_change", c.args, nil); res.IsError || !reflect.DeepEqual(f.prepares, []daemon.OpPrepare{c.want}) {
			t.Errorf("%v: prepared %+v, %+v", c.args, f.prepares, res.Content)
		}
	}
	f.prepares = nil
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"action": "confirm", "link": "to beta"}, "action is one of invite, redeem, accept, scope and revoke"},
		{map[string]any{"action": "", "label": "x"}, "action is one of invite, redeem, accept, scope and revoke"},
		{map[string]any{"action": "invite", "label": "x", "link": "to beta"}, "invite takes only label"},
		{map[string]any{"action": "invite"}, "invite takes only label"},
		{map[string]any{"action": "invite", "label": "x", "files_in": true}, "invite takes only label"},
		{map[string]any{"action": "redeem", "link": "to beta"}, "redeem takes label, files_in and wake"},
		{map[string]any{"action": "accept", "link": "to beta", "wake": true}, "accept takes only link"},
		{map[string]any{"action": "accept"}, "accept takes only link"},
		{map[string]any{"action": "scope", "wake": true}, "scope takes link and at least one of files_in and wake"},
		{map[string]any{"action": "scope", "link": "to beta"}, "scope takes link and at least one of files_in and wake"},
		{map[string]any{"action": "revoke", "link": "to beta", "label": "x"}, "revoke takes only link"},
	} {
		if res := callTool(t, cs, "falar_link_change", c.args, nil); !res.IsError || !strings.HasPrefix(toolText(res), c.want) {
			t.Errorf("%v: %+v, want %q", c.args, res.Content, c.want)
		}
	}
	if len(f.prepares) != 0 {
		t.Fatalf("a refused call prepared %+v", f.prepares)
	}
}

// TestLinksWaitFor: a link that is not active yet says who has to act.
func TestLinksWaitFor(t *testing.T) {
	f, want := &fakeDaemon{}, []string{}
	for _, c := range []struct{ role, state, want string }{
		{daemon.LinkRoleInviter, daemon.LinkInvited, "the invite to be redeemed"},
		{daemon.LinkRoleInviter, daemon.LinkRedeemed, "your user to accept it"},
		{daemon.LinkRoleRedeemer, daemon.LinkRedeemed, "the other side to accept it"},
		{daemon.LinkRoleRedeemer, daemon.LinkRedeeming, ""},
		{daemon.LinkRoleInviter, daemon.LinkActive, ""},
		{daemon.LinkRoleRedeemer, daemon.LinkActive, ""},
		{daemon.LinkRoleInviter, daemon.LinkEnded, ""},
	} {
		f.links, want = append(f.links, daemon.LinkInfo{Label: "a", Role: c.role, State: c.state}), append(want, c.want)
	}
	var out linksOut
	callTool(t, connect(t, f), "falar_links", nil, &out)
	got := []string{}
	for _, l := range out.Links {
		got = append(got, l.WaitsFor)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("waits_for %q, want %q", got, want)
	}
}

func TestStatusLinkPending(t *testing.T) {
	const detail = `link "x" was redeemed: ask for the fingerprint, then run falar link accept "x" in a terminal`
	f := &fakeDaemon{
		links: []daemon.LinkInfo{{ID: "l1", Label: "to beta", Role: daemon.LinkRoleInviter, State: daemon.LinkRedeemed}},
		status: &daemon.Status{State: daemon.StateRunning, Connected: true, Warnings: []daemon.Warning{
			{Kind: "link_pending", Subject: "l1", Count: 1, LastAt: lastAt, Detail: detail},
			{Kind: "link_pending", Subject: "l2", Count: 1, LastAt: lastAt, Detail: detail},
		}},
	}
	cs := connect(t, f)
	var out statusOut
	callTool(t, cs, "falar_status", nil, &out)
	want := []string{`Link "to beta" was redeemed by the other side; ask the user whether to accept it. (once, 2026-11-21 13:00 +01:00)`}
	if !slices.Equal(out.Warnings, want) {
		t.Fatalf("warnings %q, want %q", out.Warnings, want)
	}
	if !slices.Equal(f.linkReqs, []daemon.LinksReq{{Session: self.ID}}) {
		t.Fatalf("requests %+v", f.linkReqs)
	}
	f.linksErr = daemonclient.ErrNoDaemon
	callTool(t, cs, "falar_status", nil, &out)
	if len(out.Warnings) != 0 {
		t.Fatalf("without the links: %q", out.Warnings)
	}
}

func TestInstructionsName(t *testing.T) {
	ins := connect(t, &fakeDaemon{}).InitializeResult().Instructions
	if strings.Contains(ins, "Links are created and changed only by your user, in a terminal") ||
		!strings.Contains(ins, "Only the user confirms, in a terminal of their own; do not try another way.") {
		t.Fatalf("instructions %q", ins)
	}
}
