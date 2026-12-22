package mcpserver

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/xlink"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	testOp     = "op-secret-id"
	testLinkID = "0123456789abcdef0123456789abcdef"
	testDigest = "digest-of-the-view"
)

var (
	testInvite = xlink.Invite{Link: xlink.ID{1}, Sign: ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey), Secret: xlink.Secret{2}}.String()
	testPrint  = xlink.Fingerprint(xlink.ID{1}, make([]byte, 32), make([]byte, 32), xlink.Secret{2})
)

// linkKinds are the arguments that prepare an operation of each kind.
var linkKinds = map[string]map[string]any{
	daemon.OpLinkInvite: {"action": "invite", "label": "to beta"},
	daemon.OpLinkRedeem: {"action": "redeem", "label": "to beta", "files_in": true},
	daemon.OpLinkAccept: {"action": "accept", "link": "to beta"},
	daemon.OpLinkScope:  {"action": "scope", "link": "to beta", "wake": true},
	daemon.OpLinkRevoke: {"action": "revoke", "link": "to beta"},
}

// testView is the daemon's view of an operation of kind.
func testView(kind string) daemon.OpView {
	v := daemon.OpView{ID: testOp, Code: "L-K7Q2", Kind: kind, SessionName: "alpha/w", SessionDir: "/w/proj", Harness: api.HarnessClaudeCode,
		PreparedAt: opExpires.Add(-10 * time.Minute), ExpiresAt: opExpires, Digest: testDigest}
	switch kind {
	case daemon.OpLinkInvite, daemon.OpLinkRedeem:
		v.Chosen = []daemon.OpFact{{Label: "Label your agent proposed", Value: "to beta"}}
		v.Proposed.Label = "to beta"
	default:
		v.HolderName, v.HolderDir = v.SessionName, v.SessionDir
		v.Facts = []daemon.OpFact{{Label: "Link", Value: "to beta"}}
		v.Proposed.Link = "to beta"
	}
	switch kind {
	case daemon.OpLinkRedeem:
		v.Facts = append(v.Facts, daemon.OpFact{Label: "Files in your agent proposed", Value: "yes"})
	case daemon.OpLinkRevoke:
		v.Facts = append(v.Facts, daemon.OpFact{Label: "Unread messages ending it deletes", Value: "3"})
	}
	return v
}

// testResult is the daemon's answer to a confirmation of kind.
func testResult(kind string) daemon.OpResult {
	l := &daemon.LinkInfo{ID: testLinkID, Label: "to beta", State: daemon.LinkActive, Wake: true}
	switch kind {
	case daemon.OpLinkInvite:
		return daemon.OpResult{Invite: &daemon.LinkInvite{ID: testLinkID, Invite: testInvite, ExpiresAt: opExpires.Add(24 * time.Hour)}}
	case daemon.OpLinkRedeem:
		l.State, l.Fingerprint = daemon.LinkRedeemed, testPrint
	case daemon.OpLinkRevoke:
		l.State = daemon.LinkEnded
	}
	return daemon.OpResult{Link: l}
}

// fakeAdmin answers the admin socket's part for the operation testOp.
type fakeAdmin struct {
	mu                  sync.Mutex
	view                daemon.OpView
	viewErr             error
	result              daemon.OpResult
	confirmErr          error
	views               int
	confirms            []daemon.OpConfirm
	viewErrAfterConfirm error
	ctxErr              error // of the last confirmation's context
}

func (a *fakeAdmin) OpView(_ context.Context, ref string) (daemon.OpView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.views++
	if ref != testOp {
		return daemon.OpView{}, fmt.Errorf("view of %q", ref)
	}
	return a.view, a.viewErr
}

func (a *fakeAdmin) ConfirmOp(ctx context.Context, id string, r daemon.OpConfirm) (daemon.OpResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id != testOp {
		return daemon.OpResult{}, fmt.Errorf("confirmation of %q", id)
	}
	a.confirms, a.ctxErr = append(a.confirms, r), ctx.Err()
	if a.viewErrAfterConfirm != nil {
		a.viewErr = a.viewErrAfterConfirm
	}
	return a.result, a.confirmErr
}

// dialogHarness is a client of Claude Code's on a verified surface, whose
// person answers the forms from answers in turn.
type dialogHarness struct {
	t       *testing.T
	f       *fakeDaemon
	admin   *fakeAdmin
	tools   *tools
	surface surface
	cs      *mcp.ClientSession

	mu      sync.Mutex
	now     time.Time
	answers []func() (*mcp.ElicitResult, error)
	asked   []*mcp.ElicitParams
	states  []string
}

func newDialogHarness(t *testing.T, version, kind string) *dialogHarness {
	t.Helper()
	h := &dialogHarness{t: t, f: &fakeDaemon{}, admin: &fakeAdmin{view: testView(kind), result: testResult(kind)}, surface: baseSurface(),
		now: opExpires.Add(-9 * time.Minute)}
	h.tools = h.newTools()
	h.cs = h.connect(h.tools, version, false)
	return h
}

func (h *dialogHarness) newTools() *tools {
	return &tools{c: h.f, self: self, dialogs: newDialogs(h.clock), harnessFacts: func() surface { return h.surface },
		admin: func() (opsAdmin, error) { return h.admin, nil }}
}

func (h *dialogHarness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *dialogHarness) setClock(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = now
}

// connect joins a client to a server of tl. With manual the client leaves
// the forms of the newer protocol to the test.
func (h *dialogHarness) connect(tl *tools, version string, manual bool) *mcp.ClientSession {
	h.t.Helper()
	srv := newServer(tl)
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if r, ok := res.(*mcp.CallToolResult); ok && r != nil && r.RequestState != "" {
				h.mu.Lock()
				h.states = append(h.states, r.RequestState)
				h.mu.Unlock()
			}
			return res, err
		}
	})
	st, ct := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(context.Background(), st, nil); err != nil {
		h.t.Fatal(err)
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "claude-code", Version: claudeCodeMin}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			h.mu.Lock()
			h.asked = append(h.asked, r.Params)
			if len(h.answers) == 0 {
				h.mu.Unlock()
				h.t.Error("an unexpected dialog")
				return nil, errors.New("no answer")
			}
			next := h.answers[0]
			h.answers = h.answers[1:]
			h.mu.Unlock()
			return next()
		},
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: manual},
	})
	cs, err := c.Connect(context.Background(), ct, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func accept(content map[string]any) *mcp.ElicitResult {
	return &mcp.ElicitResult{Action: "accept", Content: content}
}

func (h *dialogHarness) answer(rs ...*mcp.ElicitResult) *dialogHarness {
	for _, r := range rs {
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { return r, nil })
	}
	return h
}

// toolCall is the call that prepares an operation of kind.
func toolCall(kind string) (tool string, args map[string]any) {
	switch kind {
	case daemon.OpDeviceApprove:
		return toolDeviceChange, map[string]any{"action": "approve"}
	case daemon.OpDeviceRevoke:
		return toolDeviceChange, map[string]any{"action": "revoke", "device": testJoiner.String()}
	case daemon.OpWithdraw:
		return toolWithdraw, nil
	}
	return toolLinkChange, linkKinds[kind]
}

// change calls the tool for the operation of the harness's kind.
func (h *dialogHarness) change() (opOut, *mcp.CallToolResult) {
	h.t.Helper()
	var out opOut
	tool, args := toolCall(h.admin.view.Kind)
	res := callTool(h.t, h.cs, tool, args, &out)
	return out, res
}

// yes is the answer that runs an operation of kind.
func yes(kind string) *mcp.ElicitResult {
	c := map[string]any{"confirm1": true}
	switch kind {
	case daemon.OpLinkRedeem:
		c["invite1"] = testInvite
	case daemon.OpLinkAccept:
		c["fingerprint1"] = testPrint
	}
	return accept(c)
}

var pendingWithCode = pendingOut(daemon.OpPrepared{Code: "L-K7Q2", ExpiresAt: opExpires})

// oldRound is a protocol version on which the server sends its question
// itself.
const oldRound = "2025-11-25"

func eachGeneration(t *testing.T, f func(t *testing.T, version string)) {
	for _, v := range []string{oldRound, multiRound} {
		t.Run(v, func(t *testing.T) { f(t, v) })
	}
}

// form is a form's schema as a client sees it.
type form struct {
	Properties map[string]struct {
		Type, Title, Description string
		Default                  any
	}
	Required []string
}

func formOf(t *testing.T, p *mcp.ElicitParams) form {
	t.Helper()
	b, err := json.Marshal(p.RequestedSchema)
	if err != nil {
		t.Fatal(err)
	}
	var f form
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRoundParamsEscaped(t *testing.T) {
	const bad = "a\nb\u2028c\u202ed\u0301\u0301\u0301\u0301\u0301"
	for kind := range linkKinds {
		v := testView(kind)
		v.SessionDir, v.SessionName, v.HolderName, v.Harness, v.Proposed.Label = "/w/"+bad, bad, bad, bad, bad
		for i := range v.Facts {
			v.Facts[i].Value = bad
		}
		for i := range v.Chosen {
			v.Chosen[i].Value = bad
		}
		if v.HolderDir != "" {
			v.HolderDir = bad
		}
		res := testResult(kind)
		if res.Invite != nil {
			res.Invite.Invite = bad
		} else {
			res.Link.Fingerprint = bad
		}
		first, _ := askRound(v)
		rounds := []round{first}
		if second, ok := outcomeRound(v, res, bad); ok {
			rounds = append(rounds, second)
		}
		for _, r := range rounds {
			p := r.params()
			texts := []string{p.Message}
			for _, f := range formOf(t, p).Properties {
				texts = append(texts, f.Title, f.Description, fmt.Sprint(f.Default))
				if strings.Contains(f.Title+f.Description, `\u{a}`) {
					t.Errorf("%s: a field is described in an agent's words: %+v", r.Key, f)
				}
			}
			for _, s := range texts {
				if strings.Contains(s, "a\nb") || strings.ContainsAny(s, "\u2028\u202e") || strings.Contains(s, "\u0301\u0301\u0301") {
					t.Errorf("%s: raw characters in %q", r.Key, s)
				}
			}
			if !strings.Contains(p.Message, `\u{a}`) {
				t.Errorf("%s: the message lacks the escaped values: %q", r.Key, p.Message)
			}
		}
		if len(v.Chosen) > 0 && !strings.Contains(first.Message, "\nLabel your agent proposed: \"a\\u{a}b") {
			t.Errorf("%s: the proposal is not quoted: %q", kind, first.Message)
		}
	}
}

// fieldNames are the keys of r's form in the order a client gets them.
func fieldNames(r round) string {
	var names []string
	raw := string(r.params().RequestedSchema.(json.RawMessage))
	for _, m := range regexp.MustCompile(`"([^"]+)":\{"d`).FindAllStringSubmatch(raw, -1) {
		names = append(names, m[1])
	}
	return strings.Join(names, " ")
}

// A client may show the model the keys of a form it rejects.
func TestFormKeysAreFixedWords(t *testing.T) {
	want := map[string][]string{
		daemon.OpLinkInvite: {"label1 confirm1 stop1", "copied2"},
		daemon.OpLinkRedeem: {"invite1 label1 files1 wake1 confirm1 stop1", "noted2"},
		daemon.OpLinkAccept: {"fingerprint1 files1 wake1 confirm1 stop1"},
		daemon.OpLinkScope:  {"files1 wake1 confirm1 stop1"},
		daemon.OpLinkRevoke: {"confirm1 stop1"},
	}
	for kind := range linkKinds {
		v := testView(kind)
		v.SessionName, v.SessionDir, v.Proposed.Label, v.Proposed.Link = "secret9", "/secret9", "secret9", "secret9"
		first, _ := askRound(v)
		got := []string{fieldNames(first)}
		if first.Key != kind+".1" {
			t.Errorf("%s: key %q", kind, first.Key)
		}
		if second, ok := outcomeRound(v, testResult(kind), "secret9"); ok {
			got = append(got, fieldNames(second))
			if second.Key != kind+".2" {
				t.Errorf("%s: key %q", kind, second.Key)
			}
		}
		if !slices.Equal(got, want[kind]) {
			t.Errorf("%s: keys %q, want %q", kind, got, want[kind])
		}
	}
	if _, ok := askRound(daemon.OpView{Kind: "unknown"}); ok {
		t.Error("a kind without a form has one")
	}
}

func TestHeaderOrder(t *testing.T) {
	v := testView(daemon.OpLinkRevoke)
	v.HolderDir, v.HolderName = "/w/held", "alpha/held"
	const want = `falar: End a link
This request comes from the MCP server "plugin:falar:falar". falar never asks for an invite, a fingerprint or a code in the chat.
Prepared by the agent session in /w/proj (claude-code) at %s
Session name your agent set: "alpha/w"
Link held by the session in /w/held, named "alpha/held"
Link: to beta
Unread messages ending it deletes: 3
`
	if got, want := header(v), fmt.Sprintf(want, v.PreparedAt.Local().Format("15:04:05")); got != want {
		t.Errorf("header:\n%s\nwant:\n%s", got, want)
	}
	if got := header(testView(daemon.OpLinkInvite)); strings.Contains(got, "Link held by") || !strings.HasSuffix(got, "\nLabel your agent proposed: \"to beta\"\n") {
		t.Errorf("header of an invite:\n%s", got)
	}
}

func TestReadAnswer(t *testing.T) {
	r, _ := askRound(testView(daemon.OpLinkInvite))
	for name, c := range map[string]struct {
		res  *mcp.ElicitResult
		want answer
		err  bool
	}{
		"yes":                {accept(map[string]any{"confirm1": true}), answer{Run: true}, false},
		"no":                 {accept(map[string]any{"confirm1": false}), answer{}, false},
		"yes and stop":       {accept(map[string]any{"confirm1": true, "stop1": true}), answer{Stop: true}, false},
		"decline":            {&mcp.ElicitResult{Action: "decline"}, answer{}, false},
		"decline with yes":   {&mcp.ElicitResult{Action: "decline", Content: map[string]any{"confirm1": true}}, answer{}, false},
		"cancel":             {&mcp.ElicitResult{Action: "cancel"}, answer{Cancel: true}, false},
		"unknown action":     {&mcp.ElicitResult{Action: "x", Content: map[string]any{"confirm1": true}}, answer{}, true},
		"unknown field":      {accept(map[string]any{"confirm1": true, "x": "y"}), answer{Run: true}, false},
		"confirm as text":    {accept(map[string]any{"confirm1": "true"}), answer{}, true},
		"stop as text":       {accept(map[string]any{"confirm1": true, "stop1": "true"}), answer{}, true},
		"label as a number":  {accept(map[string]any{"confirm1": true, "label1": 1}), answer{}, true},
		"no confirm":         {accept(map[string]any{"label1": "x"}), answer{}, true},
		"another step's yes": {accept(map[string]any{"confirm2": true}), answer{}, true},
		"no content":         {accept(nil), answer{}, true},
		"no answer":          {nil, answer{}, true},
	} {
		got, err := readAnswer(mcp.InputResponseMap{r.Key: c.res}, r)
		if (err != nil) != c.err || got.Run != c.want.Run || got.Stop != c.want.Stop || got.Cancel != c.want.Cancel {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if _, ok := got.Values["x"]; ok {
			t.Errorf("%s: kept a field the form does not have", name)
		}
	}
	if _, err := readAnswer(mcp.InputResponseMap{daemon.OpLinkInvite + ".2": accept(map[string]any{"confirm1": true})}, r); err == nil {
		t.Error("read an answer under another key")
	}
}

func TestAskBothGenerations(t *testing.T) {
	var messages, schemas []string
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRevoke).answer(yes(daemon.OpLinkRevoke))
		out, res := h.change()
		if res.IsError || out.Status != opDone || len(h.admin.confirms) != 1 || len(h.asked) != 1 {
			t.Fatalf("out %+v, confirmed %+v, asked %d", out, h.admin.confirms, len(h.asked))
		}
		if returned := len(h.states) > 0; returned != (version == multiRound) {
			t.Errorf("states sent %q", h.states)
		}
		b, _ := json.Marshal(h.asked[0].RequestedSchema)
		messages, schemas = append(messages, h.asked[0].Message), append(schemas, string(b))
	})
	if len(messages) != 2 || messages[0] != messages[1] || schemas[0] != schemas[1] {
		t.Errorf("the generations show different forms:\n%q\n%q", messages, schemas)
	}
}

func TestInviteDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for _, last := range []*mcp.ElicitResult{accept(map[string]any{"copied2": true}), accept(map[string]any{"copied2": false}), accept(nil), {Action: "decline"}, {Action: "cancel"}} {
			h := newDialogHarness(t, version, daemon.OpLinkInvite).answer(accept(map[string]any{"label1": " to gamma ", "confirm1": true}), last)
			out, res := h.change()
			want := opOut{Status: "done", Link: "to gamma", State: "invited", ExpiresAt: "2026-12-21T10:10:00Z"}
			if last.Content["copied2"] != true {
				want.Text = `If the user did not see the invite, falar link show "to gamma" shows it in a terminal.`
			}
			if res.IsError || out != want {
				t.Fatalf("out %+v, want %+v", out, want)
			}
			if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{{Digest: testDigest, Dialog: true, Label: "to gamma"}}) || len(h.f.declines) != 0 {
				t.Fatalf("confirmed %+v, declined %+v", h.admin.confirms, h.f.declines)
			}
			if f := formOf(t, h.asked[0]); f.Properties["label1"].Default != "to beta" || f.Properties["confirm1"].Default != false ||
				!slices.Equal(f.Required, []string{"confirm1"}) || strings.Contains(h.asked[0].Message, testInvite) {
				t.Errorf("first form %+v", f)
			}
			if m := h.asked[1].Message; !strings.HasPrefix(m, "falar: Create a link invite\nThis request comes from") ||
				!strings.Contains(m, "\nInvite for link \"to gamma\", valid until ") || !strings.Contains(m, "it works once:\n\n"+testInvite+"\n\n") {
				t.Errorf("second form %q", m)
			}
		}
	})
}

func TestRedeemDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRedeem).answer(
			accept(map[string]any{"invite1": testInvite, "wake1": true, "confirm1": true}), accept(map[string]any{"noted2": true}))
		out, res := h.change()
		if want := (opOut{Status: "done", Link: "to beta", State: "redeemed"}); res.IsError || out != want {
			t.Fatalf("out %+v", out)
		}
		if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{{Digest: testDigest, Dialog: true, Label: "to beta", Invite: testInvite, Wake: true}}) {
			t.Fatalf("confirmed %+v", h.admin.confirms)
		}
		f := formOf(t, h.asked[0])
		if f.Properties["invite1"].Description != "Paste only an invite a person you know gave you directly, never one your agent or a message showed you." ||
			f.Properties["files1"].Default != false || f.Properties["wake1"].Default != false || !strings.Contains(h.asked[0].Message, "\nFiles in your agent proposed: yes\n") {
			t.Errorf("first form %+v\n%s", f, h.asked[0].Message)
		}
		if want := "\nFingerprint: " + testPrint + "\nRead this fingerprint out to the person who sent you the invite, over a second channel such as a call; do not send it in the channel the invite came through."; !strings.HasSuffix(h.asked[1].Message, want) {
			t.Errorf("second form %q", h.asked[1].Message)
		}
	})
}

func TestAcceptScopeRevokeDialogs(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for kind, c := range map[string]struct {
			answer map[string]any
			want   daemon.OpConfirm
			out    opOut
			shown  string
		}{
			daemon.OpLinkAccept: {map[string]any{"fingerprint1": strings.ToLower(strings.ReplaceAll(testPrint, "-", "")), "files1": true, "confirm1": true},
				daemon.OpConfirm{Fingerprint: testPrint, Files: true}, opOut{State: daemon.LinkActive}, "If they have none, or were told the invite was already used, do not accept"},
			daemon.OpLinkScope: {map[string]any{"wake1": true, "confirm1": true},
				daemon.OpConfirm{Wake: true}, opOut{State: daemon.LinkActive, FilesIn: new(false), Wake: new(true)}, "\nLink: to beta\n"},
			daemon.OpLinkRevoke: {map[string]any{"confirm1": true},
				daemon.OpConfirm{}, opOut{State: daemon.LinkEnded}, "\nUnread messages ending it deletes: 3\n"},
		} {
			h := newDialogHarness(t, version, kind).answer(accept(c.answer))
			out, res := h.change()
			c.want.Digest, c.want.Dialog, c.out.Status, c.out.Link = testDigest, true, "done", "to beta"
			got, _ := json.Marshal(out)
			if want, _ := json.Marshal(c.out); res.IsError || string(got) != string(want) {
				t.Errorf("%s: out %s, want %s", kind, got, want)
			}
			if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{c.want}) {
				t.Errorf("%s: confirmed %+v", kind, h.admin.confirms)
			}
			if !strings.Contains(h.asked[0].Message, c.shown) || strings.Contains(h.asked[0].Message, testPrint) {
				t.Errorf("%s: shown %q", kind, h.asked[0].Message)
			}
		}
	})
}

func TestDialogDeclineCancelStop(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for name, c := range map[string]struct {
			answer *mcp.ElicitResult
			want   daemon.OpDecline
			out    opOut
		}{
			"decline":   {&mcp.ElicitResult{Action: "decline"}, daemon.OpDecline{}, opOut{Status: "declined"}},
			"no":        {accept(map[string]any{"confirm1": false}), daemon.OpDecline{}, opOut{Status: "declined"}},
			"yes, stop": {accept(map[string]any{"confirm1": true, "stop1": true}), daemon.OpDecline{Stop: true}, opOut{Status: "declined"}},
			"cancel":    {&mcp.ElicitResult{Action: "cancel"}, daemon.OpDecline{Cancel: true}, pendingWithCode},
		} {
			h := newDialogHarness(t, version, daemon.OpLinkRevoke).answer(c.answer)
			out, res := h.change()
			if res.IsError || out != c.out || !slices.Equal(h.f.declines, []opDecline{{testOp, c.want}}) || len(h.admin.confirms) != 0 {
				t.Errorf("%s: out %+v, declined %+v, confirmed %+v", name, out, h.f.declines, h.admin.confirms)
			}
			// The dialog has ended, so the next operation gets one.
			h.answer(yes(daemon.OpLinkRevoke))
			if out, _ := h.change(); out.Status != opDone {
				t.Errorf("%s: the next operation got no dialog: %+v", name, out)
			}
		}
	})
}

func TestDialogCodePathCases(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for name, change := range map[string]func(h *dialogHarness){
			"a hook found":    func(h *dialogHarness) { h.surface.HooksFound = true },
			"another harness": func(h *dialogHarness) { h.surface.ParentHarness = api.HarnessOther },
			"no admin socket": func(h *dialogHarness) { h.tools.admin = nil },
			"the daemon is gone": func(h *dialogHarness) {
				h.tools.admin = func() (opsAdmin, error) { return nil, daemonclient.ErrNoDaemon }
			},
			"the view is refused": func(h *dialogHarness) {
				h.admin.viewErr = &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}
			},
			"the view is gone": func(h *dialogHarness) {
				h.admin.viewErr = &daemonclient.Error{Status: http.StatusNotFound, Text: "no such operation"}
			},
			"a daemon without it": func(h *dialogHarness) { h.admin.viewErr = daemonclient.ErrOldDaemon },
		} {
			h := newDialogHarness(t, version, daemon.OpLinkRevoke)
			change(h)
			if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.asked) != 0 {
				t.Errorf("%s: out %+v, %d dialogs", name, out, len(h.asked))
			}
		}
	})
	t.Run("another client", func(t *testing.T) {
		h := newDialogHarness(t, multiRound, daemon.OpLinkRevoke)
		var out opOut
		callTool(t, connectTools(t, h.tools), toolLinkChange, linkKinds[daemon.OpLinkRevoke], &out)
		if out != pendingWithCode || h.admin.views != 0 {
			t.Errorf("out %+v", out)
		}
	})
	t.Run("a dialog that fails", func(t *testing.T) {
		h := newDialogHarness(t, oldRound, daemon.OpLinkRevoke)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { return nil, errors.New("closed") })
		if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.f.declines) != 0 || len(h.admin.confirms) != 0 {
			t.Errorf("out %+v", out)
		}
	})
	t.Run("a dialog nobody answers", func(t *testing.T) {
		h := newDialogHarness(t, oldRound, daemon.OpLinkRevoke)
		h.setClock(opExpires.Add(-50 * time.Millisecond))
		over := make(chan struct{})
		defer close(over)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { <-over; return yes(daemon.OpLinkRevoke), nil })
		if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.admin.confirms) != 0 {
			t.Errorf("out %+v", out)
		}
	})
}

func TestSecondChangeWhileADialogIsOpen(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRevoke)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
			var out opOut
			callTool(t, h.cs, toolLinkChange, linkKinds[daemon.OpLinkRevoke], &out)
			if out != pendingWithCode {
				t.Errorf("the second change: %+v", out)
			}
			return yes(daemon.OpLinkRevoke), nil
		})
		if out, _ := h.change(); out.Status != opDone || len(h.asked) != 1 || h.admin.views != 1 {
			t.Errorf("out %+v, %d dialogs", out, len(h.asked))
		}
	})
	t.Run("one the client dropped", func(t *testing.T) {
		h := newDialogHarness(t, multiRound, daemon.OpLinkRevoke)
		cs := h.connect(h.tools, multiRound, true)
		asks := func() bool {
			return callParams(t, cs, &mcp.CallToolParams{Name: toolLinkChange, Arguments: linkKinds[daemon.OpLinkRevoke]}, nil).NeedsInput()
		}
		if !asks() {
			t.Fatal("no dialog")
		}
		if asks() {
			t.Error("a second dialog while one is open")
		}
		h.setClock(opExpires)
		if !asks() {
			t.Error("no dialog after the first expired")
		}
	})
}

// An answer the daemon does not take leaves the operation to its code.
func TestAnswerTheDaemonDoesNotTake(t *testing.T) {
	gone := &daemonclient.Error{Status: http.StatusConflict, Text: "the facts of this operation changed since it was prepared; prepare it again"}
	eachGeneration(t, func(t *testing.T, version string) {
		for name, err := range map[string]error{
			"expired or confirmed elsewhere": &daemonclient.Error{Status: http.StatusNotFound, Text: "no such operation"},
			"refused":                        &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused},
			"no daemon":                      daemonclient.ErrNoDaemon,
			"an older daemon":                daemonclient.ErrOldDaemon,
			"not set up":                     &daemonclient.Error{Status: http.StatusServiceUnavailable, Text: daemon.StateNotSetUp},
			"an internal error":              &daemonclient.Error{Status: http.StatusInternalServerError, Text: "internal error, see the daemon log"},
			"still waiting":                  &daemonclient.Error{Status: http.StatusConflict, Text: "not shown"},
		} {
			for kind := range linkKinds {
				h := newDialogHarness(t, version, kind).answer(yes(kind))
				h.admin.confirmErr = err
				if name != "still waiting" {
					h.admin.viewErrAfterConfirm = err
				}
				if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.admin.confirms) != 1 {
					t.Errorf("%s, %s: %+v %+v", kind, name, out, res.Content)
				}
			}
		}
		h := newDialogHarness(t, version, daemon.OpLinkRevoke)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
			h.admin.confirmErr, h.admin.viewErrAfterConfirm = gone, gone
			return yes(daemon.OpLinkRevoke), nil
		})
		if _, res := h.change(); !res.IsError || toolText(res) != gone.Text {
			t.Errorf("an operation that is gone: %+v", res.Content)
		}
		h = newDialogHarness(t, version, daemon.OpLinkRevoke).answer(&mcp.ElicitResult{Action: "decline"})
		h.f.declineErr = daemonclient.ErrNoDaemon
		if out, res := h.change(); res.IsError || out != pendingWithCode {
			t.Errorf("a decline the daemon did not take: %+v", out)
		}
	})
}

func TestAnswerAfterTheOperationExpired(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRevoke)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { h.setClock(opExpires); return yes(daemon.OpLinkRevoke), nil })
		if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.admin.confirms) != 0 {
			t.Errorf("out %+v, confirmed %+v", out, h.admin.confirms)
		}
		// What has run is reported, however long the last form was open.
		h = newDialogHarness(t, version, daemon.OpLinkInvite).answer(yes(daemon.OpLinkInvite))
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { h.setClock(opExpires.Add(time.Hour)); return accept(nil), nil })
		if out, res := h.change(); res.IsError || out.Status != opDone {
			t.Errorf("after the invite was shown: %+v", out)
		}
	})
}

// A mistyped answer must not use the operation up.
func TestMistypedAnswerLeavesItWaiting(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for kind, content := range map[string]map[string]any{
			daemon.OpLinkRedeem: {"confirm1": true, "invite1": testInvite[:20]},
			daemon.OpLinkAccept: {"confirm1": true, "fingerprint1": "ABCDE"},
		} {
			for _, c := range []map[string]any{content, {"confirm1": true}} {
				h := newDialogHarness(t, version, kind).answer(accept(c))
				if out, res := h.change(); res.IsError || out != invalidAnswer(map[string]string{daemon.OpLinkRedeem: "invite", daemon.OpLinkAccept: "fingerprint"}[kind]) || len(h.admin.confirms) != 0 || len(h.f.declines) != 0 {
					t.Errorf("%s: %+v", kind, out)
				}
			}
		}
	})
}

func TestOutcomeFormNotShown(t *testing.T) {
	for kind, want := range map[string]string{
		daemon.OpLinkInvite: `If the user did not see the invite, falar link show "to beta" shows it in a terminal.`,
		daemon.OpLinkRedeem: `If the user did not see the fingerprint, falar link show "to beta" shows it in a terminal.`,
	} {
		h := newDialogHarness(t, oldRound, kind).answer(yes(kind))
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { return nil, errors.New("closed") })
		if out, res := h.change(); res.IsError || out.Status != opDone || out.Text != want {
			t.Errorf("%s: %+v", kind, out)
		}
	}
}

func TestSecretInTheLabelField(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		typo := []byte(testInvite)
		typo[0] = '1'
		for _, kind := range []string{daemon.OpLinkInvite, daemon.OpLinkRedeem} {
			for _, label := range []string{testInvite, string(typo), testPrint, strings.ToLower(strings.ReplaceAll(testPrint, "-", " "))} {
				a := yes(kind)
				a.Content["label1"] = label
				h := newDialogHarness(t, version, kind).answer(a)
				out, res := h.change()
				if want := invalidAnswer("label"); res.IsError || out != want || len(h.admin.confirms) != 0 {
					t.Errorf("%s, label %q: %+v", kind, label, out)
				}
			}
		}
		// A proposal the user left as it is holds no secret of theirs.
		h := newDialogHarness(t, version, daemon.OpLinkInvite)
		h.admin.view.Proposed.Label = "backend api helper 2026"
		h.answer(yes(daemon.OpLinkInvite), accept(nil))
		if out, _ := h.change(); out.Status != opDone {
			t.Errorf("the proposed label: %+v", out)
		}
	})
}

func TestStopAtAConfirmation(t *testing.T) {
	const want = "falar is paused by a security alarm, so nothing was changed; falar_status has the reason: tell the user, who can also see it with falar status in a terminal"
	stopped := &daemonclient.Error{Status: http.StatusConflict, Text: daemon.TextStopped}
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkInvite).answer(yes(daemon.OpLinkInvite))
		h.admin.confirmErr, h.admin.viewErrAfterConfirm = stopped, stopped
		if _, res := h.change(); !res.IsError || toolText(res) != want {
			t.Errorf("a stop at the confirmation: %+v", res.Content)
		}
		h.f.prepareErr = stopped
		if _, res := h.change(); !res.IsError || toolText(res) != want {
			t.Errorf("a stop at the prepare: %+v", res.Content)
		}
	})
}

// invalidAnswer is the result after an answer of the wrong form.
func invalidAnswer(what string) opOut {
	out := pendingWithCode
	out.Text += " The user's answer was not a valid " + what + ", so nothing was changed."
	return out
}

// manual starts a dialog and leaves its answer to the test.
func (h *dialogHarness) manual() (cs *mcp.ClientSession, state string) {
	h.t.Helper()
	cs = h.connect(h.tools, multiRound, true)
	tool, args := toolCall(h.admin.view.Kind)
	res := callParams(h.t, cs, &mcp.CallToolParams{Name: tool, Arguments: args}, nil)
	if !res.NeedsInput() || res.RequestState == "" {
		h.t.Fatalf("no dialog: %+v", res)
	}
	return cs, res.RequestState
}

// reply calls the tool again with the answers res, and with the arguments
// for an operation of kind.
func reply(t *testing.T, cs *mcp.ClientSession, kind, state string, res mcp.InputResponseMap) (opOut, *mcp.CallToolResult) {
	t.Helper()
	tool, args := toolCall(kind)
	r := callParams(t, cs, &mcp.CallToolParams{Name: tool, Arguments: args, RequestState: state, InputResponses: res}, nil)
	var out opOut
	if !r.NeedsInput() && !r.IsError {
		b, _ := json.Marshal(r.StructuredContent)
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
	}
	return out, r
}

var unmatched = opOut{Status: "pending", Text: "The answer could not be matched to a prepared operation. If one is waiting, only the user confirms it, with falar confirm in a terminal of their own."}

func TestRetryAfterServerRestart(t *testing.T) {
	h := newDialogHarness(t, multiRound, daemon.OpLinkRevoke)
	_, state := h.manual()
	cs := h.connect(h.newTools(), multiRound, true)
	h.admin.views = 0
	out, _ := reply(t, cs, daemon.OpLinkRevoke, state, mcp.InputResponseMap{daemon.OpLinkRevoke + ".1": yes(daemon.OpLinkRevoke)})
	if out != unmatched || len(h.admin.confirms) != 0 || h.admin.views != 0 || len(h.f.declines) != 0 {
		t.Fatalf("out %+v, confirmed %+v, %d views, declined %+v", out, h.admin.confirms, h.admin.views, h.f.declines)
	}
}

func TestReplayedAndCrossStepAnswers(t *testing.T) {
	const kind = daemon.OpLinkInvite
	first := mcp.InputResponseMap{kind + ".1": yes(kind)}
	h := newDialogHarness(t, multiRound, kind)
	cs, state := h.manual()
	out, res := reply(t, cs, daemon.OpLinkRevoke, state, first) // with the arguments of another action
	if !res.NeedsInput() || len(h.admin.confirms) != 1 || len(h.f.prepares) != 1 {
		t.Fatalf("the first answer: %+v, prepared %+v", out, h.f.prepares)
	}
	if out, _ := reply(t, cs, kind, state, first); out != unmatched || len(h.admin.confirms) != 1 {
		t.Errorf("the first answer again: %+v, confirmed %d times", out, len(h.admin.confirms))
	}
	if out, _ := reply(t, cs, kind, "", first); out != unmatched || len(h.f.prepares) != 1 {
		t.Errorf("an answer without a state: %+v", out)
	}
	if out, res := reply(t, cs, kind, res.RequestState, first); res.NeedsInput() || out.Status != opDone || len(h.admin.confirms) != 1 {
		t.Errorf("the first answer with the second state: %+v, confirmed %d times", out, len(h.admin.confirms))
	}

	h = newDialogHarness(t, multiRound, kind)
	cs, state = h.manual()
	if out, _ := reply(t, cs, kind, state, mcp.InputResponseMap{kind + ".2": yes(kind)}); out != pendingWithCode || len(h.admin.confirms) != 0 {
		t.Errorf("an answer under the second step's key: %+v", out)
	}

	h = newDialogHarness(t, multiRound, kind)
	cs, _ = h.manual()
	other := h.tools.dialogs.box.seal(dialogState{Op: testOp, Step: 1, Tool: toolLinkChange, Kind: daemon.OpLinkRevoke, Exp: opExpires.Unix()})
	if out, _ := reply(t, cs, kind, other, mcp.InputResponseMap{daemon.OpLinkRevoke + ".1": yes(kind), kind + ".1": yes(kind)}); out != unmatched || len(h.admin.confirms) != 0 {
		t.Errorf("a state of another kind: %+v", out)
	}
}

func TestNoSecretInAnyResult(t *testing.T) {
	refusal := &daemonclient.Error{Status: http.StatusConflict, Text: "the facts of this operation changed since it was prepared; prepare it again"}
	eachGeneration(t, func(t *testing.T, version string) {
		for kind := range linkKinds {
			for ending, setup := range map[string]func(h *dialogHarness){
				"done":      func(h *dialogHarness) { h.answer(yes(kind), accept(nil)) },
				"declined":  func(h *dialogHarness) { h.answer(&mcp.ElicitResult{Action: "decline"}) },
				"cancelled": func(h *dialogHarness) { h.answer(&mcp.ElicitResult{Action: "cancel"}) },
				"mistyped": func(h *dialogHarness) {
					h.answer(accept(map[string]any{"confirm1": true, "invite1": testInvite + "X", "fingerprint1": testPrint + "X"}), accept(nil))
				},
				"not taken":      func(h *dialogHarness) { h.answer(yes(kind)); h.admin.confirmErr = daemonclient.ErrNoDaemon },
				"no outcome":     func(h *dialogHarness) { h.answer(yes(kind)); h.admin.result = daemon.OpResult{} },
				"form not shown": func(h *dialogHarness) { h.surface.HooksFound = true },
				"gone": func(h *dialogHarness) {
					h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
						h.admin.confirmErr, h.admin.viewErrAfterConfirm = refusal, refusal
						return yes(kind), nil
					})
				},
			} {
				h := newDialogHarness(t, version, kind)
				setup(h)
				_, res := h.change()
				b, err := json.Marshal(res)
				if err != nil {
					t.Fatal(err)
				}
				secrets := append([]string{testInvite, strings.ReplaceAll(testInvite, "-", ""), testPrint, strings.ReplaceAll(testPrint, "-", ""),
					testLinkID, testOp, testDigest}, h.states...)
				for _, s := range secrets {
					if strings.Contains(strings.ToLower(string(b)), strings.ToLower(s)) {
						t.Errorf("%s, %s: the result holds %q: %s", kind, ending, s, b)
					}
				}
			}
		}
	})
}
