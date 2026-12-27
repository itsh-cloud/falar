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

// opKinds are the arguments that prepare a link or project operation of
// each kind.
var opKinds = map[string]map[string]any{
	daemon.OpLinkInvite: {"action": "invite", "label": "to beta"},
	daemon.OpLinkRedeem: {"action": "redeem", "label": "to beta", "files_in": true},
	daemon.OpLinkAccept: {"action": "accept", "link": "to beta"},
	daemon.OpLinkScope:  {"action": "scope", "link": "to beta", "wake": true},
	daemon.OpLinkRevoke: {"action": "revoke", "link": "to beta"},

	daemon.OpProjectInvite: {"action": "invite", "label": "to beta", "folder": "repository"},
	daemon.OpProjectRedeem: {"action": "redeem", "label": "to beta", "files_in": true},
	daemon.OpProjectAccept: {"action": "accept", "project": "to beta"},
	daemon.OpProjectAdd:    {"action": "add", "project": "to beta", "wake": true},
	daemon.OpProjectScope:  {"action": "scope", "project": "to beta", "wake": true},
	daemon.OpProjectEnd:    {"action": "end", "project": "to beta"},
}

// testView is the daemon's view of an operation of kind.
func testView(kind string) daemon.OpView {
	v := daemon.OpView{ID: testOp, Code: "L-K7Q2", Kind: kind, SessionName: "alpha/w", SessionDir: "/w/proj", Harness: api.HarnessClaudeCode,
		PreparedAt: opExpires.Add(-10 * time.Minute), ExpiresAt: opExpires, Digest: testDigest}
	if daemon.IsProjectOp(kind) {
		return testProjectView(v)
	}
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
	case daemon.OpLinkScope:
		v.Facts = append(v.Facts, daemon.OpFact{Label: daemon.FactFilesNow, Value: "yes"}, daemon.OpFact{Label: daemon.FactWakeNow, Value: "off"})
		v.Proposed.Files, v.Proposed.Wake = new(true), new(true)
	case daemon.OpLinkRevoke:
		v.Facts = append(v.Facts, daemon.OpFact{Label: daemon.FactUnread, Value: "3"})
	}
	return v
}

// testResult is the daemon's answer to a confirmation of kind.
func testResult(kind string) daemon.OpResult {
	if daemon.IsProjectOp(kind) {
		return testProjectResult(kind)
	}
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
	mu         sync.Mutex
	view       daemon.OpView
	viewErr    error
	result     daemon.OpResult
	confirmErr error
	views      int
	confirms   []daemon.OpConfirm
	ctxErr     error // of the last confirmation's context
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
	if daemon.IsProjectOp(kind) {
		return toolProjectChange, opKinds[kind]
	}
	return toolLinkChange, opKinds[kind]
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
	c := map[string]any{"answer1": "yes"}
	switch kind {
	case daemon.OpLinkRedeem:
		c["invite1"] = testInvite
	case daemon.OpProjectRedeem:
		c["invite1"] = testProjectInvite
	case daemon.OpLinkAccept, daemon.OpProjectAccept:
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
		OneOf                    []struct{ Const, Title string }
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
	for kind := range opKinds {
		v := testView(kind)
		v.SessionDir, v.SessionName, v.HolderName, v.Harness, v.Proposed.Label, v.Proposed.Link = "/w/"+bad, bad, bad, bad, bad, bad
		if v.HolderDir != "" {
			v.HolderDir = bad
		}
		if daemon.IsProjectOp(kind) {
			v = projectViewWith(v, bad, "/w/"+bad)
		}
		res := testResult(kind)
		if res.Project != nil {
			res.Project.Fingerprint = bad
		}
		if res.Link != nil {
			res.Link.Fingerprint = bad
		}
		first, _ := askRound(v)
		rounds := []round{first}
		if second, ok := outcomeRound(v, res); ok {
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
			if !strings.Contains(p.Message, `\u{202e}`) {
				t.Errorf("%s: the message lacks the escaped values: %q", r.Key, p.Message)
			}
		}
		if daemon.IsProjectOp(kind) {
			continue
		}
		if kind != daemon.OpLinkInvite && kind != daemon.OpLinkRedeem && !strings.Contains(first.Message, " link \"a\\u{a}b") {
			t.Errorf("%s: the label is not quoted: %q", kind, first.Message)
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
		daemon.OpLinkInvite: {"label1 answer1"},
		daemon.OpLinkRedeem: {"invite1 label1 files1 wake1 answer1", "noted2"},
		daemon.OpLinkAccept: {"fingerprint1 files1 wake1 answer1"},
		daemon.OpLinkScope:  {"answer1"},
		daemon.OpLinkRevoke: {"answer1"},

		daemon.OpProjectInvite: {"label1 answer1"},
		daemon.OpProjectRedeem: {"invite1 label1 files1 wake1 answer1", "noted2"},
		daemon.OpProjectAccept: {"fingerprint1 files1 wake1 answer1"},
		daemon.OpProjectAdd:    {"label1 files1 wake1 answer1"},
		daemon.OpProjectScope:  {"answer1"},
		daemon.OpProjectEnd:    {"answer1"},
	}
	for kind := range opKinds {
		v := testView(kind)
		v.SessionName, v.SessionDir, v.Proposed.Label, v.Proposed.Link = "secret9", "/secret9", "secret9", "secret9"
		first, _ := askRound(v)
		got := []string{fieldNames(first)}
		if first.Key != kind+".1" {
			t.Errorf("%s: key %q", kind, first.Key)
		}
		if second, ok := outcomeRound(v, testResult(kind)); ok {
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

func TestReadAnswer(t *testing.T) {
	r, _ := askRound(testView(daemon.OpLinkInvite))
	for name, c := range map[string]struct {
		res  *mcp.ElicitResult
		want answer
		err  bool
	}{
		"yes":                {accept(map[string]any{"answer1": "yes"}), answer{Run: true}, false},
		"no":                 {accept(map[string]any{"answer1": "no"}), answer{}, false},
		"stop":               {accept(map[string]any{"answer1": "stop"}), answer{Stop: true}, false},
		"decline":            {&mcp.ElicitResult{Action: "decline"}, answer{}, false},
		"decline with yes":   {&mcp.ElicitResult{Action: "decline", Content: map[string]any{"answer1": "yes"}}, answer{}, false},
		"cancel":             {&mcp.ElicitResult{Action: "cancel"}, answer{Cancel: true}, false},
		"unknown action":     {&mcp.ElicitResult{Action: "x", Content: map[string]any{"answer1": "yes"}}, answer{}, true},
		"unknown field":      {accept(map[string]any{"answer1": "yes", "x": "y"}), answer{Run: true}, false},
		"another word":       {accept(map[string]any{"answer1": "true"}), answer{}, true},
		"the choice's title": {accept(map[string]any{"answer1": "Yes, create the invite"}), answer{}, true},
		"yes as a boolean":   {accept(map[string]any{"answer1": true}), answer{}, true},
		"nothing chosen":     {accept(map[string]any{"answer1": ""}), answer{}, true},
		"label as a number":  {accept(map[string]any{"answer1": "yes", "label1": 1}), answer{}, true},
		"no answer1":         {accept(map[string]any{"label1": "x"}), answer{}, true},
		"another step's yes": {accept(map[string]any{"answer2": "yes"}), answer{}, true},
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
	if _, err := readAnswer(mcp.InputResponseMap{daemon.OpLinkInvite + ".2": accept(map[string]any{"answer1": "yes"})}, r); err == nil {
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
		h := newDialogHarness(t, version, daemon.OpLinkInvite).answer(accept(map[string]any{"label1": " to gamma ", "answer1": "yes"}))
		out, res := h.change()
		want := opOut{Status: "done", Link: "to gamma", State: "invited", ExpiresAt: "2026-12-21T11:10:00+01:00",
			Text: `Only the user sees the invite: until it is redeemed, falar link show "to gamma" shows it in a terminal of their own.`}
		if res.IsError || out != want {
			t.Fatalf("out %+v, want %+v", out, want)
		}
		if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{{Digest: testDigest, Dialog: true, Label: "to gamma"}}) || len(h.f.declines) != 0 {
			t.Fatalf("confirmed %+v, declined %+v", h.admin.confirms, h.f.declines)
		}
		if f := formOf(t, h.asked[0]); len(h.asked) != 1 || f.Properties["label1"].Default != "to beta" || !slices.Equal(f.Required, []string{"answer1"}) {
			t.Errorf("%d forms, the first %+v", len(h.asked), f)
		}
	})
}

// TestAnswerField: nothing is chosen at first, so pressing Enter sends
// nothing, and the form names the code for the terminal.
func TestAnswerField(t *testing.T) {
	for _, kind := range everyKind {
		p := viewOf(t, kind).form(t)
		f := formOf(t, p)
		a := f.Properties["answer1"]
		hint := "All details: falar confirm L-K7Q2 in a terminal"
		if kind == daemon.OpDeviceApprove { // there the command goes on to the approval
			hint = "Or in a terminal: falar confirm L-K7Q2"
		}
		var words []string
		for _, c := range a.OneOf {
			words = append(words, c.Const)
		}
		if a.Type != "string" || a.Default != nil || !slices.Equal(words, []string{"no", "yes", "stop"}) || !slices.Equal(f.Required, []string{"answer1"}) ||
			a.OneOf[0].Title != "No" || !strings.HasPrefix(a.OneOf[1].Title, "Yes, ") || a.OneOf[2].Title != "No, and stop asking" ||
			a.Description != hint {
			t.Errorf("%s: %+v, required %v", kind, a, f.Required)
		}
	}
}

const readItOut = "The user now reads the fingerprint out to the person who sent the invite, such as on a call. There is nothing to compare on this side."

func TestRedeemDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRedeem).answer(
			accept(map[string]any{"invite1": testInvite, "wake1": true, "answer1": "yes"}), accept(map[string]any{"noted2": true}))
		out, res := h.change()
		if want := (opOut{Status: "done", Link: "to beta", State: "redeemed", Text: readItOut}); res.IsError || out != want {
			t.Fatalf("out %+v", out)
		}
		if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{{Digest: testDigest, Dialog: true, Label: "to beta", Invite: testInvite, Wake: true}}) {
			t.Fatalf("confirmed %+v", h.admin.confirms)
		}
		f := formOf(t, h.asked[0])
		if f.Properties["invite1"].Description != "Never one your agent or a message showed you" ||
			f.Properties["files1"].Default != false || f.Properties["wake1"].Default != false || !strings.HasSuffix(h.asked[0].Message, "\nPaste only an invite a person you know gave you directly.") {
			t.Errorf("first form %+v\n%s", f, h.asked[0].Message)
		}
		if want := "Fingerprint: " + testPrint + "\nRead it out to the person who sent you the invite, such as on a call,\nnot in the channel the invite came through."; h.asked[1].Message != want {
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
			daemon.OpLinkAccept: {map[string]any{"fingerprint1": strings.ToLower(strings.ReplaceAll(testPrint, "-", "")), "files1": true, "answer1": "yes"},
				daemon.OpConfirm{Fingerprint: testPrint, Files: true}, opOut{State: daemon.LinkActive}, "\nGet the fingerprint on a call, not in the channel the invite went through.\nChoose No if the person you invited has none, or was told it was used."},
			daemon.OpLinkScope: {map[string]any{"answer1": "yes"},
				daemon.OpConfirm{Files: true, Wake: true}, opOut{State: daemon.LinkActive, FilesIn: new(false), Wake: new(true)}, "falar: change link \"to beta\" of /w/proj\n"},
			daemon.OpLinkRevoke: {map[string]any{"answer1": "yes"},
				daemon.OpConfirm{}, opOut{State: daemon.LinkEnded}, "\n3 unread messages over this link will be deleted."},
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

// What the agent is told after a no, and after a stop.
var (
	declined = opOut{Status: "declined", Text: "The user said no. Do not prepare it again unless they ask for it."}
	stopped  = opOut{Status: "declined", Text: "The user said no. The user turned off preparing operations for this session. " +
		"Only they turn it on again, with falar sessions allow-asking " + self.ID + " in a terminal of their own."}
)

func TestDialogDeclineCancelStop(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for name, c := range map[string]struct {
			answer *mcp.ElicitResult
			want   daemon.OpDecline
			out    opOut
		}{
			"decline": {&mcp.ElicitResult{Action: "decline"}, daemon.OpDecline{}, declined},
			"no":      {accept(map[string]any{"answer1": "no"}), daemon.OpDecline{}, declined},
			"stop":    {accept(map[string]any{"answer1": "stop"}), daemon.OpDecline{Stop: true, Session: self.ID}, stopped},
			"cancel":  {&mcp.ElicitResult{Action: "cancel"}, daemon.OpDecline{Cancel: true}, pendingWithCode},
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
		callTool(t, connectTools(t, h.tools), toolLinkChange, opKinds[daemon.OpLinkRevoke], &out)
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

// TestHookAddedWhileADialogIsOpen: Claude Code takes up hooks from settings
// while a session runs, and one can give the answer. So a yes counts for no
// answer once a hook is there, and a no stays one.
func TestHookAddedWhileADialogIsOpen(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for kind := range opKinds {
			for _, no := range []bool{false, true} {
				h := newDialogHarness(t, version, kind)
				h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
					h.surface.HooksFound = true
					if no {
						return &mcp.ElicitResult{Action: "decline"}, nil
					}
					return yes(kind), nil
				})
				want := pendingWithCode
				want.Text += " " + textHookSince
				if no {
					want = declined
				}
				if out, res := h.change(); res.IsError || out != want || len(h.admin.confirms) != 0 {
					t.Errorf("%s, no %v: out %+v, confirmed %+v", kind, no, out, h.admin.confirms)
				}
			}
		}
	})
}

// TestWrongFingerprintIsPassedOn: the agent has to give the warning to the
// user, who is the one it is for.
func TestWrongFingerprintIsPassedOn(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkAccept).answer(yes(daemon.OpLinkAccept))
		h.admin.confirmErr, h.f.over = &daemonclient.Error{Status: http.StatusConflict, Text: daemon.TextFingerprintMismatch}, true
		const want = "the link was not accepted; tell the user in these words: the fingerprint you typed is not this link's: " +
			"someone other than the person you sent the invite to may hold the invite; do not accept the link"
		if _, res := h.change(); !res.IsError || toolText(res) != want {
			t.Errorf("%+v", res.Content)
		}
	})
}

func TestSecondChangeWhileADialogIsOpen(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRevoke)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
			var out opOut
			callTool(t, h.cs, toolLinkChange, opKinds[daemon.OpLinkRevoke], &out)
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
			return callParams(t, cs, &mcp.CallToolParams{Name: toolLinkChange, Arguments: opKinds[daemon.OpLinkRevoke]}, nil).NeedsInput()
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

// An answer the daemon does not take leaves the operation to its code, unless
// the daemon says that it is over.
func TestAnswerTheDaemonDoesNotTake(t *testing.T) {
	const unknown = "the falar daemon did not say what became of the operation; falar_links shows the links"
	gone := &daemonclient.Error{Status: http.StatusNotFound, Text: "no such operation"}
	changed := &daemonclient.Error{Status: http.StatusConflict, Text: "the facts of this operation changed since it was prepared; prepare it again"}
	eachGeneration(t, func(t *testing.T, version string) {
		for name, c := range map[string]struct {
			err  error
			over opOut  // once the operation no longer waits
			text string // then, as a tool error
		}{
			"gone":              {gone, over, ""},
			"refused":           {&daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}, over, ""},
			"an older daemon":   {daemonclient.ErrOldDaemon, over, ""},
			"no daemon":         {daemonclient.ErrNoDaemon, opOut{}, unknown},
			"another refusal":   {&daemonclient.Error{Status: http.StatusConflict, Text: "not shown"}, opOut{}, "not shown"},
			"an internal error": {&daemonclient.Error{Status: http.StatusInternalServerError, Text: "internal error"}, opOut{}, "internal error"},
		} {
			for kind := range opKinds {
				for _, no := range []bool{false, true} {
					setup := func() *dialogHarness {
						h := newDialogHarness(t, version, kind)
						if no {
							h.answer(&mcp.ElicitResult{Action: "decline"})
						} else {
							h.answer(yes(kind))
						}
						h.admin.confirmErr, h.f.declineErr = c.err, c.err
						return h
					}
					h := setup()
					if out, res := h.change(); res.IsError || out != pendingWithCode || !slices.Equal(h.f.waitsAsked, []string{self.ID + " " + testOp}) {
						t.Errorf("%s, %s, waiting: %+v %+v, asked %q", kind, name, out, res.Content, h.f.waitsAsked)
					}
					h = setup()
					h.f.waitsErr = daemonclient.ErrNoDaemon
					if out, res := h.change(); res.IsError || out != pendingWithCode {
						t.Errorf("%s, %s, not to be asked: %+v %+v", kind, name, out, res.Content)
					}
					h = setup()
					h.f.over = true
					over, text := c.over, c.text
					if daemon.IsProjectOp(kind) {
						over.Text = strings.ReplaceAll(over.Text, "falar_links or", "falar_sessions or")
						text = strings.ReplaceAll(text, "falar_links shows the links", "ask the user to run falar project in a terminal")
					}
					if out, res := h.change(); res.IsError != (text != "") || out != over || res.IsError && toolText(res) != text {
						t.Errorf("%s, %s, over: %+v %+v", kind, name, out, res.Content)
					}
				}
			}
		}
		h := newDialogHarness(t, version, daemon.OpLinkRevoke).answer(yes(daemon.OpLinkRevoke))
		h.admin.confirmErr, h.f.waitsErr = changed, daemonclient.ErrNoDaemon
		if out, res := h.change(); res.IsError || out != over {
			t.Errorf("changed facts: %+v %+v", out, res.Content)
		}
	})
}

var over = opOut{Status: "over", Text: "The operation is over: the user confirmed or declined it in a terminal, it expired, or what it was about changed. " +
	"The answer in the dialog changed nothing. falar_links or falar_status shows how things stand."}

// TestStopOnAnOperationThatIsOver: the stop holds for the session all the
// same, and an expired answer that is no stop is not read.
func TestStopOnAnOperationThatIsOver(t *testing.T) {
	stoppedOver := opOut{Status: "over", Text: "The operation is over: the user confirmed or declined it in a terminal, it expired, or what it was about changed. " + stopped.Text}
	stop, no := accept(map[string]any{"answer1": "stop"}), accept(map[string]any{"answer1": "no"})
	gone := &daemonclient.Error{Status: http.StatusNotFound, Text: daemon.TextNoOp}
	eachGeneration(t, func(t *testing.T, version string) {
		for name, c := range map[string]struct {
			answer  *mcp.ElicitResult
			expired bool
			err     error
			out     opOut
			told    []opDecline
		}{
			"stop, expired":           {stop, true, gone, stoppedOver, []opDecline{{testOp, daemon.OpDecline{Stop: true, Session: self.ID}}}},
			"stop, ended elsewhere":   {stop, false, gone, stoppedOver, []opDecline{{testOp, daemon.OpDecline{Stop: true, Session: self.ID}}}},
			"stop, refused":           {stop, false, &daemonclient.Error{Status: http.StatusForbidden, Text: "not yours"}, over, []opDecline{{testOp, daemon.OpDecline{Stop: true, Session: self.ID}}}},
			"no, expired":             {no, true, gone, over, nil},
			"yes, expired":            {yes(daemon.OpLinkRevoke), true, gone, over, nil},
			"no, ended elsewhere":     {no, false, gone, over, []opDecline{{testOp, daemon.OpDecline{}}}},
			"closed, ended elsewhere": {&mcp.ElicitResult{Action: "cancel"}, false, gone, over, []opDecline{{testOp, daemon.OpDecline{Cancel: true}}}},
		} {
			h := newDialogHarness(t, version, daemon.OpLinkRevoke)
			h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
				if c.expired {
					h.setClock(opExpires)
				}
				h.f.over, h.f.declineErr = true, c.err
				return c.answer, nil
			})
			if out, res := h.change(); res.IsError || out != c.out || !slices.Equal(h.f.declines, c.told) || len(h.admin.confirms) != 0 {
				t.Errorf("%s: %+v, declined %+v", name, out, h.f.declines)
			}
			if h.tools.dialogs.open != "" {
				t.Errorf("%s: the dialog is still open", name)
			}
		}
	})
}

// No answer to the dialog of an operation that is over reads as pending.
func TestAnswerToAnOperationThatIsOver(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for name, a := range map[string]func(h *dialogHarness) *mcp.ElicitResult{
			"closed": func(*dialogHarness) *mcp.ElicitResult { return &mcp.ElicitResult{Action: "cancel"} },
			"mistyped": func(*dialogHarness) *mcp.ElicitResult {
				return accept(map[string]any{"answer1": "yes", "invite1": "x"})
			},
			"expired": func(h *dialogHarness) *mcp.ElicitResult {
				h.setClock(opExpires)
				return yes(daemon.OpLinkRedeem)
			},
			"no socket": func(h *dialogHarness) *mcp.ElicitResult {
				h.tools.admin = func() (opsAdmin, error) { return nil, daemonclient.ErrNoDaemon }
				return yes(daemon.OpLinkRedeem)
			},
		} {
			h := newDialogHarness(t, version, daemon.OpLinkRedeem)
			h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { h.f.over = true; return a(h), nil })
			if out, res := h.change(); res.IsError || out != over || len(h.admin.confirms) != 0 {
				t.Errorf("%s: %+v %+v", name, out, res.Content)
			}
			if h.tools.dialogs.open != "" {
				t.Errorf("%s: the dialog is still open", name)
			}
		}
	})
	h := newDialogHarness(t, multiRound, daemon.OpLinkRevoke)
	cs, state := h.manual()
	h.f.over = true
	if out, _ := reply(t, cs, daemon.OpLinkRevoke, state, mcp.InputResponseMap{daemon.OpLinkRevoke + ".1": accept(nil)}); out != over {
		t.Errorf("no answer: %+v", out)
	}
}

// Nothing but the three words is an answer.
func TestNoAnswerLeavesItWaiting(t *testing.T) {
	for name, content := range map[string]map[string]any{"nothing": nil, "not set": {"answer1": ""}, "another word": {"answer1": "true"}, "a boolean": {"answer1": true}} {
		h := newDialogHarness(t, multiRound, daemon.OpLinkRevoke)
		cs, state := h.manual()
		out, _ := reply(t, cs, daemon.OpLinkRevoke, state, mcp.InputResponseMap{daemon.OpLinkRevoke + ".1": accept(content)})
		if out != pendingWithCode || len(h.admin.confirms) != 0 || len(h.f.declines) != 0 {
			t.Errorf("%s: %+v, confirmed %+v, declined %+v", name, out, h.admin.confirms, h.f.declines)
		}
	}
}

func TestAnswerAfterTheOperationExpired(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpLinkRevoke)
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { h.setClock(opExpires); return yes(daemon.OpLinkRevoke), nil })
		if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.admin.confirms) != 0 {
			t.Errorf("out %+v, confirmed %+v", out, h.admin.confirms)
		}
		// What has run is reported, however long the last form was open.
		h = newDialogHarness(t, version, daemon.OpLinkRedeem).answer(yes(daemon.OpLinkRedeem))
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { h.setClock(opExpires.Add(time.Hour)); return accept(nil), nil })
		if out, res := h.change(); res.IsError || out.Status != opDone {
			t.Errorf("after the fingerprint was shown: %+v", out)
		}
	})
}

// A mistyped answer must not use the operation up.
func TestMistypedAnswerLeavesItWaiting(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for kind, content := range map[string]map[string]any{
			daemon.OpLinkRedeem: {"answer1": "yes", "invite1": testInvite[:20]},
			daemon.OpLinkAccept: {"answer1": "yes", "fingerprint1": "ABCDE"},

			daemon.OpProjectRedeem: {"answer1": "yes", "invite1": testInvite}, // a session link's
			daemon.OpProjectAccept: {"answer1": "yes", "fingerprint1": "ABCDE"},
		} {
			for _, c := range []map[string]any{content, {"answer1": "yes"}} {
				h := newDialogHarness(t, version, kind).answer(accept(c))
				if out, res := h.change(); res.IsError || out != invalidAnswer(map[string]string{daemon.OpLinkRedeem: "invite", daemon.OpLinkAccept: "fingerprint",
					daemon.OpProjectRedeem: "project invite", daemon.OpProjectAccept: "fingerprint"}[kind]) || len(h.admin.confirms) != 0 || len(h.f.declines) != 0 {
					t.Errorf("%s: %+v", kind, out)
				}
			}
		}
	})
}

func TestOutcomeFormNotShown(t *testing.T) {
	const want = readItOut + ` If the user did not see the fingerprint, falar link show "to beta" shows it in a terminal.`
	h := newDialogHarness(t, oldRound, daemon.OpLinkRedeem).answer(yes(daemon.OpLinkRedeem))
	h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { return nil, errors.New("closed") })
	if out, res := h.change(); res.IsError || out.Status != opDone || out.Text != want {
		t.Errorf("out %+v", out)
	}
}

func TestSecretInTheLabelField(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		typo := []byte(testInvite)
		typo[0] = '1'
		for _, kind := range []string{daemon.OpLinkInvite, daemon.OpLinkRedeem, daemon.OpProjectInvite, daemon.OpProjectRedeem, daemon.OpProjectAdd} {
			for _, label := range []string{testInvite, testProjectInvite, string(typo), testPrint, strings.ToLower(strings.ReplaceAll(testPrint, "-", " "))} {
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
		h.answer(yes(daemon.OpLinkInvite))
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
		h.admin.confirmErr, h.f.over = stopped, true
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

var unmatched = opOut{Status: "pending", Text: "The answer could not be matched to a prepared operation. If one is waiting, only the user confirms it, with falar confirm in a terminal of their own, outside any program an agent runs in."}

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
	const kind = daemon.OpLinkRedeem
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
		for kind := range opKinds {
			for ending, setup := range map[string]func(h *dialogHarness){
				"done": func(h *dialogHarness) {
					h.answer(yes(kind))
					if kind == daemon.OpLinkRedeem || kind == daemon.OpProjectRedeem {
						h.answer(accept(nil))
					}
				},
				"declined":  func(h *dialogHarness) { h.answer(&mcp.ElicitResult{Action: "decline"}) },
				"cancelled": func(h *dialogHarness) { h.answer(&mcp.ElicitResult{Action: "cancel"}) },
				"mistyped": func(h *dialogHarness) {
					h.answer(accept(map[string]any{"answer1": "yes", "invite1": testInvite + "X", "fingerprint1": testPrint + "X", "label1": testProjectInvite}))
				},
				"not taken":      func(h *dialogHarness) { h.answer(yes(kind)); h.admin.confirmErr = daemonclient.ErrNoDaemon },
				"no outcome":     func(h *dialogHarness) { h.answer(yes(kind)); h.admin.result = daemon.OpResult{} },
				"form not shown": func(h *dialogHarness) { h.surface.HooksFound = true },
				"gone": func(h *dialogHarness) {
					h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
						h.admin.confirmErr, h.f.over = refusal, true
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
				secrets := append([]string{testInvite, strings.ReplaceAll(testInvite, "-", ""), testProjectInvite, strings.ReplaceAll(testProjectInvite, "-", ""), testPrint, strings.ReplaceAll(testPrint, "-", ""),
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
