package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/devicekey"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// listedTool returns the tool name as tools/list gives it.
func listedTool(t *testing.T, cs *mcp.ClientSession, name string) *mcp.Tool {
	t.Helper()
	res, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}

func TestDeviceChangeMeta(t *testing.T) {
	tool := listedTool(t, connect(t, &fakeDaemon{}), "falar_device_change")
	if tool.Meta["anthropic/requiresUserInteraction"] != true {
		t.Errorf("meta %v", tool.Meta)
	}
	if !strings.Contains(tool.Description, "only when the user says they are adding a device right now") {
		t.Errorf("description %q", tool.Description)
	}
}

func TestDeviceChange(t *testing.T) {
	f := &fakeDaemon{unread: 1}
	cs := connect(t, f)
	for _, c := range []struct {
		args map[string]any
		want daemon.OpPrepare
	}{
		{map[string]any{"action": "approve"}, daemon.OpPrepare{Kind: daemon.OpDeviceApprove}},
		{map[string]any{"action": "approve", "device": "ab12"}, daemon.OpPrepare{Kind: daemon.OpDeviceApprove, Params: daemon.OpParams{Device: "ab12"}}},
		{map[string]any{"action": "revoke", "device": "ab12"}, daemon.OpPrepare{Kind: daemon.OpDeviceRevoke, Params: daemon.OpParams{Device: "ab12"}}},
	} {
		f.prepares, c.want.Session = nil, self.ID
		var out opOut
		res := callTool(t, cs, "falar_device_change", c.args, &out)
		if res.IsError || out.Status != opPending || out.Code == "" || out.Device != "" || out.Unread != 1 || !reflect.DeepEqual(f.prepares, []daemon.OpPrepare{c.want}) {
			t.Errorf("%v: %+v, prepared %+v", c.args, out, f.prepares)
		}
	}
	f.prepares = nil
	for want, args := range map[string]map[string]any{
		"action is one of approve and revoke": {"action": "list"},
		"revoke takes the device's ID":        {"action": "revoke"},
	} {
		if res := callTool(t, cs, "falar_device_change", args, nil); !res.IsError || toolText(res) != want {
			t.Errorf("%v: %+v", args, res.Content)
		}
	}
	if len(f.prepares) != 0 {
		t.Fatalf("a refused call prepared %+v", f.prepares)
	}
	f.prepareErr = &daemonclient.Error{Status: 429, Text: "no device approval can be prepared now; ask your user to approve the device in a terminal"}
	if res := callTool(t, cs, "falar_device_change", map[string]any{"action": "approve"}, nil); !res.IsError || toolText(res) != f.prepareErr.Error() {
		t.Fatalf("a refused approval: %+v", res.Content)
	}
}

var testJoiner = devicekey.ID{0xab, 0x12}

const (
	testSAS        = "771020"
	testJoinerName = "Code: 482913"
)

// newDeviceHarness shows an operation of kind, an approval or a revocation.
func newDeviceHarness(t *testing.T, version, kind string) *dialogHarness {
	h := newDialogHarness(t, version, kind)
	v := &h.admin.view
	v.HolderName, v.HolderDir = "", ""
	v.Proposed = daemon.OpParams{Device: testJoiner.String()}
	v.Facts = []daemon.OpFact{{Label: daemon.FactDeviceID, Value: testJoiner.String()}}
	if kind == daemon.OpDeviceRevoke {
		v.Facts = append(v.Facts, daemon.OpFact{Label: daemon.FactThisDevice, Value: "no"})
		v.Chosen = []daemon.OpFact{{Label: "Name the device gave itself", Value: "phone"}}
		h.admin.result = daemon.OpResult{Revoked: &daemon.Revoked{}}
		return h
	}
	v.Facts = append(v.Facts, daemon.OpFact{Label: "Asked at", Value: "2026-12-20 10:00 UTC"}, daemon.OpFact{Label: daemon.FactWaiting, Value: "2"})
	h.admin.result = daemon.OpResult{Approving: &daemon.Approving{SAS: testSAS, JoinerName: testJoinerName, JoinerID: testJoiner},
		Approved: &daemon.Approved{DeviceID: testJoiner}}
	return h
}

// deviceResult starts the approval and answers the second form with answers.
// The fake's result then holds only what the second step returns.
func (h *dialogHarness) deviceResult(answers ...func() (*mcp.ElicitResult, error)) *dialogHarness {
	h.answers = append(h.answers, func() (*mcp.ElicitResult, error) { return accept(map[string]any{"answer1": "yes"}), nil })
	for _, a := range answers {
		h.answers = append(h.answers, func() (*mcp.ElicitResult, error) {
			h.admin.mu.Lock()
			h.admin.result.Approving = nil
			h.admin.mu.Unlock()
			return a()
		})
	}
	return h
}

func answers(r *mcp.ElicitResult) func() (*mcp.ElicitResult, error) {
	return func() (*mcp.ElicitResult, error) { return r, nil }
}

func approveSteps(accepted bool) []daemon.OpConfirm {
	return []daemon.OpConfirm{{Digest: testDigest, Dialog: true, Step: 1}, {Digest: testDigest, Dialog: true, Step: 2, Accepted: accepted, SAS: testSAS}}
}

func TestDeviceApproveDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDeviceHarness(t, version, daemon.OpDeviceApprove).deviceResult(answers(accept(map[string]any{"accepted2": "yes"})))
		out, res := h.change()
		if want := (opOut{Status: "done", Outcome: "approved", Device: testJoiner.String()}); res.IsError || out != want {
			t.Fatalf("out %+v, %+v", out, res.Content)
		}
		// The daemon has no view of a started approval, so it is read once.
		if !slices.Equal(h.admin.confirms, approveSteps(true)) || h.admin.views != 1 || len(h.f.declines) != 0 {
			t.Fatalf("confirmed %+v, %d views", h.admin.confirms, h.admin.views)
		}
		first := h.asked[0].Message
		if want := "falar: add device " + testJoiner.String() + " to your account\n" +
			"2 devices wait. Compare the ID with \"This device:\" on the new machine.\n" +
			"Choose No unless you just ran falar login on a machine in front of you."; first != want {
			t.Errorf("first form:\n%s", first)
		}
		for _, secret := range []string{testSAS, testJoinerName} {
			if strings.Contains(first, secret) {
				t.Errorf("the first form holds %q", secret)
			}
		}
		if want := testSAS + "\nName the new device gave itself: \"" + testJoinerName + "\"\nDevice ID: " + testJoiner.String(); h.asked[1].Message != want {
			t.Errorf("second form %q", h.asked[1].Message)
		}
		f1, f2 := formOf(t, h.asked[0]), formOf(t, h.asked[1])
		if len(f1.Properties) != 1 {
			t.Errorf("first form %+v", f1)
		}
		if p := f2.Properties["accepted2"]; len(f2.Properties) != 1 || p.Title != "Has the new device accepted the code 771020?" || p.Default != nil || len(p.OneOf) != 2 ||
			p.OneOf[0].Const != "no" || p.OneOf[0].Title != "No, abort" || p.OneOf[1].Const != "yes" || p.OneOf[1].Title != "Yes, add the device" || !slices.Equal(f2.Required, []string{"accepted2"}) {
			t.Errorf("second form %+v", f2)
		}
	})
}

// Only a yes adds the device, and every other end tells the daemon.
func TestDeviceApproveSecondForm(t *testing.T) {
	const text = "The pairing was aborted; to join, the new device has to run falar login again."
	aborted := opOut{Status: "aborted", Outcome: "aborted", Device: testJoiner.String(), Text: text}
	declined := aborted // for a user who said no
	declined.Status, declined.Text = "declined", "The user said no. Do not prepare it again unless they ask for it."+" "+text
	eachGeneration(t, func(t *testing.T, version string) {
		for name, r := range map[string]*mcp.ElicitResult{
			"no":                 accept(map[string]any{"accepted2": "no"}),
			"decline":            {Action: "decline"},
			"decline with a yes": {Action: "decline", Content: map[string]any{"accepted2": "yes"}},
			"cancel":             {Action: "cancel"},
		} {
			h := newDeviceHarness(t, version, daemon.OpDeviceApprove).deviceResult(answers(r))
			if out, res := h.change(); res.IsError || out != declined || !slices.Equal(h.admin.confirms, approveSteps(false)) {
				t.Errorf("%s: out %+v, confirmed %+v", name, out, h.admin.confirms)
			}
			if h.tools.dialogs.open != "" {
				t.Errorf("%s: the dialog is still open", name)
			}
		}
		h := newDeviceHarness(t, version, daemon.OpDeviceApprove).deviceResult(answers(accept(map[string]any{"accepted2": "yes"})))
		late := h.answers[1]
		h.answers[1] = func() (*mcp.ElicitResult, error) { h.setClock(opExpires); return late() }
		if out, res := h.change(); res.IsError || out != aborted || !slices.Equal(h.admin.confirms, approveSteps(false)) {
			t.Errorf("a yes after the operation expired: %+v, confirmed %+v", out, h.admin.confirms)
		}
		h = newDeviceHarness(t, version, daemon.OpDeviceApprove).deviceResult(answers(accept(map[string]any{"accepted2": "yes"})))
		hooked := h.answers[1]
		h.answers[1] = func() (*mcp.ElicitResult, error) { h.surface.HooksFound = true; return hooked() }
		uncounted := aborted
		uncounted.Text = textHookSince + " " + text
		if out, res := h.change(); res.IsError || out != uncounted || !slices.Equal(h.admin.confirms, approveSteps(false)) {
			t.Errorf("a yes with a hook there: %+v, confirmed %+v", out, h.admin.confirms)
		}
	})
	// The client of the tests refuses to send these.
	for name, r := range map[string]*mcp.ElicitResult{
		"no content":           accept(nil),
		"another word":         accept(map[string]any{"accepted2": "true"}),
		"a boolean":            accept(map[string]any{"accepted2": true}),
		"a stop":               accept(map[string]any{"accepted2": "stop"}),
		"the first form's yes": accept(map[string]any{"answer1": "yes"}),
		"under another key":    nil,
	} {
		const kind = daemon.OpDeviceApprove
		h := newDeviceHarness(t, multiRound, kind)
		cs, state := h.manual()
		_, res := reply(t, cs, kind, state, mcp.InputResponseMap{kind + ".1": accept(map[string]any{"answer1": "yes"})})
		second := mcp.InputResponseMap{kind + ".2": r}
		if r == nil {
			second = mcp.InputResponseMap{kind + ".1": accept(map[string]any{"accepted2": "yes"})}
		}
		if out, _ := reply(t, cs, kind, res.RequestState, second); out != aborted || !slices.Equal(h.admin.confirms, approveSteps(false)) {
			t.Errorf("%s: out %+v, confirmed %+v", name, out, h.admin.confirms)
		}
	}
	t.Run("a form that fails", func(t *testing.T) {
		h := newDeviceHarness(t, oldRound, daemon.OpDeviceApprove).deviceResult(func() (*mcp.ElicitResult, error) { return nil, errors.New("closed") })
		if out, res := h.change(); res.IsError || out != aborted || !slices.Equal(h.admin.confirms, approveSteps(false)) {
			t.Errorf("out %+v, confirmed %+v", out, h.admin.confirms)
		}
	})
	t.Run("a call that ends", func(t *testing.T) {
		h := newDeviceHarness(t, oldRound, daemon.OpDeviceApprove)
		ctx, cancel := context.WithCancel(t.Context())
		over := make(chan struct{})
		defer close(over)
		h.deviceResult(func() (*mcp.ElicitResult, error) { cancel(); <-over; return nil, errors.New("closed") })
		tool, args := toolCall(daemon.OpDeviceApprove)
		_, _ = h.cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		told := func() bool {
			h.admin.mu.Lock()
			defer h.admin.mu.Unlock()
			return slices.Equal(h.admin.confirms, approveSteps(false)) && h.admin.ctxErr == nil
		}
		for end := time.Now().Add(5 * time.Second); !told(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the daemon was not told: %+v, %v", h.admin.confirms, h.admin.ctxErr)
			}
		}
	})
}

func TestDeviceApproveSecondFormFailures(t *testing.T) {
	const abort = ". The pairing was aborted; to join, the new device has to run falar login again."
	eachGeneration(t, func(t *testing.T, version string) {
		for name, c := range map[string]struct {
			err     error
			text    string
			aborted bool
		}{
			"gone":            {&daemonclient.Error{Status: http.StatusNotFound, Text: "no such operation"}, "no such operation", true},
			"a stop":          {&daemonclient.Error{Status: http.StatusConflict, Text: daemon.TextStopped}, daemon.TextStopped, true},
			"not yet landed":  {&daemonclient.Error{Status: http.StatusAccepted, Text: "not confirmed"}, "not confirmed", true},
			"without access":  {&daemonclient.Error{Status: http.StatusBadGateway, Text: "the device was added"}, "the device was added", false},
			"an unknown end":  {&daemonclient.Error{Status: http.StatusInternalServerError, Text: "internal error"}, "internal error", false},
			"a broken answer": {daemonclient.ErrNoDaemon, errNoDeviceOutcome.Error(), false},
		} {
			h := newDeviceHarness(t, version, daemon.OpDeviceApprove)
			h.deviceResult(func() (*mcp.ElicitResult, error) {
				h.admin.confirmErr = c.err
				return accept(map[string]any{"accepted2": "yes"}), nil
			})
			out, res := h.change()
			if c.aborted {
				if want := (opOut{Status: "aborted", Outcome: "aborted", Device: testJoiner.String(), Text: "The device was not approved: " + c.text + abort}); res.IsError || out != want {
					t.Errorf("%s: %+v, %+v", name, out, res.Content)
				}
			} else if !res.IsError || toolText(res) != c.text {
				t.Errorf("%s: %+v", name, res.Content)
			}
		}
	})
}

func TestDeviceDialogFirstForm(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for _, kind := range []string{daemon.OpDeviceApprove, daemon.OpDeviceRevoke} {
			for name, c := range map[string]struct {
				answer *mcp.ElicitResult
				want   daemon.OpDecline
			}{
				"decline": {&mcp.ElicitResult{Action: "decline"}, daemon.OpDecline{}},
				"no":      {accept(map[string]any{"answer1": "no"}), daemon.OpDecline{}},
				"stop":    {accept(map[string]any{"answer1": "stop"}), daemon.OpDecline{Stop: true, Session: self.ID}},
				"cancel":  {&mcp.ElicitResult{Action: "cancel"}, daemon.OpDecline{Cancel: true}},
			} {
				h := newDeviceHarness(t, version, kind).answer(c.answer)
				out, res := h.change()
				want := declined
				if c.want.Stop {
					want = stopped
				}
				if res.IsError || out != want || !slices.Equal(h.f.declines, []opDecline{{testOp, c.want}}) || len(h.admin.confirms) != 0 {
					t.Errorf("%s, %s: %+v, declined %+v", kind, name, out, h.f.declines)
				}
			}
		}
	})
}

func TestDeviceRevokeDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for _, self := range []string{"no", "yes"} {
			h := newDeviceHarness(t, version, daemon.OpDeviceRevoke).answer(accept(map[string]any{"answer1": "yes"}))
			h.admin.view.Facts[1].Value = self
			out, res := h.change()
			if want := (opOut{Status: "done", Outcome: "revoked", Device: testJoiner.String()}); res.IsError || out != want {
				t.Fatalf("out %+v, %+v", out, res.Content)
			}
			if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{{Digest: testDigest, Dialog: true}}) {
				t.Errorf("confirmed %+v", h.admin.confirms)
			}
			if got := strings.HasSuffix(h.asked[0].Message, "\nThis is the device you are on: falar stops working here."); got != (self == "yes") {
				t.Errorf("this device %s: %q", self, h.asked[0].Message)
			}
		}
	})
}

// The second answer counts only for the approval it was asked for.
func TestDeviceApproveReplay(t *testing.T) {
	const kind = daemon.OpDeviceApprove
	h := newDeviceHarness(t, multiRound, kind)
	cs, state := h.manual()
	start := mcp.InputResponseMap{kind + ".1": accept(map[string]any{"answer1": "yes"})}
	_, res := reply(t, cs, kind, state, start)
	if !res.NeedsInput() {
		t.Fatalf("no second form: %+v", res)
	}
	if out, _ := reply(t, cs, kind, state, start); out != unmatched || len(h.admin.confirms) != 1 {
		t.Errorf("the first answer again: %+v, confirmed %+v", out, h.admin.confirms)
	}
	second := mcp.InputResponseMap{kind + ".2": accept(map[string]any{"accepted2": "yes"})}
	if out, _ := reply(t, cs, daemon.OpWithdraw, res.RequestState, second); out != unmatched || len(h.admin.confirms) != 1 {
		t.Errorf("the second answer through another tool: %+v", out)
	}
	h.admin.result.Approving = nil
	if out, _ := reply(t, cs, kind, res.RequestState, second); out.Outcome != "approved" {
		t.Errorf("the second answer: %+v", out)
	}
	if out, _ := reply(t, cs, kind, res.RequestState, second); out != unmatched || len(h.admin.confirms) != 2 {
		t.Errorf("the second answer again: %+v", out)
	}
}

func TestDeviceResultsCarryNoCode(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for name, second := range map[string]func(h *dialogHarness) (*mcp.ElicitResult, error){
			"approved": func(*dialogHarness) (*mcp.ElicitResult, error) {
				return accept(map[string]any{"accepted2": "yes"}), nil
			},
			"aborted": func(*dialogHarness) (*mcp.ElicitResult, error) {
				return accept(map[string]any{"accepted2": "no"}), nil
			},
			"closed": func(*dialogHarness) (*mcp.ElicitResult, error) { return &mcp.ElicitResult{Action: "cancel"}, nil },
			"refused": func(h *dialogHarness) (*mcp.ElicitResult, error) {
				h.admin.confirmErr = &daemonclient.Error{Status: http.StatusConflict, Text: "refused"}
				return accept(map[string]any{"accepted2": "yes"}), nil
			},
			"no daemon": func(h *dialogHarness) (*mcp.ElicitResult, error) {
				h.admin.confirmErr = daemonclient.ErrNoDaemon
				return accept(map[string]any{"accepted2": "yes"}), nil
			},
			"no outcome": func(h *dialogHarness) (*mcp.ElicitResult, error) {
				h.admin.result = daemon.OpResult{}
				return accept(map[string]any{"accepted2": "yes"}), nil
			},
		} {
			h := newDeviceHarness(t, version, daemon.OpDeviceApprove)
			h.deviceResult(func() (*mcp.ElicitResult, error) { return second(h) })
			_, res := h.change()
			b, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range append([]string{testSAS, testJoinerName, testOp, testDigest}, h.states...) {
				if strings.Contains(string(b), s) {
					t.Errorf("%s: the result holds %q: %s", name, s, b)
				}
			}
		}
	})
}
