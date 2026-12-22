package mcpserver

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/api"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestWithdrawAlwaysCodePath(t *testing.T) {
	f := &fakeDaemon{}
	cs := connect(t, f)
	if tool := listedTool(t, cs, "falar_withdraw"); tool.Meta["anthropic/requiresUserInteraction"] != true {
		t.Errorf("meta %v", tool.Meta)
	}
	var out opOut
	res := callTool(t, cs, "falar_withdraw", nil, &out)
	want := opOut{Status: opPending, Code: "L-K7Q2", ExpiresAt: "2026-12-20T10:10:00Z",
		Text: "Only the user confirms this, with falar confirm L-K7Q2 in a terminal of their own, within 10 minutes."}
	if res.IsError || out != want {
		t.Fatalf("out %+v, %+v", out, res.Content)
	}
	if !reflect.DeepEqual(f.prepares, []daemon.OpPrepare{{Session: self.ID, Kind: daemon.OpWithdraw}}) {
		t.Fatalf("prepared %+v", f.prepares)
	}
	// An agent can pass neither a name nor an address.
	f.prepares = nil
	if res := callTool(t, cs, "falar_withdraw", map[string]any{"email": "eve@example.org"}, nil); !res.IsError || len(f.prepares) != 0 {
		t.Fatalf("with an address: %+v, prepared %+v", res.Content, f.prepares)
	}
}

const testReceipt = "eve@example.org"

func newWithdrawHarness(t *testing.T, version, receipt string) *dialogHarness {
	h := newDialogHarness(t, version, daemon.OpWithdraw)
	h.tools.withdrawDialog = true
	v := &h.admin.view
	v.HolderName, v.HolderDir, v.Proposed = "", "", daemon.OpParams{}
	v.Facts = []daemon.OpFact{{Label: "Contract", Value: "falar account x at relay.example"}, {Label: daemon.FactReceipt, Value: receipt}}
	h.admin.result = daemon.OpResult{Withdrawn: &api.Withdrawn{ReceivedAt: opExpires, DeleteAt: opExpires.Add(72 * time.Hour), ReceiptTo: testReceipt}}
	return h
}

// The dialog stays off until its texts are approved.
func TestWithdrawNoDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newWithdrawHarness(t, version, testReceipt)
		h.tools.withdrawDialog = h.newTools().withdrawDialog
		if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.asked) != 0 || h.admin.views != 0 {
			t.Errorf("out %+v, %d dialogs, %d views", out, len(h.asked), h.admin.views)
		}
	})
}

func TestWithdrawDialogPathBuilt(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		for receipt, fields := range map[string]string{testReceipt: "name1 confirm1 stop1", daemon.NoReceipt: "name1 email1 confirm1 stop1"} {
			content := map[string]any{"name1": "Eve", "confirm1": true}
			want := daemon.OpConfirm{Digest: testDigest, Dialog: true, Name: "Eve"}
			if receipt == daemon.NoReceipt {
				content["email1"], want.Email = testReceipt, testReceipt
			}
			h := newWithdrawHarness(t, version, receipt).answer(accept(content))
			out, res := h.change()
			if done := (opOut{Status: "done", ReceivedAt: "2026-12-20T10:10:00Z", DeleteAt: "2026-12-23T10:10:00Z"}); res.IsError || out != done {
				t.Fatalf("out %+v, %+v", out, res.Content)
			}
			if !slices.Equal(h.admin.confirms, []daemon.OpConfirm{want}) {
				t.Errorf("confirmed %+v", h.admin.confirms)
			}
			r, _ := askRound(h.admin.view)
			if got := fieldNames(r); got != fields || !strings.Contains(r.Message, placeholderWithdrawText) {
				t.Errorf("receipt %q: fields %q, message %q", receipt, got, r.Message)
			}
		}
		for _, a := range []*mcp.ElicitResult{{Action: "cancel"}, {Action: "decline"}, accept(map[string]any{"confirm1": false})} {
			h := newWithdrawHarness(t, version, testReceipt).answer(a)
			if out, res := h.change(); res.IsError || out != (opOut{Status: "declined"}) || len(h.f.declines) != 1 || len(h.admin.confirms) != 0 {
				t.Errorf("%s: %+v", a.Action, out)
			}
		}
	})
}

func TestWithdrawResultsCarryNoName(t *testing.T) {
	const name = "Eve Example"
	eachGeneration(t, func(t *testing.T, version string) {
		yes := map[string]any{"name1": name, "email1": testReceipt, "confirm1": true}
		for ending, c := range map[string]struct {
			content map[string]any
			err     error
			want    string // in the result
			sent    bool
		}{
			"done":         {yes, nil, `"done"`, true},
			"no name":      {map[string]any{"name1": name + "\n", "email1": testReceipt, "confirm1": true}, nil, "not a valid name", false},
			"no address":   {map[string]any{"name1": name, "email1": testReceipt + "@", "confirm1": true}, nil, "not a valid receipt address", false},
			"none entered": {map[string]any{"name1": name, "confirm1": true}, nil, "not a valid receipt address", false},
			"refused":      {yes, &daemonclient.Error{Status: http.StatusForbidden, Text: daemon.TextRefused}, "L-K7Q2", true},
			"no answer":    {yes, &daemonclient.Error{Status: http.StatusGatewayTimeout, Text: "the connection failed"}, placeholderWithdrawMayHaveGone, true},
			"no daemon":    {yes, daemonclient.ErrNoDaemon, placeholderWithdrawMayHaveGone, true},
		} {
			h := newWithdrawHarness(t, version, daemon.NoReceipt).answer(accept(c.content))
			h.admin.confirmErr = c.err
			_, res := h.change()
			b, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), c.want) || (len(h.admin.confirms) == 1) != c.sent {
				t.Errorf("%s: %s, confirmed %+v", ending, b, h.admin.confirms)
			}
			for _, s := range []string{name, testReceipt, testOp, testDigest} {
				if strings.Contains(string(b), s) {
					t.Errorf("%s: the result holds %q: %s", ending, s, b)
				}
			}
		}
	})
}
