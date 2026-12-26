package mcpserver

import (
	"reflect"
	"testing"

	"falar.dev/falar/internal/daemon"
)

func TestWithdrawAlwaysCodePath(t *testing.T) {
	f := &fakeDaemon{}
	cs := connect(t, f)
	if tool := listedTool(t, cs, "falar_withdraw"); tool.Meta["anthropic/requiresUserInteraction"] != true {
		t.Errorf("meta %v", tool.Meta)
	}
	var out opOut
	res := callTool(t, cs, "falar_withdraw", nil, &out)
	want := opOut{Status: opPending, Code: "L-K7Q2", ExpiresAt: "2026-12-20T11:10:00+01:00",
		Text: "Only the user confirms this, with falar confirm L-K7Q2 in a terminal of their own, outside any program an agent runs in, within 10 minutes."}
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

// TestWithdrawNoDialog: not even where any other operation gets one.
func TestWithdrawNoDialog(t *testing.T) {
	eachGeneration(t, func(t *testing.T, version string) {
		h := newDialogHarness(t, version, daemon.OpWithdraw)
		if out, res := h.change(); res.IsError || out != pendingWithCode || len(h.asked) != 0 || h.admin.views != 0 {
			t.Errorf("out %+v, %d dialogs, %d views", out, len(h.asked), h.admin.views)
		}
	})
	if _, ok := askRound(daemon.OpView{Kind: daemon.OpWithdraw}); ok {
		t.Error("a form for a withdrawal")
	}
}
