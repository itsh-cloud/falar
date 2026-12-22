package mcpserver

import (
	"reflect"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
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
