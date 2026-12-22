package mcpserver

import (
	"context"
	"errors"

	"falar.dev/falar/internal/daemon"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// askFirst makes Claude Code ask its user before each call of a tool, in
// every permission mode.
var askFirst = mcp.Meta{"anthropic/requiresUserInteraction": true}

type deviceChangeIn struct {
	Action string `json:"action" jsonschema:"approve or revoke"`
	Device string `json:"device,omitempty" jsonschema:"the device's ID; for approve the one your user named, left out only when they named none"`
}

// deviceChange prepares a device operation. It takes effect only once the
// user confirms it.
func (t *tools) deviceChange(ctx context.Context, req *mcp.CallToolRequest, in deviceChangeIn) (*mcp.CallToolResult, opOut, error) {
	kind := daemon.OpDeviceApprove
	switch {
	case in.Action == "revoke" && in.Device == "":
		return nil, opOut{}, errors.New("revoke takes the device's ID")
	case in.Action == "revoke":
		kind = daemon.OpDeviceRevoke
	case in.Action != "approve":
		return nil, opOut{}, errors.New("action is one of approve and revoke")
	}
	return t.prepare(ctx, req, kind, daemon.OpParams{Device: in.Device})
}

// prepare prepares an operation of kind that the user confirms by its code.
func (t *tools) prepare(ctx context.Context, req *mcp.CallToolRequest, kind string, p daemon.OpParams) (*mcp.CallToolResult, opOut, error) {
	if err := t.bind(ctx, req); err != nil {
		return nil, opOut{}, err
	}
	op, err := t.c.PrepareOp(ctx, daemon.OpPrepare{Session: t.session().ID, Kind: kind, Params: p})
	if err != nil {
		return nil, opOut{}, toolErr(err)
	}
	out := pendingOut(op)
	out.Unread, out.Notice = t.unread(ctx)
	return nil, out, nil
}
