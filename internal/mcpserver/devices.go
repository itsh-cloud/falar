package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/textsafe"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const toolDeviceChange = "falar_device_change"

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
	case resumes(req): // the arguments are not read
	case in.Action == "revoke" && in.Device == "":
		return nil, opOut{}, errors.New("revoke takes the device's ID")
	case in.Action == "revoke":
		kind = daemon.OpDeviceRevoke
	case in.Action != "approve":
		return nil, opOut{}, errors.New("action is one of approve and revoke")
	}
	return t.prepare(ctx, req, toolDeviceChange, kind, daemon.OpParams{Device: in.Device})
}

// prepare prepares an operation of kind for tool and has the user confirm
// it, or goes on with the dialog req answers.
func (t *tools) prepare(ctx context.Context, req *mcp.CallToolRequest, tool, kind string, p daemon.OpParams) (*mcp.CallToolResult, opOut, error) {
	if err := t.bind(ctx, req); err != nil {
		return nil, opOut{}, err
	}
	if resumes(req) {
		return t.withUnread(ctx)(t.resume(ctx, req, tool))
	}
	op, err := t.c.PrepareOp(ctx, daemon.OpPrepare{Session: t.session().ID, Kind: kind, Params: p})
	if err != nil {
		return nil, opOut{}, opErr(err)
	}
	if kind == daemon.OpWithdraw && !t.withdrawDialog {
		return t.withUnread(ctx)(nil, pendingOut(op), nil)
	}
	return t.withUnread(ctx)(t.confirmOp(ctx, req, tool, op))
}

// askDevice completes r, the first form of a device operation.
func askDevice(v daemon.OpView, r round) round {
	if v.Kind == daemon.OpDeviceRevoke {
		if slices.Contains(v.Facts, daemon.OpFact{Label: daemon.FactThisDevice, Value: "yes"}) {
			r.Message += "\n" + daemon.TextRevokeSelf
		}
		r.Fields = []field{{Name: "confirm1", Bool: true, Title: "Revoke the device", Description: "It can no longer use falar with this account"}}
		return r
	}
	r.Message += "\nApprove only the device you are setting up, by its ID. Compare the ID with the line \"This device:\" on the new machine. " +
		"Decline unless you just ran falar login on a machine in front of you."
	r.Confirm = "start1"
	r.Fields = []field{{Name: "start1", Bool: true, Title: "Start the approval", Description: "The next form shows the code to compare; nothing is added before that"}}
	return r
}

// codeRound is the second form of the device approval v shows. The code
// comes first and the name last, isolated and marked as the device's own,
// since a relay can pose as a device whose name reads like a code.
func codeRound(v daemon.OpView, ap daemon.Approving) round {
	return round{Key: roundKey(v.Kind, 2), Confirm: "accepted2",
		Message: fmt.Sprintf("%s\nName the new device gave itself: \"\u2068%s\u2069\"\nDevice ID: %s\n\n%s",
			textsafe.Escape(ap.SAS), textsafe.Escape(ap.JoinerName), ap.JoinerID, head(v)),
		Fields: []field{{Name: "accepted2", Bool: true, Title: fmt.Sprintf("Has the device showing %s accepted it?", ap.SAS),
			Description: "Yes adds the device to your account. Anything else aborts the pairing"}}}
}

// finishApproval ends the started approval of o. Only a yes adds the
// device. Everything else aborts the pairing: a no, a closed or failed
// dialog, an answer that came too late or that is none.
func (t *tools) finishApproval(ctx context.Context, op string, o dialogOp, answers mcp.InputResponseMap, expired bool) (*mcp.CallToolResult, opOut, error) {
	defer t.dialogs.release(op)
	ans, err := readAnswer(answers, codeRound(o.view, *o.approving))
	c := daemon.OpConfirm{Digest: o.view.Digest, Dialog: true, Step: 2, Accepted: err == nil && !expired && ans.Run}
	if !c.Accepted {
		// The call may have ended with the dialog.
		ctx = context.WithoutCancel(ctx)
	}
	var res daemon.OpResult
	a, err := t.admin()
	if err == nil {
		res, err = a.ConfirmOp(ctx, op, c)
	}
	switch {
	case !c.Accepted:
		// Without a yes no device is added, whatever the daemon answered: it
		// aborts what is left of the approval once the operation expires.
		return nil, opOut{Status: opDeclined, Outcome: "aborted", Device: o.approving.JoinerID.String()}, nil
	case errors.As(err, new(*daemonclient.Error)):
		return nil, opOut{}, opErr(err)
	case err != nil || res.Approved == nil: // the device may have been added
		return nil, opOut{}, errNoDeviceOutcome
	}
	return nil, opOut{Status: opDone, Outcome: "approved", Device: res.Approved.DeviceID.String()}, nil
}

var errNoDeviceOutcome = errors.New("the falar daemon did not say what became of the operation; ask the user to run falar devices in a terminal")
