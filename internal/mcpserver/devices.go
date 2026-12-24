package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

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
	return t.prepareOrResume(ctx, req, toolDeviceChange, kind, daemon.OpParams{Device: in.Device})
}

// askDevice completes r, the first form of a device operation, or returns
// false when v lacks a fact the form states.
func askDevice(v daemon.OpView, r round) (round, bool) {
	id := v.Fact(daemon.FactDeviceID)
	if v.Kind == daemon.OpDeviceApprove {
		waiting, err := strconv.Atoi(v.Fact(daemon.FactWaiting))
		if err != nil || id == "" {
			return round{}, false
		}
		compare := `Compare the ID with the line "This device:" on the new machine.`
		if waiting > 1 {
			compare = fmt.Sprintf(`%d devices wait. Compare the ID with "This device:" on the new machine.`, waiting)
		}
		r.Message = message("falar: add device "+textsafe.Escape(id)+" to your account", compare,
			"Choose No unless you just ran falar login on a machine in front of you.")
		r.Fields = []field{answerField(v, "Start the approval?", "Yes, show me the code")}
		return r, true
	}
	self := v.Fact(daemon.FactThisDevice)
	if id == "" || self == "" || len(v.Chosen) == 0 {
		return round{}, false
	}
	enrolled := 0
	for _, f := range v.Facts {
		if f.Label == daemon.FactEnrolled {
			enrolled++
		}
	}
	line, effect := "ID: "+textsafe.Escape(id), "It can no longer use falar with this account."
	switch {
	case enrolled > 0:
		if self == "yes" {
			line += " (this device)"
		}
		effect = daemon.Plural(enrolled, "device it added with its keys stays active; falar confirm lists it.",
			"devices it added with its keys stay active; falar confirm lists them.")
	case self == "yes":
		effect = "This is the device you are on: falar stops working here."
	}
	const start = "falar: revoke device "
	r.Message = message(start+quotedIn(v.Chosen[0].Value, maxLine-len(start)), line, effect)
	r.Fields = []field{answerField(v, "Revoke the device?", "Yes, revoke it")}
	return r, true
}

// codeRound is the second form of the device approval ap. The code comes
// first and the name is marked as the device's own, since a relay can pose
// as a device whose name reads like a code.
func codeRound(ap daemon.Approving) round {
	const start = "Name the new device gave itself: "
	return round{Key: roundKey(daemon.OpDeviceApprove, 2), Confirm: "accepted2",
		Message: message(textsafe.Escape(ap.SAS), start+quotedIn(ap.JoinerName, maxLine-len(start)), "Device ID: "+ap.JoinerID.String()),
		Fields: []field{{Name: "accepted2", Title: fmt.Sprintf("Has the new device accepted the code %s?", ap.SAS),
			Description: "Only yes adds the device",
			Choices:     []choice{{answerNo, "No, abort"}, {answerYes, "Yes, add the device"}}}}}
}

// finishApproval ends the started approval of o. Only a yes adds the
// device. Everything else aborts the pairing: a no, a closed or failed
// dialog, an answer that came too late, that is none or that a hook may have
// given.
func (t *tools) finishApproval(ctx context.Context, op string, o dialogOp, answers mcp.InputResponseMap, expired bool) (*mcp.CallToolResult, opOut, error) {
	defer t.dialogs.release(op)
	ans, err := readAnswer(answers, codeRound(*o.approving))
	hooked := err == nil && !expired && ans.Run && t.harnessSurface().HooksFound
	if hooked {
		err = errAnswer
	}
	refused := err == nil && !ans.Run
	c := daemon.OpConfirm{Digest: o.view.Digest, Dialog: true, Step: 2, Accepted: err == nil && !expired && ans.Run, SAS: o.approving.SAS}
	if !c.Accepted {
		// The call may have ended with the dialog.
		ctx = context.WithoutCancel(ctx)
	}
	var res daemon.OpResult
	a, err := t.admin()
	if err == nil {
		res, err = a.ConfirmOp(ctx, op, c)
	}
	aborted := opOut{Status: opAborted, Outcome: "aborted", Device: o.approving.JoinerID.String(), Text: textAborted}
	var de *daemonclient.Error
	switch {
	case !c.Accepted:
		// Without a yes no device is added, whatever the daemon answered: it
		// aborts what is left of the approval once the operation expires.
		if refused {
			aborted.Status, aborted.Text = opDeclined, t.textDeclined(false)+" "+textAborted
		}
		if hooked {
			aborted.Text = textHookSince + " " + textAborted
		}
		return nil, aborted, nil
	case errors.As(err, &de) && de.Status != http.StatusInternalServerError && de.Status != http.StatusBadGateway:
		aborted.Text = "The device was not approved: " + de.Text + ". " + textAborted
		return nil, aborted, nil
	case de != nil: // the device may have been added
		return nil, opOut{}, opErr(err)
	case err != nil || res.Approved == nil: // the device may have been added
		return nil, opOut{}, errNoDeviceOutcome
	}
	return nil, opOut{Status: opDone, Outcome: "approved", Device: res.Approved.DeviceID.String()}, nil
}

// textAborted follows every approval that ended without the device.
const textAborted = "The pairing was aborted; to join, the new device has to run falar login again."

var errNoDeviceOutcome = errors.New("the falar daemon did not say what became of the operation; ask the user to run falar devices in a terminal")
