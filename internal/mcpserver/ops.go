package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"falar.dev/falar/internal/daemon"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type linkChangeIn struct {
	Action  string `json:"action" jsonschema:"invite, redeem, accept, scope or revoke"`
	Label   string `json:"label,omitempty" jsonschema:"for invite and redeem: the label you propose for the new link, 1 to 32 letters, digits, spaces, dots, underscores or dashes; your user can choose another"`
	Link    string `json:"link,omitempty" jsonschema:"for accept, scope and revoke: the link's label from falar_links"`
	FilesIn *bool  `json:"files_in,omitempty" jsonschema:"for redeem and scope: whether you propose that the other side may send files; left out, redeem proposes no and scope keeps the link's current value"`
	Wake    *bool  `json:"wake,omitempty" jsonschema:"for redeem and scope: whether you propose that messages over the link wake this session when it is idle; left out, redeem proposes no and scope keeps the link's current value"`
}

// opOut is the outcome of a prepared operation: pending with the code the
// user confirms it by, done, or declined. It never holds what only the
// user may see, nor the ID of an invited link, which is enough to spoil
// the invite.
type opOut struct {
	Status     string `json:"status"`
	Code       string `json:"code,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	Text       string `json:"text,omitempty"`
	Link       string `json:"link,omitempty"`
	State      string `json:"state,omitempty"`
	FilesIn    *bool  `json:"files_in,omitempty"`
	Wake       *bool  `json:"wake,omitempty"`
	Device     string `json:"device,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	ReceivedAt string `json:"received_at,omitempty"`
	DeleteAt   string `json:"delete_at,omitempty"`
	Unread     int    `json:"unread"`
	Notice     string `json:"notice,omitempty"`
}

const opPending = "pending"

// linkActions are the actions of falar_link_change. An action takes a link
// or a label, and a proposed scope only with scope; takes says so.
var linkActions = map[string]struct {
	kind        string
	link, scope bool
	takes       string
}{
	"invite": {daemon.OpLinkInvite, false, false, "invite takes only label; your user chooses what to let in when they accept the link"},
	"redeem": {daemon.OpLinkRedeem, false, true, "redeem takes label, files_in and wake"},
	"accept": {daemon.OpLinkAccept, true, false, "accept takes only link; your user chooses what to let in"},
	"scope":  {daemon.OpLinkScope, true, true, "scope takes link and at least one of files_in and wake"},
	"revoke": {daemon.OpLinkRevoke, true, false, "revoke takes only link"},
}

// linkChange prepares a link operation. It takes effect only once the user
// confirms it.
func (t *tools) linkChange(ctx context.Context, req *mcp.CallToolRequest, in linkChangeIn) (*mcp.CallToolResult, opOut, error) {
	if err := t.bind(ctx, req); err != nil {
		return nil, opOut{}, err
	}
	act, ok := linkActions[in.Action]
	switch {
	case !ok:
		return nil, opOut{}, errors.New("action is one of invite, redeem, accept, scope and revoke")
	case act.link != (in.Link != ""), act.link == (in.Label != ""),
		!act.scope && (isOn(in.FilesIn) || isOn(in.Wake)), act.kind == daemon.OpLinkScope && in.FilesIn == nil && in.Wake == nil:
		return nil, opOut{}, errors.New(act.takes)
	}
	params := daemon.OpParams{Label: in.Label, Link: in.Link}
	if act.scope {
		params.Files, params.Wake = in.FilesIn, in.Wake
	}
	p, err := t.c.PrepareOp(ctx, daemon.OpPrepare{Session: t.session().ID, Kind: act.kind, Params: params})
	if err != nil {
		return nil, opOut{}, toolErr(err)
	}
	out := pendingOut(p)
	out.Unread, out.Notice = t.unread(ctx)
	return nil, out, nil
}

func isOn(p *bool) bool { return p != nil && *p }

// pendingOut says that p waits for the user, and how only they confirm it.
func pendingOut(p daemon.OpPrepared) opOut {
	return opOut{Status: opPending, Code: p.Code, ExpiresAt: p.ExpiresAt.UTC().Format(time.RFC3339),
		Text: fmt.Sprintf("Only the user confirms this, with falar confirm %s in a terminal of their own, within 10 minutes.", p.Code)}
}
