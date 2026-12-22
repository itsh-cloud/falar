package mcpserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/textsafe"
	"falar.dev/falar/protocol/xlink"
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

// The outcomes an operation's Status names.
const (
	opPending  = "pending"
	opDeclined = "declined"
	opDone     = "done"
	opAborted  = "aborted" // a started approval that ended without the user's no
)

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
	if resumes(req) {
		return t.withUnread(ctx)(t.resume(ctx, req, toolLinkChange))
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
	return t.prepare(ctx, req, toolLinkChange, act.kind, params)
}

// prepareOrResume prepares an operation of kind for tool, or goes on with
// the dialog req answers.
func (t *tools) prepareOrResume(ctx context.Context, req *mcp.CallToolRequest, tool, kind string, p daemon.OpParams) (*mcp.CallToolResult, opOut, error) {
	if err := t.bind(ctx, req); err != nil {
		return nil, opOut{}, err
	}
	if resumes(req) {
		return t.withUnread(ctx)(t.resume(ctx, req, tool))
	}
	return t.prepare(ctx, req, tool, kind, p)
}

// prepare prepares an operation of kind for tool and has the user confirm
// it.
func (t *tools) prepare(ctx context.Context, req *mcp.CallToolRequest, tool, kind string, p daemon.OpParams) (*mcp.CallToolResult, opOut, error) {
	op, err := t.c.PrepareOp(ctx, daemon.OpPrepare{Session: t.session().ID, Kind: kind, Params: p})
	if err != nil {
		return nil, opOut{}, opErr(err)
	}
	if kind == daemon.OpWithdraw && !t.withdrawDialog {
		return t.withUnread(ctx)(nil, pendingOut(op), nil)
	}
	return t.withUnread(ctx)(t.confirmOp(ctx, req, tool, op))
}

// withUnread adds the unread count to the final result of an operation.
func (t *tools) withUnread(ctx context.Context) func(*mcp.CallToolResult, opOut, error) (*mcp.CallToolResult, opOut, error) {
	return func(res *mcp.CallToolResult, out opOut, err error) (*mcp.CallToolResult, opOut, error) {
		if res == nil && err == nil {
			out.Unread, out.Notice = t.unread(ctx)
		}
		return res, out, err
	}
}

func isOn(p *bool) bool { return p != nil && *p }

// pendingOut says that p waits for the user, and how only they confirm it.
func pendingOut(p daemon.OpPrepared) opOut {
	return opOut{Status: opPending, Code: p.Code, ExpiresAt: p.ExpiresAt.UTC().Format(time.RFC3339),
		Text: fmt.Sprintf("Only the user confirms this, with falar confirm %s in a terminal of their own, within 10 minutes.", p.Code)}
}

// textUnmatched answers a dialog's answer that belongs to no operation this
// process knows, such as one from before it restarted.
const textUnmatched = "The answer could not be matched to a prepared operation. If one is waiting, only the user confirms it, with falar confirm in a terminal of their own."

// askRound is the form that asks for the operation v shows, or false when
// its kind has none. What the agent proposed stands in the message; every
// yes or no starts as no.
func askRound(v daemon.OpView) (round, bool) {
	r := round{Key: roundKey(v.Kind, 1), Message: header(v), Confirm: "confirm1"}
	label := field{Name: "label1", Title: "Label for this link", Description: "Shown to your agents", Default: v.Proposed.Label}
	files := field{Name: "files1", Bool: true, Title: "Accept files over this link", Description: "The other side may send files to the session"}
	wake := field{Name: "wake1", Bool: true, Title: "Let messages wake the session", Description: "Messages over this link start the session when it is idle"}
	switch v.Kind {
	case daemon.OpLinkInvite:
		r.Fields = []field{label, confirmField("Create the invite", "A one-time invite that links the session above with whoever redeems it")}
	case daemon.OpLinkRedeem:
		r.Fields = []field{{Name: "invite1", Title: "Invite", Description: daemon.TextPasteInvite}, label, files, wake,
			confirmField("Redeem the invite", "Links the session above with the session that sent this invite")}
	case daemon.OpLinkAccept:
		r.Message += "\n" + daemon.TextAskFingerprint
		r.Fields = []field{{Name: "fingerprint1", Title: "Fingerprint they read out", Description: "20 letters and digits; dashes and case do not matter"}, files, wake,
			confirmField("Accept the link", "Messages can go both ways once it is accepted")}
	case daemon.OpLinkScope:
		r.Fields = []field{files, wake, confirmField("Change the scope", "Sets files and wake as chosen here")}
	case daemon.OpLinkRevoke:
		r.Fields = []field{confirmField("End the link", "The other side will see that it ended")}
	case daemon.OpDeviceApprove, daemon.OpDeviceRevoke:
		r = askDevice(v, r)
	case daemon.OpWithdraw:
		r = askWithdraw(v, r)
	default:
		return round{}, false
	}
	r.Fields = append(r.Fields, stopField(1))
	return r, true
}

// confirmField is the field a first form needs a yes in.
func confirmField(title, description string) field {
	return field{Name: "confirm1", Bool: true, Title: title, Description: description}
}

// outcomeRound is the form that shows what only the person may see of the
// outcome res, or false when there is no such thing.
func outcomeRound(v daemon.OpView, res daemon.OpResult, label string) (round, bool) {
	r := round{Key: roundKey(v.Kind, 2)}
	switch {
	case v.Kind == daemon.OpLinkInvite && res.Invite != nil:
		r.Message = head(v) + fmt.Sprintf("\nInvite for link %s, valid until %s. Send it to the other person; it works once:\n\n%s\n\n"+
			"Once they have redeemed it, the link waits for you to accept it.",
			textsafe.Quote(label), res.Invite.ExpiresAt.Local().Format("2006-01-02 15:04"), textsafe.Escape(res.Invite.Invite))
		r.Fields = []field{{Name: "copied2", Bool: true, Title: "I have copied the invite",
			Description: "Until it is redeemed, falar link show in a terminal shows it again"}}
	case v.Kind == daemon.OpLinkRedeem && res.Link != nil:
		r.Message = head(v) + fmt.Sprintf("\nLink %s is active once the other side accepts it.\n\nFingerprint: %s\n%s",
			textsafe.Quote(label), textsafe.Escape(res.Link.Fingerprint), daemon.TextReadFingerprint)
		r.Fields = []field{{Name: "noted2", Bool: true, Title: "I have noted the fingerprint",
			Description: "Until the link is active, falar link show in a terminal shows it again"}}
	default:
		return round{}, false
	}
	return r, true
}

// unseenHint tells the agent how its user sees again what the form after an
// invite or a redemption showed.
func unseenHint(kind, label string) string {
	what := "invite"
	if kind == daemon.OpLinkRedeem {
		what = "fingerprint"
	}
	return fmt.Sprintf("If the user did not see the %s, falar link show %q shows it in a terminal.", what, label)
}

// opErr is toolErr for an operation.
func opErr(err error) error {
	var e *daemonclient.Error
	if errors.As(err, &e) && e.Text == daemon.TextStopped {
		return errors.New("falar is paused by a security alarm, so nothing was changed; falar_status has the reason: " +
			"tell the user, who can also see it with falar status in a terminal")
	}
	return toolErr(err)
}

// looksSecret reports whether label has the form of an invite or a
// fingerprint, which someone may paste into the wrong field.
func looksSecret(label string) bool {
	_, invite := xlink.ParseInvite(label)
	_, fingerprint := xlink.ParseFingerprint(label)
	return invite == nil || errors.Is(invite, xlink.ErrInviteChecksum) || fingerprint == nil
}

// confirmation is what the answer a to v's form tells the daemon, or the
// name of what has the wrong form. That stops here, since the daemon runs an
// operation once, whatever comes of it, and an agent would read the label.
func confirmation(v daemon.OpView, a answer) (c daemon.OpConfirm, invalid string) {
	c = daemon.OpConfirm{Digest: v.Digest, Dialog: true, Label: strings.TrimSpace(a.text("label1")), Files: a.yes("files1"), Wake: a.yes("wake1")}
	if c.Label != v.Proposed.Label && looksSecret(c.Label) {
		return c, "label"
	}
	var err error
	switch v.Kind {
	case daemon.OpLinkRedeem:
		c.Invite = a.text("invite1")
		if _, err = xlink.ParseInvite(c.Invite); err != nil {
			return c, "invite"
		}
	case daemon.OpLinkAccept:
		if c.Fingerprint, err = xlink.ParseFingerprint(a.text("fingerprint1")); err != nil {
			return c, "fingerprint"
		}
	case daemon.OpDeviceApprove:
		c.Step = 1
	case daemon.OpWithdraw:
		invalid = withdrawEntries(v, a, &c)
		return c, invalid
	}
	return c, ""
}

// outcome is what the agent learns of the operation v shows once it ran.
func outcome(v daemon.OpView, c daemon.OpConfirm, res daemon.OpResult) (opOut, error) {
	out := opOut{Status: opDone}
	switch {
	case v.Kind == daemon.OpLinkInvite && res.Invite != nil:
		out.Link, out.State = cmp.Or(c.Label, v.Proposed.Label), daemon.LinkInvited
		out.ExpiresAt = res.Invite.ExpiresAt.UTC().Format(time.RFC3339)
	case v.Kind == daemon.OpDeviceRevoke && res.Revoked != nil:
		out.Outcome, out.Device = "revoked", v.Proposed.Device
	case v.Kind == daemon.OpWithdraw && res.Withdrawn != nil:
		out.ReceivedAt, out.DeleteAt = res.Withdrawn.ReceivedAt.UTC().Format(time.RFC3339), res.Withdrawn.DeleteAt.UTC().Format(time.RFC3339)
	case v.Kind == daemon.OpDeviceApprove, v.Kind == daemon.OpDeviceRevoke:
		return opOut{}, errNoDeviceOutcome
	case v.Kind == daemon.OpWithdraw:
		return opOut{}, errors.New(placeholderWithdrawNoWithdrawal)
	case res.Link == nil:
		return opOut{}, errors.New("the falar daemon did not say what became of the operation; falar_links shows the links")
	default:
		out.Link, out.State = res.Link.Label, res.Link.State
		if v.Kind == daemon.OpLinkScope {
			out.FilesIn, out.Wake = &res.Link.FilesIn, &res.Link.Wake
		}
	}
	return out, nil
}
