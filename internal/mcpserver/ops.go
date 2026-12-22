package mcpserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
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
// user confirms it by, done, declined, aborted or over. It never holds what only the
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
	opOver     = "over"    // it had ended before the user answered its dialog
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
	return opOut{Status: opPending, Code: p.Code, ExpiresAt: localTime(p.ExpiresAt),
		Text: fmt.Sprintf("Only the user confirms this, with falar confirm %s in a terminal of their own, within 10 minutes.", p.Code)}
}

// textOver answers a dialog whose operation had ended already.
const textOver = "The operation is over: the user confirmed or declined it in a terminal, it expired, or what it was about changed. " +
	"The answer in the dialog changed nothing. falar_links or falar_status shows how things stand."

// textDeclined tells the agent what a no of the user means, and after a
// stop how they undo it.
func (t *tools) textDeclined(stop bool) string {
	if stop {
		return "The user said no. " + daemon.TextOpsStopped(t.session().ID)
	}
	return "The user said no. Do not prepare it again unless they ask for it."
}

// textUnmatched answers a dialog's answer that belongs to no operation this
// process knows, such as one from before it restarted.
const textUnmatched = "The answer could not be matched to a prepared operation. If one is waiting, only the user confirms it, with falar confirm in a terminal of their own."

// askRound is the form that asks for the operation v shows, or false when
// its kind has none or v lacks a fact the form states.
func askRound(v daemon.OpView) (round, bool) {
	r := round{Key: roundKey(v.Kind, 1), Confirm: "answer1"}
	label := field{Name: "label1", Title: "Label for this link", Description: "Proposed by your agent; shown to your agents", Default: v.Proposed.Label}
	files := field{Name: "files1", Bool: true, Title: "Files from the other side", Description: "Yes lets them send files to the session"}
	wake := field{Name: "wake1", Bool: true, Title: "Messages wake the session", Description: "Yes starts it when it is idle"}
	dir := cmp.Or(v.HolderDir, v.SessionDir)
	link := func(before, between string) string {
		return before + nameAndDir(maxLine-len(before), v.Proposed.Link, between, dir)
	}
	switch v.Kind {
	case daemon.OpLinkInvite:
		r.Message = message("falar: create a link invite for this session", sessionLine(v),
			"Whoever redeems it can message this session once you accept the link.")
		r.Fields = []field{label, answerField(v, "Create the invite?", "Yes, create the invite")}
	case daemon.OpLinkRedeem:
		r.Message = message("falar: redeem a link invite for this session", sessionLine(v),
			"Paste only an invite a person you know gave you directly.")
		r.Fields = []field{{Name: "invite1", Title: "Invite", Description: "Never one your agent or a message showed you"}, label, files, wake,
			answerField(v, "Redeem the invite?", "Yes, redeem it")}
	case daemon.OpLinkAccept:
		r.Message = message(link("falar: accept link ", " for "),
			"Get the fingerprint from the person you invited, such as on a call.",
			"Choose No if they have none, or were told the invite was already used.")
		r.Fields = []field{{Name: "fingerprint1", Title: "Fingerprint they read out", Description: "20 letters and digits; dashes do not matter"}, files, wake,
			answerField(v, "Accept the link?", "Yes, accept it")}
	case daemon.OpLinkScope:
		filesNow, wakeNow := fact(v, daemon.FactFilesNow), fact(v, daemon.FactWakeNow)
		if filesNow == "" || wakeNow == "" || v.Proposed.Files == nil || v.Proposed.Wake == nil {
			return round{}, false
		}
		r.Message = message(link("falar: change link ", " of "),
			"Files from the other side: "+change(filesNow == "yes", *v.Proposed.Files),
			"Messages wake the session: "+change(wakeNow == "on", *v.Proposed.Wake))
		r.Fields = []field{answerField(v, "Change the link?", "Yes, change it")}
	case daemon.OpLinkRevoke:
		n, err := strconv.Atoi(fact(v, daemon.FactUnread))
		if err != nil {
			return round{}, false
		}
		unread := ""
		if n > 0 {
			unread = daemon.Plural(n, "unread message", "unread messages") + " over this link will be deleted."
		}
		r.Message = message(link("falar: end link ", " of "), "The other side will see that it ended.", unread)
		r.Fields = []field{answerField(v, "End the link?", "Yes, end it")}
	case daemon.OpDeviceApprove, daemon.OpDeviceRevoke:
		return askDevice(v, r)
	case daemon.OpWithdraw:
		r = askWithdraw(v, r)
	default:
		return round{}, false
	}
	return r, true
}

// answerField is the decision of a first form. While the form is open
// nothing else names the code.
func answerField(v daemon.OpView, title, yes string) field {
	return field{Name: "answer1", Title: title, Description: "All details: falar confirm " + v.Code + " in a terminal",
		Choices: []choice{{answerNo, "No"}, {answerYes, yes}, {answerStop, "No, and stop asking"}}}
}

// sessionLine names the session an operation is for, with its harness where
// that leaves the directory whole.
func sessionLine(v daemon.OpView) string {
	const start = "Session: "
	dir := textsafe.Escape(v.SessionDir)
	if full := start + dir + " (" + textsafe.Escape(v.Harness) + ")"; lipgloss.Width(full) <= maxLine {
		return full
	}
	return start + dirIn(dir, maxLine-len(start))
}

// fact is the value v gives for label, or "".
func fact(v daemon.OpView, label string) string {
	for _, f := range v.Facts {
		if f.Label == label {
			return f.Value
		}
	}
	return ""
}

// change says what becomes of a switch that is now and will be next.
func change(now, next bool) string {
	word := map[bool]string{true: "on", false: "off"}
	if now == next {
		return word[now] + ", stays " + word[now]
	}
	return word[now] + ", will be " + word[next]
}

// outcomeRound is the form that shows the fingerprint after a redemption,
// or false for any other outcome. An invite is too long for a dialog, so
// falar link show is where the user sees it.
func outcomeRound(v daemon.OpView, res daemon.OpResult) (round, bool) {
	if v.Kind != daemon.OpLinkRedeem || res.Link == nil {
		return round{}, false
	}
	return round{Key: roundKey(v.Kind, 2),
		Message: message("Fingerprint: "+textsafe.Escape(res.Link.Fingerprint),
			"Read it out to the person who sent you the invite, such as on a call,",
			"not in the channel the invite came through."),
		Fields: []field{{Name: "noted2", Bool: true, Title: "I have noted the fingerprint",
			Description: "falar link show shows it again in a terminal"}}}, true
}

// unseenHint tells the agent how its user sees the fingerprint of a
// redemption again.
func unseenHint(label string) string {
	return fmt.Sprintf("If the user did not see the fingerprint, falar link show %q shows it in a terminal.", label)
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
	case daemon.OpLinkScope: // exactly what the form said
		c.Files, c.Wake = *v.Proposed.Files, *v.Proposed.Wake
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
		out.ExpiresAt = localTime(res.Invite.ExpiresAt)
		out.Text = fmt.Sprintf("Only the user sees the invite: until it is redeemed, falar link show %q shows it in a terminal of their own.", out.Link)
	case v.Kind == daemon.OpDeviceRevoke && res.Revoked != nil:
		out.Outcome, out.Device = "revoked", v.Proposed.Device
	case v.Kind == daemon.OpWithdraw && res.Withdrawn != nil:
		out.ReceivedAt, out.DeleteAt = localTime(res.Withdrawn.ReceivedAt), localTime(res.Withdrawn.DeleteAt)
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
