package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/api"
)

// listOps lists the operations that wait for the user, on the terminal like
// everything falar confirm shows.
func (c *CLI) listOps(ctx context.Context) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	a, err := c.admin()
	if err != nil {
		return err
	}
	list, err := a.Ops(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		term.Printf("No operations wait for you.\n")
		return nil
	}
	tb := newTable(column{head: "CODE"}, column{head: "OPERATION"}, column{head: "DIRECTORY"}, column{head: "HARNESS"},
		column{head: "PREPARED"}, column{head: "EXPIRES"})
	for _, v := range list {
		tb.add(styledTxt(roleHi, v.Code), txt(v.Title()), txt(v.SessionDir), txt(v.Harness), txt(c.when(v.PreparedAt)), txt(c.stamp(v.ExpiresAt)))
	}
	term.Printf("%s\nLook at one and confirm it with falar confirm CODE.\n", tb.render(termStyles(term)))
	return nil
}

// confirm shows the operation an agent prepared under code and runs it once
// the user has answered what the matching command asks. A no declines it.
func (c *CLI) confirm(ctx context.Context, code string) error {
	ref, err := daemon.ParseOpCode(code)
	if err != nil {
		return fmt.Errorf("%s is %w", quote(code), err)
	}
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	a, err := c.admin()
	if err != nil {
		return err
	}
	v, err := a.OpView(ctx, ref)
	if err != nil {
		return err
	}
	c.writeOpView(term, v)
	switch v.Kind {
	case daemon.OpProjectInvite, daemon.OpProjectRedeem, daemon.OpProjectAccept, daemon.OpProjectAdd, daemon.OpProjectScope, daemon.OpProjectEnd:
		return c.confirmProject(ctx, term, a, v)
	case daemon.OpDeviceApprove:
		return confirmApproval(ctx, term, a, v)
	case daemon.OpDeviceRevoke:
		return c.confirmRevoke(ctx, term, a, v)
	case daemon.OpWithdraw:
		return c.confirmWithdrawal(ctx, term, a, v)
	}
	r, err := c.askOp(ctx, term, a, v)
	if err != nil {
		return declineOnNo(ctx, a, v, err)
	}
	r.Digest = v.Digest
	res, err := a.ConfirmOp(ctx, v.ID, r)
	if err != nil {
		return err
	}
	return c.writeOpResult(term, v.Kind, r, res)
}

// decline ends v after a no. One that is gone already needs none.
func decline(ctx context.Context, a adminAPI, v daemon.OpView) error {
	err := a.DeclineOp(ctx, v.ID, daemon.OpDecline{})
	if notFound(err) {
		return nil
	}
	return err
}

// declineOnNo declines v when err, the end of its questions, is a no.
func declineOnNo(ctx context.Context, a adminAPI, v daemon.OpView, err error) error {
	if errors.Is(err, errNothingChanged) {
		return cmp.Or(decline(ctx, a, v), err)
	}
	return err
}

// confirmApproval asks whether to start the device approval v and runs its
// two steps as falar devices approve does: the first shows the code, the
// second takes the answer. Once started, any end but a yes has the daemon
// abort the pairing.
func confirmApproval(ctx context.Context, t terminal, a adminAPI, v daemon.OpView) error {
	t.Printf("Compare the ID with the line \"This device:\" on the new machine.\n%s\n",
		termStyles(t).warn("Say no unless you just ran falar login on a machine in front of you."))
	if err := requireYes(ctx, t, "Start the approval?"); err != nil {
		return declineOnNo(ctx, a, v, err)
	}
	res, err := a.ConfirmOp(ctx, v.ID, daemon.OpConfirm{Digest: v.Digest, Step: 1})
	if err != nil {
		return err
	}
	if res.Approving == nil {
		return errNoDeviceOutcome
	}
	r := daemon.OpConfirm{Digest: v.Digest, Step: 2, Accepted: askAccepted(ctx, t, *res.Approving), SAS: res.Approving.SAS}
	if !r.Accepted {
		_, err := a.ConfirmOp(context.WithoutCancel(ctx), v.ID, r)
		return approvalCancelled(err)
	}
	done, err := a.ConfirmOp(ctx, v.ID, r)
	if err != nil {
		return err
	}
	if done.Approved == nil {
		return errNoDeviceOutcome
	}
	printAdded(t, *res.Approving, *done.Approved)
	return nil
}

// confirmRevoke asks what falar devices revoke asks. The daemon refuses the
// answer when the devices changed since the view.
func (c *CLI) confirmRevoke(ctx context.Context, t terminal, a adminAPI, v daemon.OpView) error {
	devs, err := a.Devices(ctx)
	if err != nil {
		return err
	}
	d, err := resolveDevice(v.Proposed.Device, devs, false)
	if err != nil {
		return err
	}
	named, err := c.askRevoke(ctx, t, devs, d)
	if err != nil {
		return declineOnNo(ctx, a, v, err)
	}
	res, err := a.ConfirmOp(ctx, v.ID, daemon.OpConfirm{Digest: v.Digest})
	if err != nil {
		return err
	}
	if res.Revoked == nil {
		return errNoDeviceOutcome
	}
	printDeviceRevoked(t, named)
	return nil
}

// confirmWithdrawal asks and says what falar withdraw does; only the
// request goes through the prepared operation. The daemon refuses it when
// the account changed since the view.
func (c *CLI) confirmWithdrawal(ctx context.Context, t terminal, a adminAPI, v daemon.OpView) error {
	creds, err := c.withdrawLogin(t)
	if err != nil {
		return err
	}
	acct, err := a.Account(ctx)
	if err != nil {
		return withdrawalUnsent(t, err)
	}
	req, ok, err := askWithdrawal(ctx, t, acct, creds, c.withdrawalPlan(ctx, a))
	if err != nil {
		return err
	}
	if !ok {
		return cmp.Or(decline(ctx, a, v), errShown)
	}
	res, err := a.ConfirmOp(ctx, v.ID, daemon.OpConfirm{Digest: v.Digest, Name: req.Name, Email: req.Email})
	if err == nil && res.Withdrawn == nil {
		err = errors.New("no outcome")
	}
	var w api.Withdrawn
	if err == nil {
		w = *res.Withdrawn
	}
	return c.reportWithdrawal(ctx, t, w, err, cmp.Or(acct.Email, req.Email))
}

// confirmProject asks and says what the falar project command of v's kind
// does. A no declines v.
func (c *CLI) confirmProject(ctx context.Context, t terminal, a adminAPI, v daemon.OpView) error {
	var p daemon.ProjectInfo // stays zero for an invite and a redemption, which name none
	if v.Kind != daemon.OpProjectInvite && v.Kind != daemon.OpProjectRedeem {
		list, err := a.Projects(ctx)
		if err != nil {
			return err
		}
		id := v.Fact(daemon.FactProjectID)
		if id == "" {
			return errors.New("the falar daemon did not say which project this is about, so nothing was changed")
		}
		if p, err = resolveProject(id, list); err != nil {
			return err
		}
	}
	r, err := askProjectOp(ctx, t, v, p)
	if err != nil {
		return declineOnNo(ctx, a, v, err)
	}
	r.Digest = v.Digest
	res, err := a.ConfirmOp(ctx, v.ID, r)
	if err != nil {
		return err
	}
	switch {
	case v.Kind == daemon.OpProjectInvite && res.ProjectInvite != nil:
		c.printProjectInvited(t, r.Label, *res.ProjectInvite)
	case res.Project == nil:
		return errors.New("the falar daemon did not say what became of the operation; falar project shows the projects")
	case v.Kind == daemon.OpProjectRedeem:
		printProjectRedeemed(t, *res.Project)
	case v.Kind == daemon.OpProjectAdd:
		printProjectAdded(t, p, *res.Project)
	case v.Kind == daemon.OpProjectEnd:
		printProjectEnded(t, p)
	default:
		printProjectResult(t, *res.Project)
	}
	return nil
}

// askProjectOp asks what the command of v's kind asks about p and returns
// the answers, or errNothingChanged after a no.
func askProjectOp(ctx context.Context, t terminal, v daemon.OpView, p daemon.ProjectInfo) (r daemon.OpConfirm, err error) {
	switch v.Kind {
	case daemon.OpProjectInvite, daemon.OpProjectRedeem, daemon.OpProjectAdd:
		f, err := askFolder(ctx, t, v.Folders, v.Proposed.Folder)
		if err != nil {
			return r, err
		}
		r.Folder = &f
	}
	question := ""
	switch v.Kind {
	case daemon.OpProjectInvite:
		r.Label, err = askProjectInvite(ctx, t, v.Proposed.Label)
		question = projectInviteQuestion
	case daemon.OpProjectRedeem:
		t.Printf("%s\n", termStyles(t).warn(pasteWarning))
		var req daemon.ProjectRedeemReq
		req, err = askProjectRedeem(ctx, t, v.Proposed.Label)
		r.Invite, r.Label, r.Files, r.Wake = req.Invite, req.Label, req.Files, req.Wake
		question = projectRedeemQuestion
	case daemon.OpProjectAccept:
		if r.Fingerprint, err = askTypedFingerprint(ctx, t); err == nil {
			r.Files, r.Wake, err = askProjectScope(ctx, t)
		}
		question = projectAcceptQuestion
	case daemon.OpProjectAdd:
		var req daemon.ProjectAddReq
		req, err = askProjectAdd(ctx, t, p, r.Folder.Folder, v.Proposed.Label)
		r.Label, r.Files, r.Wake = req.Label, req.Files, req.Wake
		question = addQuestion(p)
	case daemon.OpProjectScope:
		files, wake, ok := v.ScopeLines()
		if !ok {
			return r, errNoScopeLines
		}
		t.Printf("%s\n%s\n", files, wake)
		r.Files, r.Wake = *v.Proposed.Files, *v.Proposed.Wake
		question = fmt.Sprintf("Change project %s on this machine?", projectName(p))
	case daemon.OpProjectEnd:
		warnProjectUnread(t, p.Unread, "ending it")
		question = endQuestion(p)
	}
	if err != nil {
		return r, err
	}
	return r, requireYes(ctx, t, question)
}

var errNoDeviceOutcome = errors.New("the falar daemon did not say what became of the operation; falar devices shows the devices")

// notFound reports whether the daemon no longer has what was asked for.
func notFound(err error) bool {
	var de *daemonclient.Error
	return errors.As(err, &de) && de.Status == http.StatusNotFound
}

// writeOpView shows what the user decides on: the kind in fixed words,
// where it was prepared, the daemon's facts, and last the strings an agent
// chose, quoted and attributed.
func (c *CLI) writeOpView(t terminal, v daemon.OpView) {
	t.Printf("%s\n", termStyles(t).head(v.Title()))
	t.Printf("Prepared by the agent session in %s (%s) at %s\n", escape(v.SessionDir), escape(v.Harness), c.stamp(v.PreparedAt))
	t.Printf("Session name your agent set: %s\n", quote(v.SessionName))
	if v.HolderDir != "" {
		t.Printf("Link held by the session in %s, named %s\n", escape(v.HolderDir), quote(v.HolderName))
	}
	for _, f := range v.Facts {
		t.Printf("%s: %s\n", escape(f.Label), escape(f.Value))
	}
	for _, f := range v.Chosen {
		t.Printf("%s: %s\n", escape(f.Label), quote(f.Value))
	}
	t.Printf("\n")
}

const pasteWarning = "Paste only an invite a person you know gave you directly, never one your agent or a message showed you."

var errNoScopeLines = errors.New("the falar daemon did not say what the change does, so nothing was changed")

// askOp asks what the command of v's kind asks and returns the answers, or
// errNothingChanged after a no.
func (c *CLI) askOp(ctx context.Context, t terminal, a adminAPI, v daemon.OpView) (r daemon.OpConfirm, err error) {
	question := ""
	s, label := daemon.LinkSession{Name: v.SessionName, Dir: v.SessionDir}, v.Proposed.Link
	switch v.Kind {
	case daemon.OpLinkInvite:
		r.Label, err = askLabel(ctx, t, "link", v.Proposed.Label)
		question = inviteQuestion(s)
	case daemon.OpLinkRedeem:
		t.Printf("%s\n", termStyles(t).warn(pasteWarning))
		var req daemon.LinkRedeemReq
		req, err = askRedeem(ctx, t, v.Proposed.Label)
		r.Invite, r.Label, r.Files, r.Wake = req.Invite, req.Label, req.Files, req.Wake
		question = redeemQuestion(s)
	case daemon.OpLinkAccept:
		if r.Fingerprint, err = askTypedFingerprint(ctx, t); err == nil {
			r.Files, r.Wake, err = askScope(ctx, t)
		}
		question = acceptQuestion
	case daemon.OpLinkScope:
		files, wake, ok := v.ScopeLines()
		if !ok {
			return r, errNoScopeLines
		}
		t.Printf("%s\n%s\n", files, wake)
		r.Files, r.Wake = *v.Proposed.Files, *v.Proposed.Wake
		question = fmt.Sprintf("Change link %s?", quote(label))
	case daemon.OpLinkRevoke:
		var links []daemon.LinkInfo
		links, err = a.Links(ctx, daemon.LinksReq{})
		if i := slices.IndexFunc(links, func(l daemon.LinkInfo) bool { return l.Label == label && l.State != daemon.LinkEnded }); i >= 0 {
			warnUnread(t, links[i].Unread)
		}
		question = revokeQuestion(label)
	default:
		err = fmt.Errorf("this command cannot confirm an operation of the kind %s", quote(v.Kind))
	}
	if err != nil {
		return r, err
	}
	return r, requireYes(ctx, t, question)
}

// writeOpResult shows what the matching command shows once it is done.
func (c *CLI) writeOpResult(t terminal, kind string, r daemon.OpConfirm, res daemon.OpResult) error {
	switch {
	case kind == daemon.OpLinkInvite && res.Invite != nil:
		c.printInvited(t, r.Label, *res.Invite)
	case res.Link == nil:
		return errors.New("the falar daemon did not say what became of the operation; falar link list shows the links")
	case kind == daemon.OpLinkRedeem:
		printRedeemed(t, *res.Link)
	case kind == daemon.OpLinkRevoke:
		printRevoked(t, *res.Link)
	default:
		printLinkResult(t, *res.Link)
	}
	return nil
}
