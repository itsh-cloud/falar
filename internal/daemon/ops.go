package daemon

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
)

// Kinds of operations an agent can prepare for the user to confirm.
const (
	OpLinkInvite    = "link_invite"
	OpLinkRedeem    = "link_redeem"
	OpLinkAccept    = "link_accept"
	OpLinkScope     = "link_scope"
	OpLinkRevoke    = "link_revoke"
	OpDeviceApprove = "device_approve"
	OpDeviceRevoke  = "device_revoke"
	OpWithdraw      = "withdraw"

	OpProjectInvite = "project_invite"
	OpProjectRedeem = "project_redeem"
	OpProjectAccept = "project_accept"
	OpProjectAdd    = "project_add"
	OpProjectScope  = "project_scope"
	OpProjectEnd    = "project_end"
)

// OpWaitsAfterCancel reports whether an operation of kind goes on waiting
// when the user closes its dialog without an answer. Any other is declined.
func OpWaitsAfterCancel(kind string) bool {
	return strings.HasPrefix(kind, "link_") || IsProjectOp(kind)
}

// IsProjectOp reports whether kind is an operation on a project link.
func IsProjectOp(kind string) bool { return strings.HasPrefix(kind, "project_") }

// PathOps prepares an operation on daemon.sock. OpPath names one operation
// for the other routes.
const (
	PathOps = "/ops"

	OpStepConfirm = "confirm"
	OpStepDecline = "decline"
	OpStepWaiting = "waiting"
)

// OpPath is the route of step for the operation ref, or of the operation
// itself without a step.
func OpPath(ref, step string) string {
	path := PathOps + "/" + url.PathEscape(ref)
	if step != "" {
		path += "/" + step
	}
	return path
}

const (
	opLife       = 10 * time.Minute
	opCodeAge    = 24 * time.Hour // how long a code is not issued again
	opBudgetSpan = time.Hour
	opCooldown   = 15 * time.Minute // after a decline, for its kind

	maxSessionOps  = 3
	maxDeviceOps   = 10
	maxOpsInBudget = 5

	maxProposedLabel   = 32
	proposedLabelChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-"
	opCodeTries        = 16
)

// OpParams are what the agent proposes: Label for an invite or a
// redemption, Link, a link's label, for a change of that link, and Files
// and Wake as this side's inbound scope. A scope left out is off for a
// redemption and stays as it is for a scope change; the stored operation
// has both. Project is a project's label, or its ID for one to add this
// machine to, and Folder, one of the ProjectFolder choices, what an invite, a
// redemption or an add covers of the session's directory.
type OpParams struct {
	Label  string `json:"label,omitempty"`
	Link   string `json:"link,omitempty"`
	Files  *bool  `json:"files,omitempty"`
	Wake   *bool  `json:"wake,omitempty"`
	Device string `json:"device,omitempty"`

	Project string `json:"project,omitempty"`
	Folder  string `json:"folder,omitempty"`
}

// OpPrepare is daemon POST /ops.
type OpPrepare struct {
	Session string   `json:"session"`
	Kind    string   `json:"kind"`
	Params  OpParams `json:"params"`
}

// OpPrepared answers a prepare. PermissionMode is the session's as its last
// hook reported it.
type OpPrepared struct {
	ID             string    `json:"id"`
	Code           string    `json:"code"`
	ExpiresAt      time.Time `json:"expires_at"`
	PermissionMode string    `json:"permission_mode"`
}

// OpConfirm is admin POST /ops/{id}/confirm: what the user entered. Digest
// is that of the view they were shown. Dialog marks an answer the falar
// mcp of the preparing session collected in a dialog of its harness.
// Label, when empty, takes the proposed one. Step, Accepted, Name and
// Email are for device approvals and withdrawals. SAS is the code Accepted
// is about. Folder is the one of the view's Folders the user chose, for the
// project kinds that show any.
type OpConfirm struct {
	Digest      string `json:"digest"`
	Dialog      bool   `json:"dialog"`
	Step        int    `json:"step"`
	Label       string `json:"label"`
	Invite      string `json:"invite"`
	Fingerprint string `json:"fingerprint"`
	Files       bool   `json:"files"`
	Wake        bool   `json:"wake"`
	Accepted    bool   `json:"accepted"`
	SAS         string `json:"sas,omitempty"`
	Name        string `json:"name"`
	Email       string `json:"email"`

	Folder *ProjectFolder `json:"folder,omitempty"`
}

// OpResult answers a confirm with what the handler of its kind answers.
type OpResult struct {
	Link      *LinkInfo      `json:"link,omitempty"`
	Invite    *LinkInvite    `json:"invite,omitempty"`
	Approving *Approving     `json:"approving,omitempty"`
	Approved  *Approved      `json:"approved,omitempty"`
	Revoked   *Revoked       `json:"revoked,omitempty"`
	Withdrawn *api.Withdrawn `json:"withdrawn,omitempty"`
	Aborted   bool           `json:"aborted,omitempty"`

	Project       *ProjectInfo   `json:"project,omitempty"`
	ProjectInvite *ProjectInvite `json:"project_invite,omitempty"`
}

// OpDecline is POST /ops/{id}/decline on either socket. Stop also stops
// the session from preparing more. Cancel marks a dialog the user closed
// without an answer; OpWaitsAfterCancel says what becomes of the operation.
// Session is the session that prepared it: with it a stop holds even when
// the operation is over. Only the daemon socket reads it.
type OpDecline struct {
	Stop    bool   `json:"stop"`
	Cancel  bool   `json:"cancel"`
	Session string `json:"session,omitempty"`
}

// OpWaitingReq is daemon POST /ops/{id}/waiting: whether the operation still
// waits for the user, asked by the falar mcp of the session that prepared
// it.
type OpWaitingReq struct {
	Session string `json:"session"`
}

// OpWaiting answers it, and says nothing else of the operation.
type OpWaiting struct {
	Waiting bool `json:"waiting"`
}

// opNouns names each kind where a sentence speaks of one operation.
var opNouns = map[string]string{
	OpLinkInvite: "link invite", OpLinkRedeem: "link redemption", OpLinkAccept: "link acceptance",
	OpLinkScope: "link scope change", OpLinkRevoke: "link revocation",
	OpDeviceApprove: "device approval", OpDeviceRevoke: "device revocation", OpWithdraw: "withdrawal",
	OpProjectInvite: "project invite", OpProjectRedeem: "project redemption", OpProjectAccept: "project acceptance",
	OpProjectAdd: "project entry", OpProjectScope: "project scope change", OpProjectEnd: "end of a project link",
}

// hourlyOps are the kinds a session may prepare once an hour, with the
// refusal of another.
var hourlyOps = map[string]error{
	OpDeviceApprove: errNoApproval,
	OpWithdraw:      userErr(http.StatusTooManyRequests, "a withdrawal was prepared from this session in the last hour"),
}

var (
	errNotSessionMCP = userErr(http.StatusForbidden, "this request does not come from the session's falar server")
	errNoOp          = userErr(http.StatusNotFound, "%s", TextNoOp)
	errOpChanged     = userErr(http.StatusConflict, "%s", TextOpChanged)
	errOpNotShown    = userErr(http.StatusConflict, "the facts shown are not this operation's; nothing was changed")
	errNotProjectOp  = userErr(http.StatusBadRequest, "only an operation on a project link names a project or a folder")
	errOpLabel       = userErr(http.StatusBadRequest, `a proposed label has 1 to %d letters, digits, spaces, ".", "_" or "-"`, maxProposedLabel)
)

// TextNoOp ends a request about an operation that is over.
const TextNoOp = "no such operation; it may have expired, or was confirmed or declined already"

// TextOpChanged ends an operation whose facts moved since it was prepared.
const TextOpChanged = "the facts of this operation changed since it was prepared; prepare it again"

// TextOpsStopped tells the agent of session that its user stopped it from
// preparing operations, and how only they undo that.
func TextOpsStopped(session string) string {
	return fmt.Sprintf("The user turned off preparing operations for this session. Only they turn it on again, with falar sessions allow-asking %s in a terminal of their own.", session)
}

// opSymbols are Crockford's base 32 digits, which leave out the letters
// that read like others.
const opSymbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const opSymbolCount = 4

// newOpCode draws a code for an operation of kind: a letter for what it
// changes (link, device, project or withdrawal) and random symbols.
func newOpCode(kind string) string {
	letter := "L"
	switch kind {
	case OpDeviceApprove, OpDeviceRevoke:
		letter = "D"
	case OpWithdraw:
		letter = "W"
	default:
		if IsProjectOp(kind) {
			letter = "P"
		}
	}
	b := make([]byte, opSymbolCount)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = opSymbols[int(b[i])%len(opSymbols)]
	}
	return letter + "-" + string(b)
}

// ParseOpCode returns the code a person typed as it was issued.
func ParseOpCode(s string) (string, error) {
	code := strings.ToUpper(strings.TrimSpace(s))
	letter, symbols, ok := strings.Cut(code, "-")
	if !ok || len(letter) != 1 || !strings.Contains("LDPW", letter) || len(symbols) != opSymbolCount ||
		strings.Trim(symbols, opSymbols) != "" {
		return "", errors.New("not a code: it is a letter, a dash and 4 letters or digits, such as L-K7Q2")
	}
	return code, nil
}

// checkProposedLabel limits a label an agent chose to characters that
// cannot pass for anything else where the user reads it.
func checkProposedLabel(label string) error {
	if label == "" || len(label) > maxProposedLabel || strings.Trim(label, proposedLabelChars) != "" {
		return errOpLabel
	}
	return nil
}

// ownMCP reports whether the process pid is a falar mcp that registered
// for s and still runs.
func (d *daemon) ownMCP(s store.Session, pid int) bool {
	d.sessMu.Lock()
	start, ok := d.mcpPIDs[s.ID][pid]
	d.sessMu.Unlock()
	if !ok && pid == s.MCPPID {
		start = s.MCPStart
	}
	p, err := d.cfg.procs(pid)
	return start != 0 && err == nil && p.Start == start
}

// dialogMCP reports whether the process pid may bring the answer to a
// dialog for s: it is a falar mcp of s that runs the daemon's own
// executable below Claude Code, the one harness dialogs are for. A process
// that merely speaks to the sockets can register a session, but not pass
// for that. What cannot be read is no.
func (d *daemon) dialogMCP(s store.Session, pid int) bool {
	if s.Harness != api.HarnessClaudeCode {
		return false
	}
	p, err := d.cfg.procs(pid)
	if err != nil {
		return false
	}
	parent, err := d.cfg.procs(p.PPID)
	if err != nil || proctab.HarnessName(parent.Name) != api.HarnessClaudeCode {
		return false
	}
	own, err := d.cfg.executable(os.Getpid())
	if err != nil {
		return false
	}
	exe, err := d.cfg.executable(pid)
	// Last, so that pid was this process for every read above.
	return err == nil && exe == own && d.ownMCP(s, pid)
}

// heldLink returns the link labelled label that has not ended and that
// session holds. It does not say whether another session holds it.
func (d *daemon) heldLink(session, label string) (store.Link, error) {
	none := userErr(http.StatusNotFound, "no link %q that this session holds", label)
	if isLinkID(label) {
		return store.Link{}, none
	}
	l, ok, err := d.store.LinkByLabel(label)
	if err != nil {
		return store.Link{}, err
	}
	if ok {
		if s, held := d.linkHolder(l); held && s.ID == session {
			return l, nil
		}
	}
	return store.Link{}, none
}

// prepareOp stores an operation for the user to confirm. It checks what
// the handler of its kind will check, so an agent learns early what cannot
// work, and changes nothing else.
func (d *daemon) prepareOp(ctx context.Context, peer Cred, r OpPrepare) (OpPrepared, error) {
	d.opMu.Lock()
	defer d.opMu.Unlock()
	s, err := d.liveSession(r.Session)
	if err != nil {
		return OpPrepared{}, err
	}
	if !d.ownMCP(s, peer.PID) {
		return OpPrepared{}, errNotSessionMCP
	}
	if stopped, err := d.store.OpStopped(s.ID); err != nil {
		return OpPrepared{}, err
	} else if stopped {
		return OpPrepared{}, userErr(http.StatusForbidden, "%s", TextOpsStopped(s.ID))
	}
	now := d.nowSecond()
	o, err := d.newOp(ctx, s, r, now)
	if err != nil {
		if r.Kind == OpDeviceApprove {
			err = d.refuseApproval(s.ID, now, err)
		}
		return OpPrepared{}, err
	}
	// Counted first: a prepare that fails to store may count, one that is
	// stored always does.
	if err := d.store.AddOpEvent(s.ID, o.Kind, store.OpPrepared, now); err != nil {
		return OpPrepared{}, err
	}
	err = store.ErrCodeTaken
	for i := 0; i < opCodeTries && errors.Is(err, store.ErrCodeTaken); i++ {
		o.Code = d.cfg.opCode(o.Kind)
		err = d.store.PutOp(o, now.Add(-opCodeAge))
	}
	if err != nil {
		return OpPrepared{}, err
	}
	return OpPrepared{ID: o.ID, Code: o.Code, ExpiresAt: o.ExpiresAt, PermissionMode: s.PermissionMode}, nil
}

// newOp checks the operation r asks for and returns it without a code.
func (d *daemon) newOp(ctx context.Context, s store.Session, r OpPrepare, now time.Time) (store.Op, error) {
	if err := d.checkOpBudget(s.ID, r.Kind, now); err != nil {
		return store.Op{}, err
	}
	if !IsProjectOp(r.Kind) && (r.Params.Project != "" || r.Params.Folder != "") {
		return store.Op{}, errNotProjectOp
	}
	id, err := newSessionID()
	if err != nil {
		return store.Op{}, err
	}
	o := store.Op{ID: id, Kind: r.Kind, SessionID: s.ID, CreatedAt: now, ExpiresAt: now.Add(opLife)}
	var params OpParams
	if r.Kind == OpDeviceApprove {
		p, err := d.pickPairing(ctx, r.Params.Device)
		if err != nil {
			return store.Op{}, err
		}
		o.Pairing, o.Joiner = p.ID, p.JoinerDevice.String()
	} else {
		if IsProjectOp(r.Kind) {
			params, err = d.checkProjectOp(ctx, s, r.Kind, r.Params, now)
		} else {
			params, err = d.checkOp(s, r.Kind, r.Params, now)
		}
		if err != nil {
			return store.Op{}, err
		}
	}
	if o.Params, err = json.Marshal(params); err != nil {
		return store.Op{}, err
	}
	o.Digest, err = d.opDigest(ctx, o)
	return o, err
}

// checkOpBudget refuses a prepare that would have session ask too often or
// leave too much waiting. One the user confirmed and that ran counts only
// for the kinds limited to one an hour.
func (d *daemon) checkOpBudget(session, kind string, now time.Time) error {
	events, err := d.store.OpEvents(session, now.Add(-opBudgetSpan))
	if err != nil {
		return err
	}
	prepared := 0
	for _, e := range events {
		if e.Event == store.OpPrepared {
			prepared++
		}
		switch {
		case e.Kind != kind:
		case e.Event != store.OpDeclined && hourlyOps[kind] != nil:
			return hourlyOps[kind]
		case e.Event == store.OpDeclined && now.Sub(e.At) < opCooldown:
			return userErr(http.StatusTooManyRequests, "the user declined a %s from this session less than 15 minutes ago", opNouns[kind])
		}
	}
	if prepared >= maxOpsInBudget {
		return userErr(http.StatusTooManyRequests, "this session prepared %d operations in the last hour", maxOpsInBudget)
	}
	ops, err := d.store.Ops()
	if err != nil {
		return err
	}
	ops = slices.DeleteFunc(ops, func(o store.Op) bool { return !now.Before(o.ExpiresAt) })
	if len(ops) >= maxDeviceOps {
		return userErr(http.StatusTooManyRequests, "this device has %d operations waiting for the user", maxDeviceOps)
	}
	ops = slices.DeleteFunc(ops, func(o store.Op) bool { return o.SessionID != session })
	if len(ops) >= maxSessionOps {
		return userErr(http.StatusTooManyRequests, "this session has %d operations waiting for the user", maxSessionOps)
	}
	return nil
}

// checkOp checks the operation kind with p for session s and returns the
// parameters its kind uses. checkProjectOp does so for the project kinds.
func (d *daemon) checkOp(s store.Session, kind string, p OpParams, now time.Time) (OpParams, error) {
	switch kind {
	case OpLinkInvite, OpLinkRedeem, OpLinkAccept, OpLinkScope:
		if err := d.blocked(); err != nil {
			return OpParams{}, err
		}
	}
	switch kind {
	case OpLinkInvite, OpLinkRedeem:
		if err := checkProposedLabel(p.Label); err != nil {
			return OpParams{}, err
		}
		if err := d.checkLabel(p.Label); err != nil {
			return OpParams{}, err
		}
		if _, err := d.linkSession(s.ID); err != nil {
			return OpParams{}, err
		}
		if kind == OpLinkInvite {
			return OpParams{Label: p.Label}, nil
		}
		return OpParams{Label: p.Label, Files: new(valueOr(p.Files, false)), Wake: new(valueOr(p.Wake, false))}, nil
	case OpLinkAccept, OpLinkScope, OpLinkRevoke:
		l, err := d.heldLink(s.ID, p.Link)
		if err != nil {
			return OpParams{}, err
		}
		out := OpParams{Link: l.Label}
		switch kind {
		case OpLinkAccept:
			err = acceptable(l)
			if err == nil && l.Pending == nil && !now.Before(l.ExpiresAt) {
				err = userErr(http.StatusConflict, "link %q: %s", l.Label, endTexts[endExpired])
			}
		case OpLinkScope:
			files := valueOr(p.Files, l.FilesIn)
			out.Files, out.Wake = &files, new(valueOr(p.Wake, l.Wake))
			err = scopable(l, files)
		}
		return out, err
	case OpDeviceRevoke:
		dev, err := d.pickRevoke(p.Device)
		if err != nil {
			return OpParams{}, err
		}
		return OpParams{Device: dev.ID.String()}, nil
	case OpWithdraw:
		return OpParams{}, nil // its facts are read next, which needs a login
	}
	return OpParams{}, errOpKind(kind)
}

func valueOr(p *bool, or bool) bool {
	if p == nil {
		return or
	}
	return *p
}

// findOp returns the operation ref names by ID or code until it expires,
// also a device approval that has started.
func (d *daemon) findOp(ref string) (store.Op, error) {
	o, ok, err := d.store.Op(ref)
	if err == nil && !ok {
		o, ok, err = d.store.OpByCode(ref)
	}
	if err == nil && (!ok || !d.now().Before(o.ExpiresAt)) {
		err = errNoOp
	}
	return o, err
}

// pendingOp is findOp for an operation that still waits for the user.
func (d *daemon) pendingOp(ref string) (store.Op, error) {
	o, err := d.findOp(ref)
	if err == nil && o.Step != 0 {
		err = errNoOp
	}
	return o, err
}

// checkOpPeer refuses a caller that is not, by the rule is, the falar mcp
// of session, which prepared an operation.
func (d *daemon) checkOpPeer(session string, peer Cred, is func(store.Session, int) bool) error {
	s, err := d.liveSession(session)
	if errors.Is(err, errUnknownSession) || err == nil && !is(s, peer.PID) {
		return errNotSessionMCP
	}
	return err
}

// confirmOp runs the operation id once, through the handler of its kind.
// It runs only on the facts it was prepared on and the user was shown. A
// confirmation without a dialog relies on its route's terminal check. Only
// a device approval has a second step, which rests on the code its first
// one showed: the facts before it have changed by then.
func (d *daemon) confirmOp(ctx context.Context, peer Cred, id string, r OpConfirm) (OpResult, error) {
	o, err := d.findOp(id)
	if err == nil && o.Step != max(r.Step-1, 0) {
		err = errNoOp
	}
	if err != nil {
		return OpResult{}, err
	}
	if r.Folder != nil && !IsProjectOp(o.Kind) {
		return OpResult{}, errNotProjectOp
	}
	if r.Dialog {
		if o.Kind == OpWithdraw { // the user gives it in a terminal only
			return OpResult{}, userErr(http.StatusForbidden, "%s", TextRefused)
		}
		if err := d.checkOpPeer(o.SessionID, peer, d.dialogMCP); err != nil {
			return OpResult{}, err
		}
	} else if own, _ := ctx.Value(ownMCPKey{}).(bool); own {
		return OpResult{}, userErr(http.StatusForbidden, "%s", TextRefused)
	}
	var f opFacts
	if o.Step == 0 {
		if f, err = d.unchangedFacts(ctx, o); err != nil {
			return OpResult{}, err
		}
	}
	if r.Digest != o.Digest {
		return OpResult{}, errOpNotShown
	}
	switch {
	case o.Step > 0:
		res, err := d.finishApproval(ctx, o, r)
		if err == nil && res.Approved != nil {
			d.opRan(o)
		}
		return res, err
	case o.Kind == OpDeviceApprove:
		return d.startApproval(ctx, o, r.Dialog)
	}
	if (o.Kind == OpLinkScope || o.Kind == OpProjectScope) && (r.Files != *f.params.Files || r.Wake != *f.params.Wake) {
		return OpResult{}, errOpNotShown // the user was shown the proposal
	}
	if err := checkProjectConfirm(o.Kind, f, r); err != nil {
		return OpResult{}, err
	}
	if o.Kind == OpWithdraw {
		// Checked before the operation is used up, since a session can
		// prepare only one an hour.
		if err := CheckWithdraw(api.Withdraw{Name: r.Name, Email: r.Email}); err != nil {
			return OpResult{}, userErr(http.StatusBadRequest, "%s", err.Error())
		}
	}
	if _, ok, err := d.store.TakeOp(o.ID, 0); err != nil || !ok {
		return OpResult{}, cmp.Or(err, errNoOp)
	}
	res, err := d.runOp(ctx, o.Kind, f, r)
	if err == nil {
		d.opRan(o)
	}
	return res, ended(err)
}

// opRan gives the place of o in its session's hourly budget back.
func (d *daemon) opRan(o store.Op) {
	if err := d.store.OpRan(o); err != nil {
		d.log.Error("cannot record that an operation ran", "err", err)
	}
}

// opWaits answers the falar mcp of a session whether its operation id still
// waits for the user. One of another session does not wait for this one.
func (d *daemon) opWaits(ctx context.Context, peer Cred, id string, r OpWaitingReq) (OpWaiting, error) {
	if err := d.checkOpPeer(r.Session, peer, d.ownMCP); err != nil {
		return OpWaiting{}, err
	}
	o, err := d.pendingOp(id)
	if err == nil && o.SessionID != r.Session {
		err = errNoOp
	}
	if err == nil {
		_, err = d.unchangedFacts(ctx, o)
	}
	switch {
	case err == nil || isUnread(err):
		return OpWaiting{Waiting: true}, nil
	case errors.Is(err, errNoOp) || errors.Is(err, errOpChanged):
		return OpWaiting{}, nil
	}
	return OpWaiting{}, err
}

// runOp runs a taken operation of kind with what the user entered.
func (d *daemon) runOp(ctx context.Context, kind string, f opFacts, r OpConfirm) (OpResult, error) {
	if IsProjectOp(kind) {
		return d.runProjectOp(ctx, kind, f, r)
	}
	label := cmp.Or(r.Label, f.params.Label)
	switch kind {
	case OpLinkInvite:
		inv, err := d.inviteLink(ctx, LinkInviteReq{Session: f.session.ID, Dir: f.session.Dir, Label: label})
		if err != nil {
			return OpResult{}, err
		}
		if r.Dialog { // a dialog never shows it, so falar mcp does not get it
			inv.Invite = ""
		}
		return OpResult{Invite: &inv}, nil
	case OpLinkRedeem:
		return linkOpResult(d.redeemLink(ctx, LinkRedeemReq{Session: f.session.ID, Dir: f.session.Dir, Invite: r.Invite, Label: label,
			Files: r.Files, Wake: r.Wake}))
	case OpDeviceRevoke:
		rev, err := d.revoke(ctx, f.device.ID)
		if err != nil {
			return OpResult{}, err
		}
		return OpResult{Revoked: &rev}, nil
	case OpWithdraw:
		w, err := d.withdraw(ctx, api.Withdraw{Name: r.Name, Email: r.Email})
		if err != nil {
			return OpResult{}, err
		}
		return OpResult{Withdrawn: &w}, nil
	}
	l, err := d.heldLink(f.session.ID, f.params.Link)
	if err != nil {
		return OpResult{}, err
	}
	if l.ID != f.link.ID {
		return OpResult{}, errOpChanged
	}
	switch kind {
	case OpLinkAccept:
		return linkOpResult(d.acceptLink(ctx, l.ID, LinkAcceptReq{Fingerprint: r.Fingerprint, Files: r.Files, Wake: r.Wake}))
	case OpLinkScope:
		return linkOpResult(d.scopeLink(ctx, l.ID, LinkScope{Files: r.Files, Wake: r.Wake}))
	case OpLinkRevoke:
		return linkOpResult(d.revokeLink(ctx, l.ID))
	}
	return OpResult{}, fmt.Errorf("daemon: stored operation of kind %q", kind)
}

func linkOpResult(l LinkInfo, err error) (OpResult, error) {
	if err != nil {
		return OpResult{}, err
	}
	return OpResult{Link: &l}, nil
}

// declineOp ends the operation id for the falar mcp that prepared it. A
// stop that names its session holds even when the operation is over.
func (d *daemon) declineOp(ctx context.Context, peer Cred, id string, r OpDecline) (struct{}, error) {
	if r.Stop && r.Session != "" {
		if err := d.checkOpPeer(r.Session, peer, d.ownMCP); err != nil {
			return struct{}{}, err
		}
		if err := d.store.SetOpStop(r.Session, true, d.nowSecond()); err != nil {
			return struct{}{}, err
		}
	}
	o, err := d.findOp(id)
	if err != nil {
		return struct{}{}, err
	}
	if err := d.checkOpPeer(o.SessionID, peer, d.ownMCP); err != nil {
		return struct{}{}, err
	}
	if r.Cancel && !r.Stop && OpWaitsAfterCancel(o.Kind) {
		return struct{}{}, nil
	}
	return struct{}{}, d.dropOp(ctx, o, r.Stop)
}

// adminDeclineOp ends the operation id for falar confirm, where every no
// is a decline.
func (d *daemon) adminDeclineOp(ctx context.Context, id string, r OpDecline) (struct{}, error) {
	o, err := d.findOp(id)
	if err != nil {
		return struct{}{}, err
	}
	return struct{}{}, d.dropOp(ctx, o, r.Stop)
}

// dropOp deletes the declined operation o, starts the cool-down of its
// kind and, with stop, stops its session from preparing more. A device
// approval that has started loses its pairing too, which counts as a failed
// approval.
func (d *daemon) dropOp(ctx context.Context, o store.Op, stop bool) error {
	now := d.nowSecond()
	if stop {
		if err := d.store.SetOpStop(o.SessionID, true, now); err != nil {
			return err
		}
	}
	if _, ok, err := d.store.TakeOp(o.ID, o.Step); err != nil || !ok {
		return cmp.Or(err, errNoOp)
	}
	err := d.store.AddOpEvent(o.SessionID, o.Kind, store.OpDeclined, now)
	if o.Step > 0 {
		err = errors.Join(err, d.abortPairing(context.WithoutCancel(ctx), o.Pairing))
	}
	return err
}

// allowAsking lets the live session id prepare operations again after the
// user stopped it, and ends the wait after its declines: the user asks for
// more.
func (d *daemon) allowAsking(id string) (struct{}, error) {
	s, err := d.liveSession(id)
	if err != nil {
		return struct{}{}, err
	}
	if err := d.store.SetOpStop(s.ID, false, d.nowSecond()); err != nil {
		return struct{}{}, err
	}
	return struct{}{}, d.store.ForgetDeclines(s.ID)
}

// sweepOps deletes the expired operations and the codes and events no
// limit counts anymore. A device approval that had started is aborted.
func (d *daemon) sweepOps(ctx context.Context) {
	now := d.nowSecond()
	expired, err := d.store.ExpiredOps(now)
	if err != nil {
		d.log.Error("cannot read the expired operations", "err", err)
	}
	for _, o := range expired {
		if err := d.sweepOp(ctx, o); err != nil {
			d.log.Error("cannot end an expired operation", "err", cutForLog(err.Error()))
		}
	}
	if err := d.store.PruneOpRecords(now.Add(-opCodeAge), now.Add(-opBudgetSpan)); err != nil {
		d.log.Error("cannot prune the operation records", "err", err)
	}
}

// sweepOp deletes the expired operation o. It does not wait for an approval
// step that runs, which can take minutes: a later sweep ends that one.
func (d *daemon) sweepOp(ctx context.Context, o store.Op) error {
	if o.Step > 0 {
		if !d.approveMu.TryLock() {
			return nil
		}
		defer d.approveMu.Unlock()
	}
	if _, ok, err := d.store.TakeOp(o.ID, o.Step); err != nil || !ok || o.Step == 0 {
		return err
	}
	return d.abortLocked(ctx, o.Pairing)
}

// opParams decodes the stored parameters of o.
func opParams(o store.Op) (OpParams, error) {
	var p OpParams
	if err := json.Unmarshal(o.Params, &p); err != nil {
		return OpParams{}, fmt.Errorf("daemon: stored operation: %w", err)
	}
	return p, nil
}
