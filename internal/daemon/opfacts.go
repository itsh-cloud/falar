package daemon

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// OpFact is one line of an operation's view.
type OpFact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// OpView is what the user is shown before they confirm an operation.
// Facts come from the daemon's own state. SessionName, HolderName and the
// values of Chosen were chosen by an agent or a peer, so whoever shows
// them quotes and attributes them. No value is escaped yet. The holder is
// the session that holds the link, for the kinds that name one. Digest
// goes back in the confirm request. Folders are the ones the user can choose
// from, for the project kinds that ask for one.
type OpView struct {
	ID          string    `json:"id"`
	Code        string    `json:"code"`
	Kind        string    `json:"kind"`
	SessionName string    `json:"session_name"`
	SessionDir  string    `json:"session_dir"`
	Harness     string    `json:"harness"`
	PreparedAt  time.Time `json:"prepared_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	HolderName  string    `json:"holder_name,omitempty"`
	HolderDir   string    `json:"holder_dir,omitempty"`
	Facts       []OpFact  `json:"facts"`
	Chosen      []OpFact  `json:"chosen"`
	Proposed    OpParams  `json:"proposed"`
	Step        int       `json:"step"`
	Digest      string    `json:"digest"`

	Folders []ProjectFolder `json:"folders,omitempty"`
}

// Facts whose value a form depends on.
const (
	FactFilesNow   = "Files in now"                      // yes or no
	FactWakeNow    = "Wake now"                          // on or off
	FactUnread     = "Unread messages ending it deletes" // a count
	FactDeviceID   = "Device ID"
	FactWaiting    = "Devices waiting"                                 // a count
	FactEnrolled   = "Stays active, added through its enrollment keys" // one per device
	FactThisDevice = "This device"                                     // yes or no

	FactProject       = "Project" // its label
	FactProjectID     = "Project ID"
	FactProjectFolder = "Folder"
	FactOwnMachines   = "Machines of yours in it" // a count
	// FactJoining is there while this machine only waits to join the project,
	// so that an end is no more than the end of the wait.
	FactJoining = "This machine"
)

// Fact is the value v gives for label, or "".
func (v OpView) Fact(label string) string {
	for _, f := range v.Facts {
		if f.Label == label {
			return f.Value
		}
	}
	return ""
}

// ScopeLines says what a scope change does to files and to wake, or false
// when v lacks what they state. A yes sets the proposed values.
func (v OpView) ScopeLines() (files, wake string, ok bool) {
	filesNow, wakeNow := v.Fact(FactFilesNow), v.Fact(FactWakeNow)
	if filesNow == "" || wakeNow == "" || v.Proposed.Files == nil || v.Proposed.Wake == nil {
		return "", "", false
	}
	change := func(now, next bool) string {
		if now == next {
			return onOff(now) + ", stays " + onOff(now)
		}
		return onOff(now) + ", will be " + onOff(next)
	}
	from, woken := "Files from the other side: ", "Messages wake the session: "
	if IsProjectOp(v.Kind) {
		from, woken = "Files from the other person: ", "Messages wake sessions here: "
	}
	return from + change(filesNow == "yes", *v.Proposed.Files),
		woken + change(wakeNow == "on", *v.Proposed.Wake), true
}

var opTitles = map[string]string{
	OpLinkInvite: "Create a link invite", OpLinkRedeem: "Redeem a link invite", OpLinkAccept: "Accept a link",
	OpLinkScope: "Change a link's scope", OpLinkRevoke: "End a link",
	OpDeviceApprove: "Approve a new device", OpDeviceRevoke: "Revoke a device", OpWithdraw: "Withdraw from contract",
	OpProjectInvite: "Create a project invite", OpProjectRedeem: "Redeem a project invite", OpProjectAccept: "Accept a project link",
	OpProjectAdd: "Add this machine to a project", OpProjectScope: "Change what a project may do on this machine", OpProjectEnd: "End a project link",
}

// OpTitle names what an operation of kind does, in fixed words.
func OpTitle(kind string) string { return opTitles[kind] }

// Title names what the operation v shows does, in fixed words.
func (v OpView) Title() string {
	if v.Kind == OpProjectEnd && v.Fact(FactJoining) != "" {
		return "Stop waiting to join a project"
	}
	return OpTitle(v.Kind)
}

// opFacts is what an operation rests on, read from the daemon's state now,
// or for a pairing and the account from the relay. Link is the zero link
// for a kind that names none, and its holder is the session itself.
// Enrolled are the IDs of the devices added through the enrollment keys of
// device.
type opFacts struct {
	params   OpParams
	session  store.Session
	link     store.Link
	pairing  api.PairingSummary
	waiting  int // devices that wait for an approval
	device   DeviceInfo
	enrolled []string
	account  api.Account
	// project is the one a project operation names, and folders what one
	// that sets a project up in the session's directory can cover.
	project ProjectInfo
	folders []ProjectFolder
}

// unreadFacts is a failure to ask the relay for a fact. It says nothing
// about the operation, which keeps waiting.
type unreadFacts struct{ error }

func (e unreadFacts) Unwrap() error { return e.error }

// readOpFacts reads the facts of o. A user error other than unreadFacts
// means o cannot run as it was prepared: its session ended, no longer holds
// its link or takes part in its project, or its pairing or device is gone.
func (d *daemon) readOpFacts(ctx context.Context, o store.Op) (opFacts, error) {
	p, err := opParams(o)
	if err != nil {
		return opFacts{}, err
	}
	f := opFacts{params: p}
	if f.session, err = d.liveSession(o.SessionID); err != nil {
		return opFacts{}, err
	}
	if p.Link != "" {
		if f.link, err = d.heldLink(o.SessionID, p.Link); err != nil {
			return opFacts{}, err
		}
	}
	switch o.Kind {
	case OpDeviceApprove, OpDeviceRevoke:
		err = d.deviceFacts(ctx, o, &f)
	case OpWithdraw:
		if f.account, err = d.accountInfo(ctx); err != nil {
			err = unreadFacts{err}
		}
	default:
		if IsProjectOp(o.Kind) {
			err = d.projectFacts(ctx, o, &f)
		}
	}
	return f, err
}

// digest binds the facts the user decides on: SHA-256 of their JSON, in
// this fixed order. Counts and times are shown but not bound, since they
// change by themselves.
func (f opFacts) digest(kind string) string {
	b, _ := json.Marshal(struct {
		Kind        string `json:"kind"`
		Session     string `json:"session"`
		SessionName string `json:"session_name"`
		SessionDir  string `json:"session_dir"`
		Link        string `json:"link"`
		Label       string `json:"label"`
		State       string `json:"state"`
		HolderName  string `json:"holder_name"`
		HolderDir   string `json:"holder_dir"`
		FilesIn     bool   `json:"files_in"`
		Wake        bool   `json:"wake"`

		Pairing    string       `json:"pairing"`
		Joiner     devicekey.ID `json:"joiner"`
		Device     devicekey.ID `json:"device"`
		DeviceName string       `json:"device_name"`
		ThisDevice bool         `json:"this_device"`
		Enrolled   []string     `json:"enrolled"`
		Account    api.Account  `json:"account"`

		// Left out for every other kind, whose digests stay as they were.
		Project *projectDigest `json:"project,omitempty"`
	}{kind, f.session.ID, f.session.Name, f.session.Dir, f.link.ID, f.link.Label, f.link.State,
		f.link.SessionName, f.link.Workdir, f.link.FilesIn, f.link.Wake,
		f.pairing.ID, f.pairing.JoinerDevice, f.device.ID, f.device.Name, f.device.Self, f.enrolled, f.account,
		f.projectDigest(kind)}) // nothing that can fail to encode
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// opDigest is the digest of o's facts as they are now.
func (d *daemon) opDigest(ctx context.Context, o store.Op) (string, error) {
	f, err := d.readOpFacts(ctx, o)
	if err != nil {
		return "", err
	}
	return f.digest(o.Kind), nil
}

// unchangedFacts reads the facts of o and deletes o when they are not the
// ones it was prepared on: the user must not decide on a request whose
// meaning moved since. With an unreadFacts error the session is still set.
func (d *daemon) unchangedFacts(ctx context.Context, o store.Op) (opFacts, error) {
	f, err := d.readOpFacts(ctx, o)
	var ue *userError
	if err != nil && (isUnread(err) || !errors.As(err, &ue)) {
		return f, err
	}
	if err == nil && f.digest(o.Kind) == o.Digest {
		return f, nil
	}
	// Only at the step it was read: an approval that started meanwhile has
	// changed its pairing itself.
	if _, _, err := d.store.TakeOp(o.ID, o.Step); err != nil {
		return opFacts{}, err
	}
	return opFacts{}, errOpChanged
}

func isUnread(err error) bool {
	var u unreadFacts
	return errors.As(err, &u)
}

// opView shows the operation ref names by ID or code.
func (d *daemon) opView(ctx context.Context, ref string) (OpView, error) {
	o, err := d.pendingOp(ref)
	if err != nil {
		return OpView{}, err
	}
	return d.viewOp(ctx, o)
}

// opViews shows every operation that waits for the user, oldest first. One
// whose facts the relay does not give now is listed without them.
func (d *daemon) opViews(ctx context.Context) ([]OpView, error) {
	ops, err := d.store.Ops()
	if err != nil {
		return nil, err
	}
	out := []OpView{}
	for _, o := range ops {
		if o.Step != 0 || !d.now().Before(o.ExpiresAt) {
			continue
		}
		v, err := d.viewOp(ctx, o)
		if errors.Is(err, errOpChanged) {
			continue
		}
		if err != nil && !isUnread(err) {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// viewOp shows o. With an unreadFacts error the view has everything but the
// facts.
func (d *daemon) viewOp(ctx context.Context, o store.Op) (OpView, error) {
	f, err := d.unchangedFacts(ctx, o)
	if err != nil && !isUnread(err) {
		return OpView{}, err
	}
	v := OpView{ID: o.ID, Code: o.Code, Kind: o.Kind, SessionName: f.session.Name, SessionDir: f.session.Dir, Harness: f.session.Harness,
		PreparedAt: o.CreatedAt, ExpiresAt: o.ExpiresAt, HolderName: f.link.SessionName, HolderDir: f.link.Workdir,
		Facts: []OpFact{}, Chosen: []OpFact{}, Proposed: f.params, Step: o.Step, Digest: o.Digest}
	if err != nil {
		v.Digest = ""
		return v, err
	}
	fact := func(label, value string) { v.Facts = append(v.Facts, OpFact{label, value}) }
	if f.link.ID != "" {
		fact("Link", f.link.Label)
	}
	switch o.Kind {
	case OpLinkInvite, OpLinkRedeem:
		v.Chosen = append(v.Chosen, OpFact{"Label your agent proposed", f.params.Label})
	case OpLinkScope:
		fact(FactFilesNow, yesNo(f.link.FilesIn))
		fact(FactWakeNow, onOff(f.link.Wake))
	case OpLinkRevoke:
		n, err := d.store.LinkUnread(f.link.ID)
		if err != nil {
			return OpView{}, err
		}
		fact(FactUnread, strconv.Itoa(n))
	case OpDeviceApprove:
		fact(FactDeviceID, f.pairing.JoinerDevice.String())
		fact("Asked at", f.pairing.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"))
		fact(FactWaiting, strconv.Itoa(f.waiting))
	case OpDeviceRevoke:
		fact(FactDeviceID, f.device.ID.String())
		fact(FactThisDevice, yesNo(f.device.Self))
		for _, id := range f.enrolled {
			fact(FactEnrolled, id)
		}
		v.Chosen = append(v.Chosen, OpFact{"Name the device gave itself", f.device.Name})
	case OpWithdraw:
		fact("Contract", "falar account "+f.account.ID+" at "+RelayHost(d.cfg.creds.Relay))
		fact("Receipt", cmp.Or(f.account.Email, "none stored"))
	}
	if IsProjectOp(o.Kind) {
		v.projectView(f, fact)
	}
	switch o.Kind {
	case OpLinkRedeem, OpLinkScope, OpProjectRedeem, OpProjectAdd, OpProjectScope:
		fact("Files in your agent proposed", yesNo(valueOr(f.params.Files, false)))
		fact("Wake your agent proposed", onOff(valueOr(f.params.Wake, false)))
	}
	return v, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
