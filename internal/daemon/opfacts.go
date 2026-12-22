package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"falar.dev/falar/internal/daemon/store"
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
// goes back in the confirm request.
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
}

var opTitles = map[string]string{
	OpLinkInvite: "Create a link invite", OpLinkRedeem: "Redeem a link invite", OpLinkAccept: "Accept a link",
	OpLinkScope: "Change a link's scope", OpLinkRevoke: "End a link",
	OpDeviceApprove: "Approve a new device", OpDeviceRevoke: "Revoke a device", OpWithdraw: "Withdraw from contract",
}

// OpTitle names what an operation of kind does, in fixed words.
func OpTitle(kind string) string { return opTitles[kind] }

// opFacts is what an operation rests on, read from the daemon's state now.
// Link is the zero link for a kind that names none, and its holder is the
// session itself.
type opFacts struct {
	params  OpParams
	session store.Session
	link    store.Link
}

// readOpFacts reads the facts of o. A user error means o cannot run as it
// was prepared: its session ended, or no longer holds its link.
func (d *daemon) readOpFacts(o store.Op) (opFacts, error) {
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
	return f, nil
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
	}{kind, f.session.ID, f.session.Name, f.session.Dir, f.link.ID, f.link.Label, f.link.State,
		f.link.SessionName, f.link.Workdir, f.link.FilesIn, f.link.Wake}) // strings and booleans only
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// opDigest is the digest of o's facts as they are now.
func (d *daemon) opDigest(o store.Op) (string, error) {
	f, err := d.readOpFacts(o)
	if err != nil {
		return "", err
	}
	return f.digest(o.Kind), nil
}

// unchangedFacts reads the facts of o and deletes o when they are not the
// ones it was prepared on: the user must not decide on a request whose
// meaning moved since.
func (d *daemon) unchangedFacts(o store.Op) (opFacts, error) {
	f, err := d.readOpFacts(o)
	var ue *userError
	if err != nil && !errors.As(err, &ue) {
		return opFacts{}, err
	}
	if err == nil && f.digest(o.Kind) == o.Digest {
		return f, nil
	}
	if err := d.store.DeleteOp(o.ID); err != nil {
		return opFacts{}, err
	}
	return opFacts{}, errOpChanged
}

// opView shows the operation ref names by ID or code.
func (d *daemon) opView(_ context.Context, ref string) (OpView, error) {
	o, err := d.pendingOp(ref)
	if err != nil {
		return OpView{}, err
	}
	return d.viewOp(o)
}

// opViews shows every operation that waits for the user, oldest first.
func (d *daemon) opViews(context.Context) ([]OpView, error) {
	ops, err := d.store.Ops()
	if err != nil {
		return nil, err
	}
	out := []OpView{}
	for _, o := range ops {
		if o.Step != 0 || !d.now().Before(o.ExpiresAt) {
			continue
		}
		v, err := d.viewOp(o)
		if errors.Is(err, errOpChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (d *daemon) viewOp(o store.Op) (OpView, error) {
	f, err := d.unchangedFacts(o)
	if err != nil {
		return OpView{}, err
	}
	v := OpView{ID: o.ID, Code: o.Code, Kind: o.Kind, SessionName: f.session.Name, SessionDir: f.session.Dir, Harness: f.session.Harness,
		PreparedAt: o.CreatedAt, ExpiresAt: o.ExpiresAt, HolderName: f.link.SessionName, HolderDir: f.link.Workdir,
		Facts: []OpFact{}, Chosen: []OpFact{}, Proposed: f.params, Step: o.Step, Digest: o.Digest}
	fact := func(label, value string) { v.Facts = append(v.Facts, OpFact{label, value}) }
	if f.link.ID != "" {
		fact("Link", f.link.Label)
	}
	switch o.Kind {
	case OpLinkInvite, OpLinkRedeem:
		v.Chosen = append(v.Chosen, OpFact{"Label your agent proposed", f.params.Label})
	case OpLinkScope:
		fact("Files in now", yesNo(f.link.FilesIn))
		fact("Wake now", onOff(f.link.Wake))
	case OpLinkRevoke:
		n, err := d.store.LinkUnread(f.link.ID)
		if err != nil {
			return OpView{}, err
		}
		fact("Unread messages ending it deletes", strconv.Itoa(n))
	}
	if o.Kind == OpLinkRedeem || o.Kind == OpLinkScope {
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
