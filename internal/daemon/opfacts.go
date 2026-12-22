package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"falar.dev/falar/internal/daemon/store"
)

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
