package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

const (
	// MetaRejoinOld holds a RejoinOld while a device that paired again as
	// a new device has not yet revoked its old identity.
	MetaRejoinOld = "rejoin_old"
	// MetaPriorIDs holds this device's own earlier IDs, as a JSON list,
	// which it revokes once it is pinned.
	MetaPriorIDs = "prior_ids"

	warnRejoinKept = "rejoin_kept"

	// RejoinDirPrefix starts the name of each directory a rejoin moves the
	// old state into, inside the data directory; decimal digits follow.
	RejoinDirPrefix = "rejoin-"
	// KeysDirPrefix starts the name of each directory a login moves a
	// replaced key file into, inside the data directory; decimal digits
	// follow.
	KeysDirPrefix = "keys-"
	// MetaRetainedKeys lists, as hex key IDs, the encryption keys a join
	// kept as retired while this device held a genesis link of its own.
	MetaRetainedKeys = "retained_keys"
)

// RejoinOld is what a device that paired again as a new device keeps of
// its old identity: the old ID, the directories its old state was moved
// into, the genesis it must join again, and the targets of the own revoke
// links the old device had pending or refused.
type RejoinOld struct {
	OldID   devicekey.ID   `json:"old_id"`
	Dirs    []string       `json:"dirs"`
	Genesis chain.Hash     `json:"genesis"`
	Revoke  []devicekey.ID `json:"revoke"`
	// Name is the old device's name, the default name of a rejoin that a
	// later login continues.
	Name string `json:"name,omitempty"`
}

// ValidRejoinDir reports whether name is a directory name a rejoin
// creates: the prefix followed by decimal digits.
func ValidRejoinDir(name string) bool { return validDir(name, RejoinDirPrefix) }

// ValidKeysDir reports whether name is a directory name a replaced key file
// is moved into.
func ValidKeysDir(name string) bool { return validDir(name, KeysDirPrefix) }

func validDir(name, prefix string) bool {
	digits, ok := strings.CutPrefix(name, prefix)
	if !ok || digits == "" {
		return false
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

// settleRejoin revokes, while they are active, the old ID of a rejoin, the
// revoke targets it carried and this device's prior IDs. Once none is
// active it deletes the directories the old state was moved into, or keeps
// them with a notice when the old ID never appears in the chain. Every
// target comes from this device's own records, never from the relay or a
// pairing.
func (d *daemon) settleRejoin(ctx context.Context) {
	var old RejoinOld
	_, hasOld, err := d.store.GetMeta(MetaRejoinOld)
	if err == nil && hasOld {
		err = loadMetaJSON(d.store, MetaRejoinOld, "rejoin record", &old)
	}
	var prior []devicekey.ID
	if err == nil {
		err = loadMetaJSON(d.store, MetaPriorIDs, "prior IDs", &prior)
	}
	if err != nil {
		d.log.Error("cannot read the rejoin record", "err", err)
		return
	}
	targets := prior
	if hasOld {
		targets = append(append(targets, old.OldID), old.Revoke...)
	}
	if len(targets) == 0 {
		return
	}
	for _, id := range targets {
		if id == d.self || !targetActive(d.chain.State(), id) {
			continue
		}
		if _, err := d.revoke(ctx, id); err != nil {
			if ctx.Err() == nil {
				d.log.Warn("cannot revoke an earlier identity of this device", "device", id.String(), "err", cutForLog(err.Error()))
			}
			return
		}
	}
	st := d.chain.State()
	for _, id := range targets {
		if id != d.self && targetActive(st, id) {
			return
		}
	}
	if err := d.store.DeleteMeta(MetaPriorIDs); err != nil {
		d.log.Error("cannot clear the prior IDs", "err", err)
		return
	}
	if !hasOld {
		return
	}
	links, err := d.store.Links()
	if err != nil {
		d.log.Error("cannot read the chain", "err", err)
		return
	}
	if idReserved(links, old.OldID) {
		d.removeRejoinDirs(old.Dirs)
	} else {
		d.warn(warnRejoinKept, old.OldID.String(), fmt.Sprintf("this device's old ID %s is not in the device list, so its old state was kept in %s; "+
			"delete it once nothing in it is needed", old.OldID, strings.Join(old.Dirs, ", ")))
	}
	if err := d.store.DeleteMeta(MetaRejoinOld); err != nil {
		d.log.Error("cannot clear the rejoin record", "err", err)
	}
}

// targetActive reports whether id is an active entry or enrollment key of s.
func targetActive(s *chain.State, id devicekey.ID) bool {
	if _, ok := s.Device(id); ok {
		return true
	}
	for _, e := range s.Enrollments() {
		if e.ID == id {
			return true
		}
	}
	return false
}

// removeRejoinDirs deletes each named directory directly inside the data
// directory, skipping a name a rejoin does not create and anything that is
// not a real directory, so a changed record cannot point the removal
// elsewhere.
func (d *daemon) removeRejoinDirs(names []string) {
	data := d.cfg.dirs.Data
	if data == "" {
		return
	}
	for _, name := range names {
		if !ValidRejoinDir(name) {
			d.log.Error("refused to remove a directory a rejoin did not create", "name", cutForLog(name))
			continue
		}
		path := filepath.Join(data, name)
		fi, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			d.log.Error("cannot remove the old state", "err", err)
			continue
		case !fi.IsDir():
			d.log.Error("refused to remove the old state: not a directory", "name", name)
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			d.log.Error("cannot remove the old state", "err", err)
		}
	}
}

// settleRetained deletes the key material a login kept instead of
// destroying it on a relay's answer: the key files in keys-<digits>
// directories and the retired keys meta retained_keys lists. That waits for
// a pin on a chain whose first link is not this device's own genesis, which
// only a pairing confirmed by its SAS or a recovery gives; a kept key file
// also waits until its ID is not active in that chain.
func (d *daemon) settleRetained() {
	st := d.chain.State()
	own, err := d.store.OwnLinks()
	if err != nil {
		d.log.Error("cannot read the own links", "err", err)
		return
	}
	for _, o := range own {
		if o.Seq == 0 && o.Link.Hash() == st.Genesis() {
			return
		}
	}
	d.dropRetainedKeys(st)
	data := d.cfg.dirs.Data
	if data == "" {
		return
	}
	entries, err := os.ReadDir(data)
	if err != nil {
		d.log.Error("cannot read the data directory", "err", err)
		return
	}
	for _, e := range entries {
		if !ValidKeysDir(e.Name()) {
			continue
		}
		path := filepath.Join(data, e.Name())
		if fi, err := os.Lstat(path); err != nil || !fi.IsDir() {
			continue
		}
		// A login stopped before its key file reached the directory.
		if names, err := os.ReadDir(path); err == nil && len(names) == 0 {
			if err := os.Remove(path); err != nil {
				d.log.Error("cannot remove an empty kept key directory", "err", err)
			}
			continue
		}
		keys, err := keystore.FileStore{Path: filepath.Join(path, filepath.Base(d.cfg.dirs.KeysFile()))}.Load()
		if err != nil {
			d.log.Error("cannot read a kept key file", "name", e.Name(), "err", err)
			continue
		}
		if _, active := st.Device(devicekey.NewSigner(keys.Seed).ID()); active {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			d.log.Error("cannot remove a kept key file", "err", err)
		}
	}
}

// dropRetainedKeys deletes the retired keys meta retained_keys lists,
// unless st names one as this device's key.
func (d *daemon) dropRetainedKeys(st *chain.State) {
	var names []string
	if err := loadMetaJSON(d.store, MetaRetainedKeys, "retained keys", &names); err != nil {
		d.log.Error("cannot read the retained keys", "err", err)
		return
	}
	if len(names) == 0 {
		return
	}
	d.rotateMu.Lock()
	defer d.rotateMu.Unlock()
	named := namedKeys(st, d.self)
	keys := d.currentKeys()
	kept := keys.Without(func(id devicekey.KeyID) bool {
		_, isNamed := named[id]
		return !isNamed && slices.Contains(names, keyName(id))
	})
	if len(kept.Enc) != len(keys.Enc) {
		if err := d.cfg.keySaver.Save(kept); err != nil {
			d.log.Error("cannot delete retained encryption keys", "err", err)
			return
		}
		d.setKeys(kept)
	}
	if err := d.store.DeleteMeta(MetaRetainedKeys); err != nil {
		d.log.Error("cannot clear the retained keys", "err", err)
	}
}
