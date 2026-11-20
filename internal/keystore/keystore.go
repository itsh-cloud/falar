// Package keystore keeps a device's seed and encryption keys in a local
// file, for hosts without an OS keychain.
//
// A rotate link may be appended to the chain only after Save of the rotated
// keys has returned. Otherwise a crash can leave the chain naming a key whose
// private half was never written, and other devices would seal to it.
package keystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"falar.dev/falar/protocol/devicekey"
)

// MaxFile is the largest key file Load reads.
const MaxFile = 1 << 20

const fileVersion = 1

var (
	ErrNotFound      = errors.New("keystore: no key file")
	ErrInsecurePerms = errors.New("keystore: key file is not a private regular file")
	ErrTooLarge      = errors.New("keystore: key file too large")
	ErrCorrupt       = errors.New("keystore: invalid key file")
)

// StoredEnc is one encryption key in the form ParseEncKey accepts.
type StoredEnc struct {
	Key     []byte    `json:"key"`
	Created time.Time `json:"created"`
	Retired time.Time `json:"retired,omitzero"`
}

// Keys is a device's key material. The one entry with zero Retired is the
// current encryption key; retired entries stay until Prune drops them so
// messages sealed before a rotation still open.
type Keys struct {
	Seed devicekey.Seed `json:"seed"`
	Enc  []StoredEnc    `json:"enc"`
}

type fileFormat struct {
	V    int            `json:"v"`
	Seed devicekey.Seed `json:"seed"`
	Enc  []StoredEnc    `json:"enc"`
}

// Current returns the current encryption key.
func (k Keys) Current() (*devicekey.EncKey, error) {
	i, err := k.current()
	if err != nil {
		return nil, err
	}
	return parse(k.Enc[i])
}

// Lookup returns the stored key, current or retired, whose KeyID is id.
func (k Keys) Lookup(id devicekey.KeyID) (*devicekey.EncKey, bool) {
	for _, e := range k.Enc {
		key, err := parse(e)
		if err == nil && key.Public().KeyID() == id {
			return key, true
		}
	}
	return nil, false
}

// Rotate returns a copy of k in which the current key is retired at now and a
// new random key is current. The receiver is not modified.
func (k Keys) Rotate(now time.Time) (Keys, *devicekey.EncKey, error) {
	now = now.UTC()
	if now.IsZero() {
		return Keys{}, nil, errors.New("keystore: rotate at the zero time")
	}
	i, err := k.current()
	if err != nil {
		return Keys{}, nil, err
	}
	key, err := devicekey.GenerateEncKey()
	if err != nil {
		return Keys{}, nil, err
	}
	b, err := key.Bytes()
	if err != nil {
		return Keys{}, nil, err
	}
	out := k.clone(len(k.Enc) + 1)
	out.Enc[i].Retired = now
	out.Enc = append(out.Enc, StoredEnc{Key: b, Created: now})
	return out, key, nil
}

// Prune returns a copy of k without the keys retired before now - retention.
// The current key is always kept.
func (k Keys) Prune(now time.Time, retention time.Duration) Keys {
	cutoff := now.Add(-retention)
	out := Keys{Seed: k.Seed, Enc: make([]StoredEnc, 0, len(k.Enc))}
	for _, e := range k.Enc {
		if e.Retired.IsZero() || !e.Retired.Before(cutoff) {
			e.Key = bytes.Clone(e.Key)
			out.Enc = append(out.Enc, e)
		}
	}
	return out
}

func (k Keys) clone(capacity int) Keys {
	out := Keys{Seed: k.Seed, Enc: make([]StoredEnc, len(k.Enc), capacity)}
	for i, e := range k.Enc {
		e.Key = bytes.Clone(e.Key)
		out.Enc[i] = e
	}
	return out
}

func (k Keys) current() (int, error) {
	idx := -1
	for i, e := range k.Enc {
		if e.Retired.IsZero() {
			if idx >= 0 {
				return 0, fmt.Errorf("%w: more than one current key", ErrCorrupt)
			}
			idx = i
		}
	}
	if idx < 0 {
		return 0, fmt.Errorf("%w: no current key", ErrCorrupt)
	}
	return idx, nil
}

func (k Keys) validate() error {
	if _, err := k.current(); err != nil {
		return err
	}
	for _, e := range k.Enc {
		if _, err := parse(e); err != nil {
			return err
		}
	}
	return nil
}

func parse(e StoredEnc) (*devicekey.EncKey, error) {
	key, err := devicekey.ParseEncKey(e.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return key, nil
}

// FileStore keeps Keys in one JSON file.
type FileStore struct {
	Path string
}

// Load reads the key file. The path itself must be a regular file, not a
// symlink, owned by the current user and not accessible to group or others.
func (s FileStore) Load() (Keys, error) {
	f, err := openNoFollow(s.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Keys{}, ErrNotFound
	case isSymlinkErr(err):
		return Keys{}, fmt.Errorf("%w: symlink", ErrInsecurePerms)
	case err != nil:
		return Keys{}, fmt.Errorf("keystore: open: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return Keys{}, fmt.Errorf("keystore: stat: %w", err)
	}
	switch {
	case !fi.Mode().IsRegular():
		return Keys{}, fmt.Errorf("%w: mode %v", ErrInsecurePerms, fi.Mode())
	case !ownedByCurrentUser(fi):
		return Keys{}, fmt.Errorf("%w: owned by another user", ErrInsecurePerms)
	case fi.Mode().Perm()&0o077 != 0:
		return Keys{}, fmt.Errorf("%w: mode %v", ErrInsecurePerms, fi.Mode().Perm())
	case fi.Size() > MaxFile:
		return Keys{}, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return Keys{}, fmt.Errorf("keystore: read: %w", err)
	}
	if len(data) > MaxFile {
		return Keys{}, ErrTooLarge
	}
	var ff fileFormat
	if err := decodeCanonical(data, &ff); err != nil {
		return Keys{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if ff.V != fileVersion {
		return Keys{}, fmt.Errorf("%w: version %d", ErrCorrupt, ff.V)
	}
	k := Keys{Seed: ff.Seed, Enc: ff.Enc}
	if err := k.validate(); err != nil {
		return Keys{}, err
	}
	return k, nil
}

// Save replaces the key file atomically: it writes a 0600 temporary file in
// the same directory, syncs it, renames it over Path and syncs the
// directory. A missing directory is created with mode 0700.
func (s FileStore) Save(k Keys) error {
	if err := k.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(fileFormat{V: fileVersion, Seed: k.Seed, Enc: k.Enc})
	if err != nil {
		return fmt.Errorf("keystore: encode: %w", err)
	}
	if len(data) > MaxFile {
		return ErrTooLarge
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(s.Path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	renamed := false
	defer func() {
		if !renamed { // best effort: the error that got us here is the one returned
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("keystore: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("keystore: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("keystore: close: %w", err)
	}
	if err := os.Rename(tmp.Name(), s.Path); err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	renamed = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("keystore: sync directory: %w", err)
	}
	return nil
}

// decodeCanonical decodes b into v and accepts it only if json.Marshal(v)
// reproduces b exactly.
func decodeCanonical(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	re, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(re, b) {
		return errors.New("not in canonical form")
	}
	return nil
}
