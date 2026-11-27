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
	"strings"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
)

// MaxFile is the largest key file Load reads.
const MaxFile = 1 << 20

const fileVersion = 1

var (
	ErrNotFound      = errors.New("keystore: no key file")
	ErrInsecurePerms = errors.New("keystore: key file or its directory is not private")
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
// current encryption key; retired entries stay until Without drops them so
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

// NewJoinKey replaces the current encryption key with a new random one and
// returns its public key. It is for a device that is in no chain: every
// pairing attempt commits to a key no earlier attempt revealed, and the
// replaced key is dropped since no chain names it. The caller saves k
// before it sends a Commit that names the new key.
func (k *Keys) NewJoinKey() (devicekey.EncPublic, error) {
	i, err := k.current()
	if err != nil {
		return nil, err
	}
	key, err := devicekey.GenerateEncKey()
	if err != nil {
		return nil, err
	}
	b, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	out := k.clone(len(k.Enc))
	out.Enc[i] = StoredEnc{Key: b, Created: time.Now().UTC()}
	*k = out
	return key.Public(), nil
}

// Without returns a copy of k without the retired keys for whose KeyID drop
// reports true. The current key is always kept, and so is an entry that
// does not parse, which Save would refuse anyway.
func (k Keys) Without(drop func(devicekey.KeyID) bool) Keys {
	out := Keys{Seed: k.Seed, Enc: make([]StoredEnc, 0, len(k.Enc))}
	for _, e := range k.Enc {
		if !e.Retired.IsZero() {
			if key, err := parse(e); err == nil && drop(key.Public().KeyID()) {
				continue
			}
		}
		e.Key = bytes.Clone(e.Key)
		out.Enc = append(out.Enc, e)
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
// symlink, owned by the current user and not accessible to group or others,
// in a directory the current user owns and only it can write to.
func (s FileStore) Load() (Keys, error) {
	data, err := readFile(s.Path)
	if err != nil {
		return Keys{}, err
	}
	// Strict but not byte-compared: the file is local, and an encoder change
	// in a later build must not make the device's own keys unreadable.
	var ff fileFormat
	if err := canonjson.DecodeStrict(data, &ff); err != nil {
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

// readFile reads a key file under the rules of Load.
func readFile(path string) ([]byte, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := openNoFollow(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ErrNotFound
	case isSymlinkErr(err):
		return nil, fmt.Errorf("%w: symlink", ErrInsecurePerms)
	case err != nil:
		return nil, fmt.Errorf("keystore: open: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("keystore: stat: %w", err)
	}
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%w: mode %v", ErrInsecurePerms, fi.Mode())
	case !ownedByCurrentUser(fi):
		return nil, fmt.Errorf("%w: owned by another user", ErrInsecurePerms)
	case fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%w: mode %v", ErrInsecurePerms, fi.Mode().Perm())
	case fi.Size() > MaxFile:
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, fmt.Errorf("keystore: read: %w", err)
	}
	if len(data) > MaxFile {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Save replaces the key file atomically: it writes a 0600 temporary file in
// the same directory, syncs it, renames it over Path and syncs the
// directory. Missing directories are created with mode 0700 and synced into
// their parents. The directory must pass the same check as for Load. Temporary
// files an interrupted Save left behind are removed first.
func (s FileStore) Save(k Keys) error {
	if err := k.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(fileFormat{V: fileVersion, Seed: k.Seed, Enc: k.Enc})
	if err != nil {
		return fmt.Errorf("keystore: encode: %w", err)
	}
	return writeFile(s.Path, data)
}

// writeFile replaces the key file at path with data as Save describes.
func writeFile(path string, data []byte) error {
	if len(data) > MaxFile {
		return ErrTooLarge
	}
	dir := filepath.Dir(path)
	if err := mkdirAll(dir); err != nil {
		return err
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	prefix := "." + filepath.Base(path) + "."
	if err := removeStaleTemps(dir, prefix); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, prefix+"*"+tempSuffix)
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
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	renamed = true
	return syncDir(dir)
}

// mkdirAll creates dir and its missing parents with mode 0700 and syncs the
// parent of each one it created, so the new entries survive a crash.
func mkdirAll(dir string) error {
	var created []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		created = append(created, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if len(created) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	for _, d := range created {
		if err := syncDir(filepath.Dir(d)); err != nil {
			return err
		}
	}
	return nil
}

// checkDir requires dir to be a directory owned by the current user that
// group and others cannot write to, so no other user can swap the key file.
func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("keystore: stat directory: %w", err)
	case !fi.IsDir():
		return fmt.Errorf("%w: %s is not a directory", ErrInsecurePerms, dir)
	case !ownedByCurrentUser(fi):
		return fmt.Errorf("%w: directory owned by another user", ErrInsecurePerms)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%w: directory mode %v", ErrInsecurePerms, fi.Mode().Perm())
	}
	return nil
}

// removeStaleTemps deletes the temporary files of earlier Saves that did not
// finish; each holds a copy of the keys.
func removeStaleTemps(dir, prefix string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	for _, e := range entries {
		if n := e.Name(); !e.IsDir() && isTempName(n, prefix) {
			if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("keystore: remove stale temporary file: %w", err)
			}
		}
	}
	return nil
}

const tempSuffix = ".tmp"

// isTempName reports whether name has the shape os.CreateTemp gives the
// pattern prefix+"*"+tempSuffix: the random part is decimal digits, so a
// sibling store whose name extends this one's never matches.
func isTempName(name, prefix string) bool {
	mid, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	mid, ok = strings.CutSuffix(mid, tempSuffix)
	if !ok || mid == "" {
		return false
	}
	for i := range len(mid) {
		if mid[i] < '0' || mid[i] > '9' {
			return false
		}
	}
	return true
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
