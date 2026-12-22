package paths

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// maxSmallFile caps the credentials and config files.
const maxSmallFile = 8 << 10

var (
	ErrNoCredentials = errors.New("paths: no credentials")
	// ErrInsecureFile reports a file that is a symlink, not regular, owned
	// by another user or open to group or others.
	ErrInsecureFile = errors.New("paths: file is not private")
	// ErrBadCredentials reports stored credentials whose account or
	// device token does not have the contract's form.
	ErrBadCredentials = errors.New("paths: credentials are invalid")
)

// Credentials are the relay login of this device. The device token is a
// secret.
type Credentials struct {
	Relay       string       `json:"relay"`
	Account     string       `json:"account"`
	DeviceID    devicekey.ID `json:"device_id"`
	DeviceToken string       `json:"device_token"`
}

// Check reports whether the relay-issued fields have the contract's form,
// since they are printed and sent back to the relay.
func (c Credentials) Check() error {
	switch {
	case !api.ValidID(c.Account):
		return fmt.Errorf("%w: the account is not a valid ID", ErrBadCredentials)
	case !api.ValidDeviceToken(c.DeviceToken):
		return fmt.Errorf("%w: the device token is malformed", ErrBadCredentials)
	}
	return nil
}

// LoadCredentials reads Data/credentials.json and checks it.
func LoadCredentials(d Dirs) (Credentials, error) {
	var c Credentials
	b, err := readPrivate(d.CredentialsFile())
	if errors.Is(err, fs.ErrNotExist) {
		return c, ErrNoCredentials
	}
	if err != nil {
		return c, err
	}
	if err := canonjson.DecodeStrict(b, &c); err != nil {
		return Credentials{}, fmt.Errorf("paths: credentials: %w", err)
	}
	if err := c.Check(); err != nil {
		return Credentials{}, fmt.Errorf("%w in %s", err, d.CredentialsFile())
	}
	return c, nil
}

// SaveCredentials replaces Data/credentials.json atomically with mode 0600.
func SaveCredentials(d Dirs, c Credentials) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writePrivate(d.CredentialsFile(), b)
}

// readPrivate reads a small file that must be a regular file owned by the
// current user and closed to group and others.
func readPrivate(path string) ([]byte, error) { return readOwned(path, 0o077) }

// readOwned reads a small regular file owned by the current user whose
// mode has none of the bits in deny.
func readOwned(path string, deny os.FileMode) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%w: %s is a symlink", ErrInsecureFile, path)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInsecureFile, path)
	case !ok || int(st.Uid) != os.Getuid():
		return nil, fmt.Errorf("%w: %s is owned by another user", ErrInsecureFile, path)
	case fi.Mode().Perm()&deny != 0:
		return nil, fmt.Errorf("%w: %s has mode %v", ErrInsecureFile, path, fi.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSmallFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSmallFile {
		return nil, fmt.Errorf("paths: %s is too large", path)
	}
	return b, nil
}

// TempPattern matches the names of the temporary files that replace the
// private file at path. A crash can leave one behind.
func TempPattern(path string) string { return "." + filepath.Base(path) + ".*.tmp" }

// writePrivate replaces path with data through a synced 0600 temporary file
// in the same directory.
func writePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, TempPattern(path))
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	done = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// Config is Config/config.json. WakeBypassSessions lets sessions in
// bypass mode be woken. UpdateCheck lets the daemon look for a new release
// once a day.
type Config struct {
	Relay              string `json:"relay"`
	WakeBypassSessions bool   `json:"wake_bypass_sessions,omitempty"`
	UpdateCheck        bool   `json:"update_check"`
}

// LoadConfig reads Config/config.json; a missing file or relay means
// DefaultRelay, and a missing update_check that it is on. The file is not
// secret, but others must not be able to change where this device logs in.
func LoadConfig(d Dirs) (Config, error) {
	c := Config{Relay: DefaultRelay, UpdateCheck: true}
	b, err := readOwned(d.ConfigFile(), 0o022)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return Config{Relay: DefaultRelay}, err
	}
	if err := canonjson.DecodeStrict(b, &c); err != nil {
		return Config{}, fmt.Errorf("paths: config: %w", err)
	}
	if c.Relay == "" {
		c.Relay = DefaultRelay
	}
	return c, nil
}
