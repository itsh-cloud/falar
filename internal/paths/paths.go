// Package paths locates falar's per-user directories and the files in them.
package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// DefaultRelay is the relay a new installation uses.
const DefaultRelay = "https://relay.falar.dev"

// ErrInsecureDir reports a directory that another user could read, replace
// or write into.
var ErrInsecureDir = errors.New("paths: directory is not private")

// Dirs are the directories falar keeps its files in. Each one exists, is a
// real directory owned by the current user and is closed to group and
// others.
type Dirs struct {
	Data    string
	Config  string
	Runtime string
}

func (d Dirs) KeysFile() string        { return filepath.Join(d.Data, "keys", "keys.json") }
func (d Dirs) LinkKeysFile() string    { return filepath.Join(d.Data, "keys", "links.json") }
func (d Dirs) ProjectKeysFile() string { return filepath.Join(d.Data, "keys", "projects.json") }
func (d Dirs) CredentialsFile() string { return filepath.Join(d.Data, "credentials.json") }
func (d Dirs) StateDB() string         { return filepath.Join(d.Data, "state.db") }
func (d Dirs) DaemonLog() string       { return filepath.Join(d.Data, "daemon.log") }
func (d Dirs) DaemonSocket() string    { return filepath.Join(d.Runtime, "daemon.sock") }
func (d Dirs) AdminSocket() string     { return filepath.Join(d.Runtime, "admin.sock") }
func (d Dirs) DaemonLock() string      { return filepath.Join(d.Data, "daemon.lock") }
func (d Dirs) ConfigFile() string      { return filepath.Join(d.Config, "config.json") }

// Resolve returns the current user's directories, creating missing ones
// with mode 0700.
func Resolve() (Dirs, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Dirs{}, fmt.Errorf("paths: %w", err)
	}
	return resolve(runtime.GOOS, os.Getenv, home, os.Getuid())
}

func resolve(goos string, getenv func(string) string, home string, uid int) (Dirs, error) {
	var d Dirs
	if goos == "darwin" {
		app := filepath.Join(home, "Library", "Application Support", "falar")
		d = Dirs{Data: app, Config: app, Runtime: filepath.Join(app, "run")}
	} else {
		d.Data = filepath.Join(xdg(getenv, "XDG_DATA_HOME", filepath.Join(home, ".local", "share")), "falar")
		d.Config = filepath.Join(xdg(getenv, "XDG_CONFIG_HOME", filepath.Join(home, ".config")), "falar")
		d.Runtime = filepath.Join(d.Data, "run")
		if r := xdg(getenv, "XDG_RUNTIME_DIR", ""); r != "" {
			d.Runtime = filepath.Join(r, "falar")
		}
	}
	// Data first: the runtime fallback lives inside it.
	for _, dir := range []string{d.Data, d.Config, d.Runtime} {
		if err := ensureDir(dir, uid); err != nil {
			return Dirs{}, err
		}
	}
	return d, nil
}

// xdg reads an XDG base directory variable. The specification says relative
// values are invalid and must be ignored.
func xdg(getenv func(string) string, name, fallback string) string {
	if v := getenv(name); filepath.IsAbs(v) {
		return v
	}
	return fallback
}

// ensureDir creates dir if missing and checks the directory itself with
// Lstat, so a symlink planted in its place is refused rather than followed.
func ensureDir(dir string, uid int) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("paths: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("paths: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a symlink", ErrInsecureDir, dir)
	case !fi.IsDir():
		return fmt.Errorf("%w: %s is not a directory", ErrInsecureDir, dir)
	case !ok || int(st.Uid) != uid:
		return fmt.Errorf("%w: %s is owned by another user", ErrInsecureDir, dir)
	case fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%w: %s has mode %v", ErrInsecureDir, dir, fi.Mode().Perm())
	}
	return nil
}
