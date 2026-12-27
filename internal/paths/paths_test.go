package paths

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveHonoursXDG(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	vars := map[string]string{
		"XDG_DATA_HOME":   filepath.Join(base, "data"),
		"XDG_CONFIG_HOME": filepath.Join(base, "config"),
		"XDG_RUNTIME_DIR": filepath.Join(base, "runtime"),
	}
	d, err := resolve("linux", env(vars), home, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	want := Dirs{
		Data:    filepath.Join(base, "data", "falar"),
		Config:  filepath.Join(base, "config", "falar"),
		Runtime: filepath.Join(base, "runtime", "falar"),
	}
	if d != want {
		t.Fatalf("got %+v, want %+v", d, want)
	}
	for _, dir := range []string{d.Data, d.Config, d.Runtime} {
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: mode %v", dir, fi.Mode())
		}
	}
}

func TestResolveDefaults(t *testing.T) {
	home := t.TempDir()
	vars := map[string]string{"XDG_DATA_HOME": "relative/ignored"}
	d, err := resolve("linux", env(vars), home, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(home, ".local", "share", "falar")
	want := Dirs{Data: data, Config: filepath.Join(home, ".config", "falar"), Runtime: filepath.Join(data, "run")}
	if d != want {
		t.Fatalf("got %+v, want %+v", d, want)
	}

	mac := t.TempDir()
	d, err = resolve("darwin", env(map[string]string{"XDG_DATA_HOME": t.TempDir()}), mac, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(mac, "Library", "Application Support", "falar")
	if want := (Dirs{Data: app, Config: app, Runtime: filepath.Join(app, "run")}); d != want {
		t.Fatalf("darwin: got %+v, want %+v", d, want)
	}
}

func TestResolveRefusesOpenDirs(t *testing.T) {
	for _, mode := range []os.FileMode{0o750, 0o705, 0o770, 0o777} {
		base := t.TempDir()
		data := filepath.Join(base, "data", "falar")
		if err := os.MkdirAll(data, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(data, mode); err != nil {
			t.Fatal(err)
		}
		vars := map[string]string{"XDG_DATA_HOME": filepath.Join(base, "data")}
		if _, err := resolve("linux", env(vars), base, os.Getuid()); !errors.Is(err, ErrInsecureDir) {
			t.Fatalf("mode %v: got %v, want ErrInsecureDir", mode, err)
		}
	}
}

func TestResolveRefusesForeignOwnerOrSymlink(t *testing.T) {
	base := t.TempDir()
	vars := map[string]string{"XDG_DATA_HOME": filepath.Join(base, "data")}
	if _, err := resolve("linux", env(vars), base, os.Getuid()+1); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("foreign owner: got %v, want ErrInsecureDir", err)
	}

	base = t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(base, "data", "falar")); err != nil {
		t.Fatal(err)
	}
	vars = map[string]string{"XDG_DATA_HOME": filepath.Join(base, "data")}
	if _, err := resolve("linux", env(vars), base, os.Getuid()); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("symlink: got %v, want ErrInsecureDir", err)
	}

	file := filepath.Join(base, "cfg")
	if err := os.MkdirAll(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(file, "falar"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	vars = map[string]string{"XDG_DATA_HOME": t.TempDir(), "XDG_CONFIG_HOME": file}
	if _, err := resolve("linux", env(vars), base, os.Getuid()); err == nil {
		t.Fatal("a regular file as the config directory was accepted")
	}
}

// The lock guards the data directory: two daemons with different runtime
// directories, as with another XDG_RUNTIME_DIR, must still exclude each other.
func TestLockInDataDir(t *testing.T) {
	d := Dirs{Data: "/d", Config: "/c", Runtime: "/r"}
	if got := filepath.Dir(d.DaemonLock()); got != d.Data {
		t.Fatalf("lock in %s, want the data directory", got)
	}
}

func TestFiles(t *testing.T) {
	d := Dirs{Data: "/d", Config: "/c", Runtime: "/r"}
	for _, c := range []struct{ got, want string }{
		{d.KeysFile(), "/d/keys/keys.json"},
		{d.LinkKeysFile(), "/d/keys/links.json"},
		{d.ProjectKeysFile(), "/d/keys/projects.json"},
		{d.CredentialsFile(), "/d/credentials.json"},
		{d.StateDB(), "/d/state.db"},
		{d.DaemonLog(), "/d/daemon.log"},
		{d.DaemonSocket(), "/r/daemon.sock"},
		{d.AdminSocket(), "/r/admin.sock"},
		{d.DaemonLock(), "/d/daemon.lock"},
		{d.ConfigFile(), "/c/config.json"},
	} {
		if c.got != c.want {
			t.Errorf("got %s, want %s", c.got, c.want)
		}
	}
}
