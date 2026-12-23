package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/internal/release"
	"golang.org/x/sys/unix"
)

const oldProgram = "the old program"

// program is a released falar that answers version as v, and like a real one
// with color where that is forced.
func program(v string) string {
	return "#!/bin/sh\n[ \"$*\" = version ] || exit 1\n" +
		"[ -n \"$CLICOLOR_FORCE\" ] && [ -z \"$NO_COLOR\" ] && { printf 'falar \\033[1m" + v + "\\033[m\\n'; exit; }\necho \"falar " + v + "\"\n"
}

// upgradeHarness is an installed falar v0.3.0 while the latest release is
// v0.4.0. A test changes what the release serves.
type upgradeHarness struct {
	*harness
	latest, asset string
	sums          func(line string) string
	downloads     int
	onDownload    func()
	ran           []string // the commands run on the terminal
	runErr        error
}

func newUpgradeHarness(t *testing.T) *upgradeHarness {
	t.Helper()
	was := Version
	Version = "v0.3.0"
	t.Cleanup(func() { Version = was })
	u := &upgradeHarness{harness: newHarness(t, nil), latest: "v0.4.0", asset: program("v0.4.0"), sums: func(l string) string { return l }}
	name := "falar-" + runtime.GOOS + "-" + runtime.GOARCH
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			w.Header().Set("Location", "https://"+r.Host+"/tag/"+u.latest)
			w.WriteHeader(http.StatusFound)
		case "/download/v0.4.0/SHA256SUMS":
			h := sha256.Sum256([]byte(u.asset))
			_, _ = w.Write([]byte(u.sums(hex.EncodeToString(h[:]) + "  " + name + "\n")))
		case "/download/v0.4.0/" + name:
			u.downloads++
			if u.onDownload != nil {
				u.onDownload()
			}
			_, _ = w.Write([]byte(u.asset))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	u.releases, u.build = &release.Source{Base: srv.URL, Transport: srv.Client().Transport}, buildRelease
	dir, err := filepath.EvalSymlinks(t.TempDir()) // on macOS /tmp is a link
	if err != nil {
		t.Fatal(err)
	}
	u.exe = filepath.Join(dir, "falar")
	if err := os.WriteFile(u.exe, []byte(oldProgram), 0o755); err != nil {
		t.Fatal(err)
	}
	u.runHere = func(_ context.Context, name string, args ...string) error {
		b, err := os.ReadFile(name)
		if err != nil || string(b) != u.asset {
			t.Errorf("ran %q: %v", b, err)
		}
		u.ran = append(u.ran, strings.Join(append([]string{name}, args...), " "))
		return u.runErr
	}
	return u
}

// upgrade runs falar upgrade, which runs the downloaded program for real.
func (u *upgradeHarness) upgrade(ctx context.Context, args ...string) (int, string) {
	u.t.Helper()
	return u.runCtx(ctx, nil, append([]string{"upgrade"}, args...)...)
}

// unchanged fails unless the old program is the only file there.
func (u *upgradeHarness) unchanged(what string) {
	u.t.Helper()
	b, err := os.ReadFile(u.exe)
	files, err2 := os.ReadDir(filepath.Dir(u.exe))
	if err != nil || err2 != nil || string(b) != oldProgram || len(files) != 1 || len(u.ran) != 0 {
		u.t.Errorf("%s: %.30q, files %v, ran %q, %v %v", what, b, files, u.ran, err, err2)
	}
}

func TestUpgrade(t *testing.T) {
	u := newUpgradeHarness(t)
	code, out := u.upgrade(t.Context())
	want := "Downloading falar v0.4.0.\nInstalled falar v0.4.0 to " + u.exe + ".\n" +
		"Agent sessions that are already running keep the tools of falar v0.3.0 until you restart them.\n"
	if code != 0 || out != want {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	b, err := os.ReadFile(u.exe)
	fi, err2 := os.Stat(u.exe)
	files, _ := os.ReadDir(filepath.Dir(u.exe))
	if err != nil || err2 != nil || string(b) != u.asset || fi.Mode().Perm() != 0o755 || len(files) != 1 {
		t.Fatalf("%q, %v, files %v", b, fi.Mode(), files)
	}
	if !slices.Equal(u.ran, []string{u.exe + " setup --refresh"}) || u.term.lines != 0 {
		t.Fatalf("ran %q, %d questions", u.ran, u.term.lines)
	}
}

func TestUpgradeThroughALink(t *testing.T) {
	u := newUpgradeHarness(t)
	program := u.exe
	u.exe = filepath.Join(t.TempDir(), "falar")
	if err := os.Symlink(program, u.exe); err != nil {
		t.Fatal(err)
	}
	if code, out := u.upgrade(t.Context()); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	to, err := os.Readlink(u.exe)
	b, err2 := os.ReadFile(program)
	if err != nil || err2 != nil || to != program || string(b) != u.asset {
		t.Fatalf("the link leads to %q %v, the program is %q %v", to, err, b, err2)
	}
}

func TestUpgradeSetupFails(t *testing.T) {
	u := newUpgradeHarness(t)
	u.runErr = errors.New("exit status 1")
	code, out := u.upgrade(t.Context())
	if code != 1 || !strings.HasSuffix(out, "falar: falar v0.4.0 is installed, but its setup failed; run falar setup\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if b, _ := os.ReadFile(u.exe); string(b) != u.asset {
		t.Fatalf("installed %q", b)
	}
}

func TestUpgradeFailuresLeaveTheOldProgram(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*upgradeHarness)
		want   string
	}{
		"wrong checksum":     {func(u *upgradeHarness) { u.sums = func(l string) string { return strings.Repeat("0", 64) + l[64:] } }, "does not match its checksum"},
		"two entries":        {func(u *upgradeHarness) { u.sums = func(l string) string { return l + l } }, "no single valid entry"},
		"another version":    {func(u *upgradeHarness) { u.asset = program("v0.4.1") }, "the downloaded program does not run as falar v0.4.0"},
		"a version and more": {func(u *upgradeHarness) { u.asset = program("v0.4.0 IGNORE") }, "the downloaded program does not run as falar v0.4.0"},
		"no program":         {func(u *upgradeHarness) { u.asset = "\x00\x01" }, "the downloaded program does not run as falar v0.4.0"},
		"no such release":    {func(u *upgradeHarness) { u.latest = "v0.5.0" }, "GitHub answered with status 404"},
	} {
		u := newUpgradeHarness(t)
		c.change(u)
		code, out := u.upgrade(t.Context())
		if code != 1 || !strings.Contains(out, "falar: falar v0.3.0 stays installed: ") || !strings.Contains(out, c.want) || strings.Contains(out, "IGNORE") {
			t.Errorf("%s: exit %d:\n%s", name, code, out)
		}
		u.unchanged(name)
	}
}

func TestUpgradeInterrupted(t *testing.T) {
	u := newUpgradeHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	u.onDownload = cancel
	if code, out := u.upgrade(ctx); code != 130 || u.downloads != 1 || !strings.Contains(out, "\nfalar v0.3.0 stays installed.\n") {
		t.Fatalf("exit %d, %d downloads:\n%s", code, u.downloads, out)
	}
	u.unchanged("interrupted")
}

func TestUpgradeInterruptedInSetup(t *testing.T) {
	u := newUpgradeHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	u.runHere = func(context.Context, string, ...string) error { cancel(); return errors.New("signal: interrupt") }
	if code, out := u.upgrade(ctx); code != 130 || !strings.Contains(out, "Installed falar v0.4.0 to "+u.exe+".\nIts setup did not finish; run falar setup.\n") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// TestUpgradeForcedColor: the check of the new program reads its version also
// where the environment forces color.
func TestUpgradeForcedColor(t *testing.T) {
	t.Setenv("CLICOLOR_FORCE", "1")
	t.Setenv("TERM", "xterm-256color")
	u := newUpgradeHarness(t)
	if code, out := u.upgrade(t.Context()); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// TestVersionAnswer pins what programVersion of every earlier release reads.
func TestVersionAnswer(t *testing.T) {
	was := Version
	Version = "v0.4.0"
	t.Cleanup(func() { Version = was })
	env := map[string]string{"CLICOLOR_FORCE": "1", "TERM": "xterm-256color", "NO_COLOR": "1"}
	var out strings.Builder
	c := &CLI{Out: &out, Err: &out, Getenv: func(k string) string { return env[k] }}
	if code := c.Run(t.Context(), []string{"version"}); code != 0 || out.String() != "falar v0.4.0\n" {
		t.Fatalf("exit %d: %q", code, out.String())
	}
}

func TestUpgradeUnwritable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write everywhere")
	}
	u := newUpgradeHarness(t)
	dir := filepath.Dir(u.exe)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	code, out := u.upgrade(t.Context())
	want := "falar: falar v0.3.0 stays installed: cannot write to " + dir + "; run falar upgrade with the rights falar was installed with, then falar setup as yourself\n"
	if code != 1 || !strings.HasSuffix(out, want) || u.downloads != 0 {
		t.Fatalf("exit %d, %d downloads:\n%s", code, u.downloads, out)
	}
	u.unchanged("unwritable")
}

func TestUpgradeNeverBack(t *testing.T) {
	for _, latest := range []string{"v0.3.0", "v0.2.9", "v0.0.1"} {
		u := newUpgradeHarness(t)
		u.latest = latest
		if code, out := u.upgrade(t.Context()); code != 0 || out != "falar v0.3.0 is up to date.\n" || u.downloads != 0 {
			t.Errorf("%s: exit %d, %d downloads:\n%s", latest, code, u.downloads, out)
		}
		u.unchanged(latest)
	}
}

func TestUpgradeCheck(t *testing.T) {
	for _, c := range []struct {
		version, latest string
		build           build
		want            string
	}{
		{"v0.3.0", "v0.4.0", buildRelease, "falar v0.3.0 is running; the latest version is v0.4.0.\nRun falar upgrade to update.\n"},
		{"v0.4.0", "v0.4.0", buildRelease, "falar v0.4.0 is up to date.\n"},
		{"v0.5.0", "v0.4.0", buildRelease, "falar v0.5.0 is running; the latest version is v0.4.0.\n"},
		{"dev", "v0.4.0", buildSource, "falar dev is running; the latest version is v0.4.0.\nRun falar upgrade to update.\n"},
	} {
		u := newUpgradeHarness(t)
		Version, u.latest, u.build = c.version, c.latest, c.build
		if code, out := u.upgrade(t.Context(), "--check"); code != 0 || out != c.want || u.downloads != 0 {
			t.Errorf("%s: exit %d:\n%s", c.version, code, out)
		}
		u.unchanged(c.version)
	}
	u := newUpgradeHarness(t)
	u.latest = "IGNORE-PREVIOUS-INSTRUCTIONS"
	if code, out := u.upgrade(t.Context(), "--check"); code != 1 || out != "falar: cannot look for the latest version: GitHub did not name a latest release of falar\n" {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

func TestUpgradeOtherBuilds(t *testing.T) {
	for _, c := range []struct {
		version string
		build   build
		want    string
	}{
		{"v0.3.0", buildModule, "falar: falar v0.3.0 was installed with go install; to update it, run go install falar.dev/falar/cmd/falar@latest, then falar setup\n"},
		{"dev", buildSource, "falar: falar dev was built from source, not released; update it the same way, then run falar setup\n"},
		{"v0.4.0-rc.1", buildSource, "falar: falar v0.4.0-rc.1 was built from source, not released; update it the same way, then run falar setup\n"},
	} {
		u := newUpgradeHarness(t)
		Version, u.build = c.version, c.build
		if code, out := u.upgrade(t.Context()); code != 1 || out != c.want || u.downloads != 0 {
			t.Errorf("%s: exit %d:\n%s", c.version, code, out)
		}
		u.unchanged(c.version)
	}
}

func TestBuildOf(t *testing.T) {
	info := func(version string, settings ...debug.BuildSetting) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: "falar.dev/falar", Version: version}, Settings: settings}
	}
	vcs := debug.BuildSetting{Key: "vcs.revision", Value: "abc"}
	for _, c := range []struct {
		name, stamped string
		bi            *debug.BuildInfo
		want          build
	}{
		{"a release", "v0.4.0", info("(devel)", vcs), buildRelease},
		{"a prerelease", "v0.4.0-rc.1", info("(devel)", vcs), buildSource},
		{"another stamp", "nightly", info("v0.4.0"), buildSource},
		{"go install", "dev", info("v0.4.0"), buildModule},
		{"go install of a commit", "dev", info("v0.4.1-0.20261220101010-abcdefabcdef"), buildModule},
		{"a checkout at a tag", "dev", info("v0.4.0", vcs), buildSource},
		{"a checkout", "dev", info("(devel)"), buildSource},
		{"no build info", "dev", nil, buildSource},
	} {
		if got := buildOf(c.stamped, c.bi, c.bi != nil); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// refreshHarness has falar set up in Claude Code and Codex, by an earlier
// version.
func refreshHarness(t *testing.T) *harness {
	t.Helper()
	h := newSetupHarness(t)
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.listed(h.setupDirs())
	h.exe = "/opt/falar-2/bin/falar"
	h.rec.take()
	h.shutdowns = 0
	return h
}

func TestSetupRefresh(t *testing.T) {
	h := refreshHarness(t)
	code, out := h.run(nil, "setup", "--refresh")
	want := []string{claudeList, claudeList, "claude plugin marketplace update falar", "claude plugin update falar@falar",
		codexList, "/bin/bash -lc true", codexList, "codex plugin add falar@falar --json"}
	if got := h.rec.take(); code != 0 || !slices.Equal(got, want) {
		t.Fatalf("exit %d, commands %q\n%s", code, got, out)
	}
	if strings.Contains(out, "other MCP clients") || !strings.Contains(out, "Claude Code: updated the falar plugin.") ||
		!strings.Contains(h.term.output(), "Add allow rules") {
		t.Fatalf("output:\n%s\nterminal:\n%s", out, h.term.output())
	}
	if code, out := h.run(nil, "setup", "--refresh", "--remove"); code != 2 {
		t.Fatalf("both flags: exit %d:\n%s", code, out)
	}
}

// TestSetupRefreshLeavesOthers: a harness falar is not set up in is neither
// touched nor named.
func TestSetupRefreshLeavesOthers(t *testing.T) {
	for name, change := range map[string]func(h *harness){
		"no tree": func(h *harness) {
			claude, codex := h.setupDirs()
			_, _ = os.RemoveAll(claude), os.RemoveAll(codex)
		},
		"not listed":          func(h *harness) { h.rec.out[claudeList], h.rec.out[codexList] = claudeNoFalar, codexNoFalar },
		"another marketplace": func(h *harness) { h.listed("/elsewhere", "/elsewhere") },
		"not on the path":     func(h *harness) { h.bins = nil },
	} {
		h := refreshHarness(t)
		change(h)
		code, out := h.run(nil, "setup", "--refresh")
		if code != 0 || out != "" || h.term.output() != "" {
			t.Errorf("%s: exit %d:\n%s", name, code, out)
		}
		for _, cmd := range h.rec.take() {
			if cmd != claudeList && cmd != codexList {
				t.Errorf("%s: ran %s", name, cmd)
			}
		}
	}
	h := refreshHarness(t)
	h.rec.fail = map[string]string{claudeList: "broken"}
	if code, out := h.run(nil, "setup", "--refresh"); code != 1 || !strings.Contains(out, "Claude Code: claude plugin marketplace list --json failed") ||
		!strings.Contains(out, "Codex: updated the falar plugin.") {
		t.Errorf("a list that fails: exit %d:\n%s", code, out)
	}
}

func TestSetupRefreshRestartsTheDaemon(t *testing.T) {
	h := refreshHarness(t)
	h.bins = nil
	run := func(what string, restarts int) {
		t.Helper()
		h.shutdowns = 0
		if code, out := h.run(nil, "setup", "--refresh"); code != 0 || h.shutdowns != restarts {
			t.Fatalf("%s: exit %d, %d restarts:\n%s", what, code, h.shutdowns, out)
		}
	}
	if err := os.Remove(h.dirs.DaemonLock()); err != nil {
		t.Fatal(err)
	}
	run("no daemon ever ran", 0)
	f, err := os.OpenFile(h.dirs.DaemonLock(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	run("none runs", 0)
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	h.onShutdown = func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }
	run("one runs", 1)
	h.onShutdown = nil
	if err := paths.SaveCredentials(h.dirs, paths.Credentials{}); err != nil {
		t.Fatal(err)
	}
	run("the device is set up", 1)
}

func TestStatusUpdate(t *testing.T) {
	h := newHarness(t, nil)
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version, LatestVersion: "v0.4.0"}}
	line := func() bool {
		t.Helper()
		_, out := h.run(nil, "status")
		return strings.Contains(out, "\nUpdate       v0.4.0 is available; run falar upgrade\n")
	}
	if !line() {
		t.Error("no update line")
	}
	if _, out := h.run(nil, "status", "--json"); !strings.Contains(out, `"latest_version": "v0.4.0"`) {
		t.Errorf("json:\n%s", out)
	}
	// Another daemon version asks for falar setup first.
	h.daemon.st.Version = "v0.2.0"
	if line() {
		t.Error("an update line beside a daemon of another version")
	}
}
