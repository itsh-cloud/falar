package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"golang.org/x/sys/unix"
)

// recorder stands in for the harness commands falar setup runs.
type recorder struct {
	mu    sync.Mutex
	calls []string
	// fail maps a command line to the output it fails with; out to the
	// output it succeeds with.
	fail map[string]string
	out  map[string]string
	// before runs ahead of each command; canceled lists the commands
	// that ran on an ended context.
	before   func(line string)
	canceled []string
}

func (r *recorder) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	if r.before != nil {
		r.before(line)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, line)
	if ctx.Err() != nil {
		r.canceled = append(r.canceled, line)
	}
	if out, ok := r.fail[line]; ok {
		return []byte(out), errors.New("exit status 1")
	}
	return []byte(r.out[line]), nil
}

func (r *recorder) log(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, line)
}

// take returns the calls so far and forgets them.
func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.calls
	r.calls = nil
	return c
}

func newSetupHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, nil)
	h.exe = "/opt/falar/bin/falar"
	h.bins = map[string]bool{"claude": true, "codex": true}
	h.rec = &recorder{}
	h.env["SHELL"] = "/bin/bash"
	h.env["XDG_DATA_HOME"] = filepath.Dir(h.dirs.Data)
	h.env["XDG_RUNTIME_DIR"] = "relative/is/unset"
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version}}
	return h
}

func (h *harness) setupDirs() (string, string) {
	return filepath.Join(h.dirs.Data, "integrations", "claude-code"), filepath.Join(h.dirs.Data, "integrations", "codex")
}

func TestSetupRunsCommands(t *testing.T) {
	h := newSetupHarness(t)
	code, out := h.run(nil, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	claudeDir, codexDir := h.setupDirs()
	want := []string{
		"claude plugin marketplace add " + claudeDir,
		"claude plugin install falar@falar --json -y",
		"/bin/bash -lc true",
		"codex plugin marketplace add " + codexDir,
		"codex plugin add falar@falar --json",
	}
	if got := h.rec.take(); !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	cmd := "/usr/bin/env XDG_DATA_HOME='" + filepath.Dir(h.dirs.Data) + "' XDG_CONFIG_HOME='' XDG_RUNTIME_DIR='' '/opt/falar/bin/falar' hook "
	note := `Codex asks you to review falar's hooks the next time it starts. Choose "Review hooks" and check that they run these commands:` + "\n" +
		"  " + cmd + "session-start --harness codex\n" +
		"  " + cmd + "user-prompt-submit --harness codex\n" +
		"  " + cmd + "post-tool-use --harness codex\n" +
		"  " + cmd + "stop --harness codex\n" +
		"  " + cmd + "interrupt --harness codex\n" +
		"  " + cmd + "session-end --harness codex\n" +
		`Do not choose "Trust all and continue" when other hooks are listed. Codex asks again after each falar update.` + "\n"
	if !strings.Contains(out, "Restart running Claude Code sessions to load the falar plugin.\n") || !strings.Contains(out, note) {
		t.Fatalf("output:\n%s", out)
	}
	for _, dir := range []string{claudeDir, codexDir} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if want := fs.FileMode(0o644); d.IsDir() && fi.Mode().Perm() != 0o755 || !d.IsDir() && fi.Mode().Perm() != want {
				t.Errorf("%s has mode %v", p, fi.Mode().Perm())
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(claudeDir, "falar", "hooks", "hooks.json")); err != nil {
		t.Fatal(err)
	}

	// A harness that is not found is left alone.
	h2 := newSetupHarness(t)
	h2.bins = map[string]bool{"claude": true}
	if code, out := h2.run(nil, "setup"); code != 0 || !strings.Contains(out, "Codex: not found, skipped.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h2.rec.take(); len(got) != 2 || !strings.HasPrefix(got[0], "claude ") || !strings.HasPrefix(got[1], "claude ") {
		t.Fatalf("commands %q", got)
	}
}

func TestSetupMarketplaceTaken(t *testing.T) {
	h := newSetupHarness(t)
	claudeDir, codexDir := h.setupDirs()
	h.rec.fail = map[string]string{"claude plugin marketplace add " + claudeDir: "Marketplace 'falar' is already installed\x1b[0m"}
	code, out := h.run(nil, "setup")
	if code != 1 || !strings.Contains(out, "Marketplace 'falar' is already installed") || strings.Contains(out, "\x1b") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := h.rec.take()
	if slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "claude plugin install") }) ||
		!slices.Contains(got, "codex plugin add falar@falar --json") {
		t.Fatalf("commands %q", got)
	}
	if _, err := os.Stat(claudeDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the Claude Code tree was left: %v", err)
	}
	if _, err := os.Stat(codexDir); err != nil {
		t.Fatal(err)
	}
	// The next run tries the install again.
	h.rec.fail = nil
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.rec.take(); !slices.Equal(got[:2], []string{"claude plugin marketplace add " + claudeDir, "claude plugin install falar@falar --json -y"}) {
		t.Fatalf("commands %q", got)
	}
}

func TestSetupRerunUpdates(t *testing.T) {
	h := newSetupHarness(t)
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.rec.take()
	// Unchanged trees need no harness command.
	code, out := h.run(nil, "setup")
	if code != 0 || !strings.Contains(out, "Claude Code: the falar plugin is up to date.") || !strings.Contains(out, "Codex: the falar plugin is up to date.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.rec.take(); !slices.Equal(got, []string{"/bin/bash -lc true"}) {
		t.Fatalf("commands %q", got)
	}
	// An upgrade moved the binary.
	h.exe = "/opt/falar-2/bin/falar"
	code, out = h.run(nil, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := []string{
		"claude plugin marketplace update falar",
		"claude plugin update falar@falar",
		"/bin/bash -lc true",
		"codex plugin add falar@falar --json",
	}
	if got := h.rec.take(); !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	if !strings.Contains(out, "'/opt/falar-2/bin/falar' hook stop --harness codex\n") || !strings.Contains(out, "Codex asks again after each falar update.") {
		t.Fatalf("output:\n%s", out)
	}
	claudeDir, _ := h.setupDirs()
	hooks, err := os.ReadFile(filepath.Join(claudeDir, "falar", "hooks", "hooks.json"))
	if err != nil || !strings.Contains(string(hooks), "/opt/falar-2/bin/falar") || strings.Contains(string(hooks), "/opt/falar/bin") {
		t.Fatalf("hooks %s %v", hooks, err)
	}
}

func TestSetupRestartsDaemon(t *testing.T) {
	h := newSetupHarness(t)
	h.onShutdown = func() { h.rec.log("shutdown") }
	// The old daemon holds its lock a little after it answered.
	f, err := os.OpenFile(h.dirs.DaemonLock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = f.Close()
	}()
	code, out := h.run(nil, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := h.rec.take()
	if len(got) == 0 || got[len(got)-1] != "shutdown" || h.shutdowns != 1 {
		t.Fatalf("commands %q, %d shutdowns", got, h.shutdowns)
	}
	// A daemon of another version still answering is an error.
	for _, v := range []string{"0.9.0", ""} {
		h.daemon.st.Version = v
		code, out = h.run(nil, "setup")
		if code != 1 || !strings.Contains(out, `the falar daemon that answered is version "`+v+`"`) {
			t.Fatalf("version %q: exit %d:\n%s", v, code, out)
		}
	}
}

func TestSetupRemove(t *testing.T) {
	h := newSetupHarness(t)
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.rec.take()
	shutdowns := h.shutdowns
	code, out := h.run(nil, "setup", "--remove")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := []string{
		"claude plugin uninstall falar@falar",
		"claude plugin marketplace remove falar",
		"codex plugin remove falar@falar",
		"codex plugin marketplace remove falar",
	}
	if got := h.rec.take(); !slices.Equal(got, want) || h.shutdowns != shutdowns {
		t.Fatalf("commands %q, want %q; %d shutdowns", got, want, h.shutdowns-shutdowns)
	}
	claudeDir, codexDir := h.setupDirs()
	for _, dir := range []string{claudeDir, codexDir} {
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left: %v", dir, err)
		}
	}
	// Without a tree falar setup never added a marketplace, so it removes
	// none, even one of the same name.
	if code, out := h.run(nil, "setup", "--remove"); code != 0 || len(h.rec.take()) != 0 || !strings.Contains(out, "no falar plugin to remove") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// A marketplace that cannot be removed keeps the tree for the next try.
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.rec.fail = map[string]string{"codex plugin marketplace remove falar": "busy"}
	if code, out := h.run(nil, "setup", "--remove"); code != 1 || !strings.Contains(out, "busy") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(codexDir); err != nil {
		t.Fatal(err)
	}
}

func TestSetupOthers(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = nil
	code, out := h.run(nil, "setup")
	if code != 0 || len(h.rec.take()) != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	_, snippet, ok := strings.Cut(out, "For other MCP clients, add this server to their configuration:\n")
	if !ok || !strings.Contains(out, "Claude Code: not found, skipped.") || !strings.Contains(out, "Codex: not found, skipped.") {
		t.Fatalf("output:\n%s", out)
	}
	var cfg struct {
		MCPServers map[string]struct {
			Command string
			Args    []string
			Env     map[string]string
		} `json:"mcpServers"`
	}
	if err := json.NewDecoder(strings.NewReader(snippet)).Decode(&cfg); err != nil {
		t.Fatalf("snippet %q: %v", snippet, err)
	}
	s := cfg.MCPServers["falar"]
	if s.Command != "/opt/falar/bin/falar" || !slices.Equal(s.Args, []string{"mcp"}) || s.Env["XDG_DATA_HOME"] != filepath.Dir(h.dirs.Data) ||
		s.Env["XDG_RUNTIME_DIR"] != "" || len(s.Env) != 3 {
		t.Fatalf("server %+v", s)
	}
	if code, out := h.run(nil, "setup", "--bogus"); code != 2 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupShellWarning(t *testing.T) {
	for _, tc := range []struct {
		shell, output string
		warn          bool
	}{
		{"/bin/bash", "", false},
		{"/usr/bin/zsh", "", false},
		{"/usr/bin/fish", "", true},
		{"/bin/bash", "Welcome back!\n", true},
	} {
		h := newSetupHarness(t)
		h.bins = map[string]bool{"codex": true}
		h.env["SHELL"] = tc.shell
		h.rec.out = map[string]string{tc.shell + " -lc true": tc.output}
		code, out := h.run(nil, "setup")
		if code != 0 || strings.Contains(out, "Warning:") != tc.warn {
			t.Fatalf("%s printing %q: exit %d:\n%s", tc.shell, tc.output, code, out)
		}
	}
}

func TestSetupQuotesPaths(t *testing.T) {
	base := t.TempDir()
	bin := filepath.Join(base, "bin dir'x")
	xdgData := filepath.Join(base, "da ta'q")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	falar := filepath.Join(bin, "falar")
	script := "#!/bin/sh\nprintf '%s\\n' \"$XDG_DATA_HOME\" \"$XDG_CONFIG_HOME\" \"$XDG_RUNTIME_DIR\" \"$@\" > \"$(dirname \"$0\")/out\"\n"
	if err := os.WriteFile(falar, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	h := newSetupHarness(t)
	h.exe = falar
	h.dirs.Data = filepath.Join(xdgData, "falar")
	h.env["XDG_DATA_HOME"] = xdgData
	h.env["XDG_RUNTIME_DIR"] = "/run/user/it's"
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	_, codexDir := h.setupDirs()
	var hooks struct {
		Hooks map[string][]struct {
			Hooks []struct{ Command string }
		}
	}
	b, err := os.ReadFile(filepath.Join(codexDir, "falar", "hooks", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &hooks); err != nil {
		t.Fatal(err)
	}
	cmd := hooks.Hooks["Stop"][0].Hooks[0].Command
	ran := 0
	for _, shell := range []string{"bash", "zsh"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			t.Logf("%s is missing, skipped", shell)
			continue
		}
		ran++
		home := t.TempDir()
		c := exec.Command(path, "-lc", cmd)
		c.Env = []string{"HOME=" + home, "ZDOTDIR=" + home, "PATH=/usr/bin:/bin"}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", shell, err, out)
		}
		got, err := os.ReadFile(filepath.Join(bin, "out"))
		if err != nil {
			t.Fatal(err)
		}
		want := strings.Join([]string{xdgData, "", "/run/user/it's", "hook", "stop", "--harness", "codex"}, "\n") + "\n"
		if string(got) != want {
			t.Fatalf("%s ran %q", shell, got)
		}
		_ = os.Remove(filepath.Join(bin, "out"))
	}
	if ran == 0 {
		t.Skip("neither bash nor zsh is installed")
	}
	var mcp struct {
		MCPServers map[string]struct {
			Command string
			Env     map[string]string
		} `json:"mcpServers"`
	}
	if b, err = os.ReadFile(filepath.Join(codexDir, "falar", ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &mcp); err != nil || mcp.MCPServers["falar"].Command != falar || mcp.MCPServers["falar"].Env["XDG_DATA_HOME"] != xdgData {
		t.Fatalf(".mcp.json %s: %v", b, err)
	}
}

func TestSetupRetriesFailedUpdate(t *testing.T) {
	h := newSetupHarness(t)
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.exe = "/opt/falar-2/bin/falar"
	h.rec.fail = map[string]string{"claude plugin update falar@falar": "plugin cache is locked"}
	if code, out := h.run(nil, "setup"); code != 1 || !strings.Contains(out, "plugin cache is locked") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.rec.take()
	// The new tree is on disk, yet the update did not finish, so the next
	// run updates again instead of reporting it up to date.
	h.rec.fail = nil
	code, out := h.run(nil, "setup")
	if code != 0 || strings.Contains(out, "Claude Code: the falar plugin is up to date.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := h.rec.take()
	if !slices.Contains(got, "claude plugin marketplace update falar") || !slices.Contains(got, "claude plugin update falar@falar") ||
		slices.Contains(got, "codex plugin add falar@falar --json") {
		t.Fatalf("commands %q", got)
	}
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, "Claude Code: the falar plugin is up to date.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupRollbackAfterInterrupt(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.rec.fail = map[string]string{"claude plugin install falar@falar --json -y": "interrupted"}
	h.rec.before = func(line string) {
		if strings.HasPrefix(line, "claude plugin install") {
			cancel()
		}
	}
	if code, out := h.runCtx(ctx, nil, "setup"); code == 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := h.rec.take()
	if len(got) != 3 || got[2] != "claude plugin marketplace remove falar" || slices.Contains(h.rec.canceled, got[2]) {
		t.Fatalf("commands %q, on an ended context %q", got, h.rec.canceled)
	}
	claudeDir, _ := h.setupDirs()
	for _, p := range []string{claudeDir, claudeDir + ".sum"} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left: %v", p, err)
		}
	}
}

func TestSetupRefusesEqualsInPath(t *testing.T) {
	h := newSetupHarness(t)
	h.exe = "/opt/a=b/falar"
	code, out := h.run(nil, "setup")
	if code != 1 || !strings.Contains(out, `contains "="`) || len(h.rec.take()) != 0 || h.shutdowns != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.dirs.Data, "integrations")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("setup wrote a tree: %v", err)
	}
}

func TestSetupRepairsEditedTree(t *testing.T) {
	h := newSetupHarness(t)
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	claudeDir, codexDir := h.setupDirs()
	hooks := filepath.Join(claudeDir, "falar", "hooks", "hooks.json")
	want, err := os.ReadFile(hooks)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooks, []byte(`{"hooks":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(codexDir, "falar", "hooks", "more.json")
	if err := os.WriteFile(extra, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.rec.take()
	code, out := h.run(nil, "setup")
	if code != 0 || strings.Contains(out, "up to date") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := h.rec.take()
	if !slices.Contains(got, "claude plugin update falar@falar") || !slices.Contains(got, "codex plugin add falar@falar --json") {
		t.Fatalf("commands %q", got)
	}
	if b, err := os.ReadFile(hooks); err != nil || string(b) != string(want) {
		t.Fatalf("hooks.json %s %v", b, err)
	}
	if _, err := os.Stat(extra); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the extra file was left: %v", err)
	}
}
