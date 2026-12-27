package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
	"golang.org/x/sys/unix"
)

// recorder stands in for the harness commands falar setup runs.
type recorder struct {
	mu    sync.Mutex
	calls []string
	// fail maps a command line to the output it fails with; out to the
	// output it succeeds with, and stderr to what it adds on standard
	// error.
	fail   map[string]string
	out    map[string]string
	stderr map[string]string
	// before runs ahead of each command; canceled lists the commands
	// that ran on an ended context.
	before   func(line string)
	canceled []string
}

func (r *recorder) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	stdout, stderr, err := r.output(ctx, name, args...)
	return append(stderr, stdout...), err
}

func (r *recorder) output(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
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
		return nil, []byte(out), errors.New("exit status 1")
	}
	return []byte(r.out[line]), []byte(r.stderr[line]), nil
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
	h.rec = &recorder{out: map[string]string{claudeList: claudeNoFalar, codexList: codexNoFalar}, stderr: map[string]string{}}
	h.env["SHELL"] = "/bin/bash"
	h.env["HOME"] = t.TempDir()
	h.env["XDG_DATA_HOME"] = filepath.Dir(h.dirs.Data)
	h.env["XDG_RUNTIME_DIR"] = "relative/is/unset"
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, Version: Version}}
	return h
}

func (h *harness) setupDirs() (string, string) {
	return filepath.Join(h.dirs.Data, "integrations", "claude-code"), filepath.Join(h.dirs.Data, "integrations", "codex")
}

// xdgDirs is whether setup passes the XDG variables on to the harnesses,
// which it does on Linux only.
const xdgDirs = runtime.GOOS == "linux"

func TestSetupRunsCommands(t *testing.T) {
	h := newSetupHarness(t)
	code, out := h.run(nil, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	claudeDir, codexDir := h.setupDirs()
	want := []string{
		claudeList,
		"claude plugin marketplace add " + claudeDir,
		"claude plugin install falar@falar --json -y",
		"/bin/bash -lc true",
		codexList,
		"codex plugin marketplace add " + codexDir,
		"codex plugin add falar@falar --json",
	}
	if got := h.rec.take(); !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	cmd := "'/opt/falar/bin/falar' hook "
	if xdgDirs {
		cmd = "/usr/bin/env XDG_DATA_HOME='" + filepath.Dir(h.dirs.Data) + "' XDG_CONFIG_HOME='' XDG_RUNTIME_DIR='' " + cmd
	}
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
	if got := h2.rec.take(); len(got) != 3 || !strings.HasPrefix(got[0], "claude ") || !strings.HasPrefix(got[2], "claude ") {
		t.Fatalf("commands %q", got)
	}
}

func TestSetupCodexExperimental(t *testing.T) {
	const note = "Codex support is experimental. Report what breaks at https://github.com/itsh-cloud/falar/issues.\n"
	h := newSetupHarness(t)
	if code, out := h.run(nil, "setup"); code != 0 || strings.Count(out, note) != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, "Codex: the falar plugin is up to date.") || strings.Count(out, note) != 1 {
		t.Fatalf("up to date: exit %d:\n%s", code, out)
	}
	h.bins = map[string]bool{"claude": true}
	if code, out := h.run(nil, "setup"); code != 0 || strings.Contains(out, "experimental") {
		t.Fatalf("without Codex: exit %d:\n%s", code, out)
	}
}

// Lists of the harnesses' marketplaces without one named falar.
const (
	claudeList    = "claude plugin marketplace list --json"
	codexList     = "codex plugin marketplace list --json"
	claudeNoFalar = `[{"name":"other","source":"github","repo":"o/r"}]`
	codexNoFalar  = `{"marketplaces":[]}`
)

// listed makes the harnesses list a marketplace named falar from these
// directories.
func (h *harness) listed(claudeDir, codexDir string) {
	h.rec.out[claudeList] = `[{"name":"falar","source":"directory","path":` + strconv.Quote(claudeDir) + `,"installLocation":` + strconv.Quote(claudeDir) + `}]`
	h.rec.out[codexList] = `{"marketplaces":[{"name":"falar","root":` + strconv.Quote(codexDir) +
		`,"marketplaceSource":{"sourceType":"local","source":` + strconv.Quote(codexDir) + `}}]}`
}

func TestSetupForeignMarketplace(t *testing.T) {
	h := newSetupHarness(t)
	claudeDir, codexDir := h.setupDirs()
	h.listed("", "/home/x/other")
	h.rec.out[claudeList] = `[{"name":"falar","source":"github","repo":"someone/falar\u001b[0m"}]`
	code, out := h.run(nil, "setup")
	if code != 1 || strings.Contains(out, "\x1b") ||
		!strings.Contains(out, `Claude Code: a plugin marketplace named "falar" is already configured from someone/falar\u{1b}[0m; remove it with "claude plugin marketplace remove falar" and run falar setup again`) ||
		!strings.Contains(out, `Codex: a plugin marketplace named "falar" is already configured from /home/x/other; remove it with "codex plugin marketplace remove falar" and run falar setup again`) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got, want := h.rec.take(), []string{claudeList, "/bin/bash -lc true", codexList}; !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	for _, p := range []string{claudeDir, claudeDir + ".sum", codexDir, codexDir + ".sum"} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left: %v", p, err)
		}
	}

	// A failed add leaves nothing behind either, so the next run adds
	// again.
	h.rec.out[claudeList], h.rec.out[codexList] = claudeNoFalar, codexNoFalar
	h.rec.fail = map[string]string{"claude plugin marketplace add " + claudeDir: "permission denied\x1b[0m"}
	if code, out := h.run(nil, "setup"); code != 1 || !strings.Contains(out, "permission denied") || strings.Contains(out, "\x1b") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(claudeDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the Claude Code tree was left: %v", err)
	}
	h.rec.fail = nil
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.rec.take()

	// falar's own marketplace, listed by a path that cleans to its
	// directory, is updated.
	h.listed(claudeDir+"/", codexDir+"/.")
	h.exe = "/opt/falar-2/bin/falar"
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := []string{claudeList, "claude plugin marketplace update falar", "claude plugin update falar@falar", "/bin/bash -lc true", codexList, "codex plugin add falar@falar --json"}
	if got := h.rec.take(); !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}

	// Another directory took the name: no update, and the tree stays as
	// it was.
	h.listed("/home/x/claude-other", codexDir)
	h.exe = "/opt/falar-3/bin/falar"
	if code, out := h.run(nil, "setup"); code != 1 || !strings.Contains(out, `Claude Code: a plugin marketplace named "falar" is already configured from /home/x/claude-other;`) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := h.rec.take(); slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "claude ") && c != claudeList }) {
		t.Fatalf("commands %q", got)
	}
	if b, err := os.ReadFile(filepath.Join(claudeDir, "falar", ".mcp.json")); err != nil || !strings.Contains(string(b), "/opt/falar-2/bin/falar") {
		t.Fatalf(".mcp.json %s %v", b, err)
	}

	// --remove leaves the other marketplace and deletes falar's tree.
	code, out = h.run(nil, "setup", "--remove")
	if code != 0 || !strings.Contains(out, `Claude Code: left the plugin marketplace named "falar" from /home/x/claude-other in place; it is not falar's.`) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want = []string{claudeList, codexList, "codex plugin remove falar@falar", "codex plugin marketplace remove falar"}
	if got := h.rec.take(); !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	for _, p := range []string{claudeDir, claudeDir + ".sum", codexDir} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left: %v", p, err)
		}
	}
}

func TestSetupMarketplaceListStderr(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	h.rec.stderr[claudeList] = "Warning: the plugin cache is old\n"
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, "Claude Code: installed the falar plugin.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupUpToDateForeignMarketplace(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	h.rec.take()
	h.rec.out[claudeList] = `[{"name":"falar","source":"github","repo":"someone/falar"}]`
	code, out := h.run(nil, "setup")
	if code != 1 || strings.Contains(out, "up to date") || strings.Contains(out, "allow") || h.term.output() != "" ||
		!strings.Contains(out, `Claude Code: a plugin marketplace named "falar" is already configured from someone/falar;`) {
		t.Fatalf("exit %d:\n%s\nterminal %q", code, out, h.term.output())
	}
	if got := h.rec.take(); !slices.Equal(got, []string{claudeList}) {
		t.Fatalf("commands %q", got)
	}
}

func TestSetupMarketplaceThroughLink(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	target := filepath.Join(t.TempDir(), "real")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	h.dirs.Data = link
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// The harness lists the directory it resolved.
	resolved, err := filepath.EvalSymlinks(filepath.Join(target, "integrations", "claude-code"))
	if err != nil {
		t.Fatal(err)
	}
	h.listed(resolved, "")
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, "Claude Code: the falar plugin is up to date.") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupMarketplaceListFails(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		fail      bool
		want      string
	}{
		{"fails", "unknown command\x1b[0m", true, "claude plugin marketplace list --json failed: exit status 1\nunknown command\\u{1b}[0m"},
		{"not JSON", "Loading...", false, "claude plugin marketplace list --json printed no marketplace list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSetupHarness(t)
			h.bins = map[string]bool{"claude": true}
			if tc.fail {
				h.rec.fail = map[string]string{claudeList: tc.out}
			} else {
				h.rec.out[claudeList] = tc.out
			}
			code, out := h.run(nil, "setup")
			if code != 1 || !strings.Contains(out, "Claude Code: "+tc.want) {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			if got := h.rec.take(); !slices.Equal(got, []string{claudeList}) {
				t.Fatalf("commands %q", got)
			}
			claudeDir, _ := h.setupDirs()
			if _, err := os.Stat(claudeDir); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("the tree was left: %v", err)
			}
		})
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
	if got := h.rec.take(); !slices.Equal(got, []string{claudeList, "/bin/bash -lc true", codexList}) {
		t.Fatalf("commands %q", got)
	}
	// An upgrade moved the binary.
	h.exe = "/opt/falar-2/bin/falar"
	code, out = h.run(nil, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := []string{
		claudeList,
		"claude plugin marketplace update falar",
		"claude plugin update falar@falar",
		"/bin/bash -lc true",
		codexList,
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
		claudeList,
		"claude plugin uninstall falar@falar",
		"claude plugin marketplace remove falar",
		codexList,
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
	var env map[string]string
	if xdgDirs {
		env = map[string]string{"XDG_DATA_HOME": filepath.Dir(h.dirs.Data), "XDG_CONFIG_HOME": "", "XDG_RUNTIME_DIR": ""}
	}
	if s.Command != "/opt/falar/bin/falar" || !slices.Equal(s.Args, []string{"mcp"}) || !maps.Equal(s.Env, env) {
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
		h.rec.out[tc.shell+" -lc true"] = tc.output
		code, out := h.run(nil, "setup")
		warned := strings.Contains(out, "falar's hook commands are written for bash") || strings.Contains(out, "Codex may not read falar's hook answers")
		if code != 0 || warned != tc.warn || strings.Contains(out, "Warning:") {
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
		env := []string{"", "", ""}
		if xdgDirs {
			env = []string{xdgData, "", "/run/user/it's"}
		}
		want := strings.Join(append(env, "hook", "stop", "--harness", "codex"), "\n") + "\n"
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
	wantData := ""
	if xdgDirs {
		wantData = xdgData
	}
	if err := json.Unmarshal(b, &mcp); err != nil || mcp.MCPServers["falar"].Command != falar || mcp.MCPServers["falar"].Env["XDG_DATA_HOME"] != wantData {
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
	if len(got) != 4 || got[3] != "claude plugin marketplace remove falar" || slices.Contains(h.rec.canceled, got[3]) {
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

// readRules are the allow rules setup offers for falar's read tools.
var readRules = []string{
	"mcp__plugin_falar_falar__falar_read",
	"mcp__plugin_falar_falar__falar_wait",
	"mcp__plugin_falar_falar__falar_sessions",
	"mcp__plugin_falar_falar__falar_status",
	"mcp__plugin_falar_falar__falar_sent",
	"mcp__plugin_falar_falar__falar_links",
}

// allowJSON is a settings file whose permissions.allow holds rules, as
// setup writes it.
func allowJSON(rules ...string) string {
	if len(rules) == 0 {
		return "{\n  \"permissions\": {\n    \"allow\": []\n  }\n}\n"
	}
	return "{\n  \"permissions\": {\n    \"allow\": [\n      \"" + strings.Join(rules, "\",\n      \"") + "\"\n    ]\n  }\n}\n"
}

// The texts falar setup prints about Claude Code's allow rules; the
// question and the note name the tools and rules it would add.
func allowTexts(path, tools string, rules []string) (question, added, note, noTerm, removed string) {
	return "Claude Code's auto mode can block falar's read tools. Add allow rules for " + tools + " to " + path + "? Sending stays under Claude Code's review. [y/N] ",
		"Claude Code: added allow rules for falar's read tools to " + path + ".\n",
		"Claude Code: in auto mode Claude Code may block falar's read tools; to allow them, add \"" + strings.Join(rules, `", "`) + "\" to permissions.allow in " + path + ".\n",
		"Claude Code: run falar setup in a terminal to add allow rules for falar's read tools to " + path + ".\n",
		"Claude Code: removed the allow rules for falar's read tools from " + path + ".\n"
}

const allTools = "falar_read, falar_wait, falar_sessions, falar_status, falar_sent and falar_links"

func TestSetupAllowRule(t *testing.T) {
	h := newSetupHarness(t)
	h.dirs.Runtime += "/(no deny rules)"
	h.bins = map[string]bool{"claude": true}
	settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
	question, added, note, noTerm, removed := allowTexts(settings, allTools, readRules)

	// A missing file is created.
	h.term.answer("y")
	code, out := h.run(nil, "setup")
	if code != 0 || !strings.Contains(out, added) || h.term.output() != question {
		t.Fatalf("exit %d:\n%s\nterminal %q", code, out, h.term.output())
	}
	if b, err := os.ReadFile(settings); err != nil || string(b) != allowJSON(readRules...) {
		t.Fatalf("settings %q %v", b, err)
	}
	for p, mode := range map[string]fs.FileMode{settings: 0o600, filepath.Dir(settings): 0o700} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	claudeDir, _ := h.setupDirs()
	h.listed(claudeDir, "")

	// All six rules, a blanket rule, or a deny or ask rule for falar
	// asks nothing.
	for _, perms := range []string{
		`{"allow":["` + strings.Join(readRules, `","`) + `"]}`,
		`{"allow":["mcp__plugin_falar_falar__*"]}`,
		`{"allow":["mcp__plugin_falar_falar"]}`,
		`{"deny":["mcp__plugin_falar_falar__falar_send"]}`,
		`{"ask":["mcp__plugin_falar_falar"]}`,
	} {
		b := []byte(`{"permissions":` + perms + `}`)
		if err := os.WriteFile(settings, b, 0o600); err != nil {
			t.Fatal(err)
		}
		lines := h.term.lines
		code, out := h.run(nil, "setup")
		if code != 0 || strings.Contains(out, "allow") || h.term.lines != lines {
			t.Fatalf("%s: exit %d:\n%s", perms, code, out)
		}
		if got, err := os.ReadFile(settings); err != nil || string(got) != string(b) {
			t.Fatalf("%s: settings %q %v", perms, got, err)
		}
	}

	// Only the missing rules are asked for and added.
	if err := os.WriteFile(settings, []byte(`{"permissions":{"allow":["mcp__plugin_falar_falar__falar_wait","mcp__plugin_falar_falar__falar_sent"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	some, _, _, _, _ := allowTexts(settings, "falar_read, falar_sessions, falar_status and falar_links", nil)
	h.term.answer("y")
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, added) || h.term.output() != some {
		t.Fatalf("exit %d:\n%s\nterminal %q", code, out, h.term.output())
	}
	if b, err := os.ReadFile(settings); err != nil || string(b) != allowJSON(readRules[1], readRules[4], readRules[0], readRules[2], readRules[3], readRules[5]) {
		t.Fatalf("settings %q %v", b, err)
	}

	// No, no terminal, and a file that is not a JSON object change
	// nothing.
	for _, tc := range []struct {
		name, settings, want string
		noTerm, asks         bool
	}{
		{"no", `{"permissions":{"allow":[]}}`, note, false, true},
		{"no terminal", `{}`, noTerm, true, false},
		{"not JSON", `{"permissions":`, note, false, false},
		{"not an object", `["x"]`, note, false, false},
		{"allow not a list", `{"permissions":{"allow":"x"}}`, note, false, false},
		{"another plugin denied", `{"permissions":{"deny":["mcp__plugin_falar_falarx__y"]}}`, note, false, true},
	} {
		if err := os.WriteFile(settings, []byte(tc.settings), 0o600); err != nil {
			t.Fatal(err)
		}
		h.noTerm = tc.noTerm
		h.term.answer("n")
		code, out := h.run(nil, "setup")
		h.term.answers = nil
		if code != 0 || !strings.Contains(out, tc.want) || (h.term.output() == question) != tc.asks {
			t.Fatalf("%s: exit %d:\n%s\nterminal %q", tc.name, code, out, h.term.output())
		}
		if b, err := os.ReadFile(settings); err != nil || string(b) != tc.settings {
			t.Fatalf("%s: settings %q %v", tc.name, b, err)
		}
	}
	h.noTerm = false

	// --remove takes exactly the six rules out again; the list stays.
	b := `{"permissions":{"allow":["mcp__plugin_falar_falar__*","` + strings.Join(readRules, `","`) + `"]}}`
	if err := os.WriteFile(settings, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = h.run(nil, "setup", "--remove")
	if code != 0 || !strings.Contains(out, removed) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if b, err := os.ReadFile(settings); err != nil || string(b) != allowJSON("mcp__plugin_falar_falar__*") {
		t.Fatalf("settings %q %v", b, err)
	}

	// A foreign marketplace gets no rules.
	h.rec.out[claudeList] = `[{"name":"falar","source":"github","repo":"someone/falar"}]`
	if code, out := h.run(nil, "setup"); code != 1 || strings.Contains(out, "allow rule") || h.term.output() != "" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSetupAllowRuleEdit(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	// CLAUDE_CONFIG_DIR wins over HOME; the file is a link, which stays.
	cfg := t.TempDir()
	h.env["CLAUDE_CONFIG_DIR"] = cfg
	target := filepath.Join(t.TempDir(), "real.json")
	settings := filepath.Join(cfg, "settings.json")
	if err := os.Symlink(target, settings); err != nil {
		t.Fatal(err)
	}
	orig := `{"model":"opus","permissions":{"deny":["Bash(rm:*)"],"allow":["Bash(ls:*)"],"defaultMode":"auto"},"env":{"A":"<b>&\u00e9"},"n":1.50}`
	if err := os.WriteFile(target, []byte(orig), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	_, added, _, _, removed := allowTexts(settings, allTools, readRules)
	h.term.answer("y")
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, added) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := `{
  "model": "opus",
  "permissions": {
    "deny": [
      "Bash(rm:*)"
    ],
    "allow": [
      "Bash(ls:*)",
      "` + strings.Join(readRules, "\",\n      \"") + `"
    ],
    "defaultMode": "auto"
  },
  "env": {
    "A": "<b>&\u00e9"
  },
  "n": 1.50
}
`
	if b, err := os.ReadFile(target); err != nil || string(b) != want {
		t.Fatalf("settings\n%s\nwant\n%s%v", b, want, err)
	}
	if fi, err := os.Lstat(settings); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v %v", fi.Mode(), err)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if ents, err := os.ReadDir(filepath.Dir(target)); err != nil || len(ents) != 1 {
		t.Fatalf("files beside the settings: %v %v", ents, err)
	}
	if code, out := h.run(nil, "setup", "--remove"); code != 0 || !strings.Contains(out, removed) {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if b, err := os.ReadFile(target); err != nil || strings.Contains(string(b), "falar") || !strings.Contains(string(b), `"Bash(ls:*)"`) {
		t.Fatalf("settings %s %v", b, err)
	}
}

func TestSetupAllowRuleDenyDuringQuestion(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"permissions":{"allow":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	denied := `{"permissions":{"allow":[],"deny":["mcp__plugin_falar_falar__falar_send_file"]}}`
	h.term.onRead = func() error { return os.WriteFile(settings, []byte(denied), 0o600) }
	h.term.answer("y")
	if code, out := h.run(nil, "setup"); code != 0 || strings.Contains(out, "added allow rules") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if b, err := os.ReadFile(settings); err != nil || string(b) != denied {
		t.Fatalf("the deny rule added while the question waited was lost: %s %v", b, err)
	}
}

func TestSetupAllowRuleLinkDuringQuestion(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
	target := filepath.Join(t.TempDir(), "dotfiles-settings.json")
	if err := os.WriteFile(target, []byte(`{"permissions":{"deny":["Bash(rm:*)"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The file is missing when setup reads it, and linked in while the
	// question waits.
	h.term.onRead = func() error {
		if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
			return err
		}
		return os.Symlink(target, settings)
	}
	h.term.answer("y")
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if fi, err := os.Lstat(settings); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("the link created while the question waited was replaced: %v %v", fi.Mode(), err)
	}
	if b, err := os.ReadFile(target); err != nil || !strings.Contains(string(b), "Bash(rm:*)") || !strings.Contains(string(b), readRules[0]) {
		t.Fatalf("settings %s %v", b, err)
	}
}

func TestSetupAllowRuleUnlisted(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	if code, out := h.run(nil, "setup"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// The plugin is up to date on disk, but Claude Code lists no falar
	// marketplace.
	h.rec.out[claudeList] = "[]"
	code, out := h.run(nil, "setup")
	if code != 0 || strings.Contains(out, "allow") || h.term.output() != "" {
		t.Fatalf("exit %d:\n%s\nterminal %q", code, out, h.term.output())
	}
}

func TestSetupRemoveRulesAlways(t *testing.T) {
	for _, tc := range []struct {
		name string
		bins map[string]bool
		fail map[string]string
	}{
		{"no claude", map[string]bool{"codex": true}, nil},
		{"failed remove", map[string]bool{"claude": true}, map[string]string{"claude plugin marketplace remove falar": "busy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSetupHarness(t)
			h.bins = map[string]bool{"claude": true}
			if code, out := h.run(nil, "setup"); code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
			if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(settings, []byte(`{"permissions":{"allow":["`+strings.Join(readRules, `","`)+`"]}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			h.bins, h.rec.fail = tc.bins, tc.fail
			_, _, _, _, removed := allowTexts(settings, allTools, readRules)
			if _, out := h.run(nil, "setup", "--remove"); !strings.Contains(out, removed) {
				t.Fatalf("output:\n%s", out)
			}
			if b, err := os.ReadFile(settings); err != nil || string(b) != allowJSON() {
				t.Fatalf("settings %q %v", b, err)
			}
		})
	}
}

// denyTexts are the texts falar setup prints about the deny rules rules.
func denyTexts(path string, rules []string) (question, added, note, noTerm, removed string) {
	const what = "falar's keys, login, message store and sockets"
	quoted := `"` + strings.Join(rules, `", "`) + `"`
	return "Add deny rules to " + path + " that keep Claude Code's file tools from " + what + "? They are " + quoted + ". Received files stay readable. [y/N] ",
		"Claude Code: added deny rules for " + what + " to " + path + ".\n",
		"Claude Code: to keep its file tools from " + what + ", add " + quoted + " to permissions.deny in " + path + ".\n",
		"Claude Code: run falar setup in a terminal to add deny rules for " + what + " to " + path + ".\n",
		"Claude Code: removed the deny rules for " + what + " from " + path + ".\n"
}

func TestDenyRules(t *testing.T) {
	got := denyRules(paths.Dirs{Data: "/home/u/.local/share/falar/", Runtime: "/run/user/1000/falar"})
	want := []string{"Read(//home/u/.local/share/falar/keys/**)", "Read(//home/u/.local/share/falar/state.db*)",
		"Read(//home/u/.local/share/falar/credentials.json)", "Read(//home/u/.local/share/falar/.credentials.json.*.tmp)",
		"Read(//home/u/.local/share/falar/keys-*/**)", "Read(//home/u/.local/share/falar/rejoin-*/**)", "Read(//run/user/1000/falar/**)"}
	if !slices.Equal(got, want) {
		t.Errorf("rules %q, want %q", got, want)
	}
	for _, dir := range []string{"/a*b", "/a(b", "/a[b", `/a\b`, "relative"} {
		if got := denyRules(paths.Dirs{Data: dir, Runtime: "/run"}); got != nil {
			t.Errorf("%s: rules %q that would not match it", dir, got)
		}
	}
}

func TestDenyRulesCoverPrivateFiles(t *testing.T) {
	h := newSetupHarness(t)
	d := h.dirs
	var private []string
	add := func(dir string) {
		for _, f := range []string{"keys/keys.json", "keys/links.json", "keys/projects.json", "keys/.keys-1.tmp", "state.db", "state.db-wal", "state.db-shm", "credentials.json"} {
			private = append(private, filepath.Join(dir, f))
		}
	}
	add(d.Data)
	private = append(private, d.KeysFile(), d.LinkKeysFile(), d.ProjectKeysFile(), d.StateDB(), d.CredentialsFile(), d.DaemonSocket(), d.AdminSocket())
	aside, err := newDataDir(d.Data, daemon.RejoinDirPrefix)
	if err != nil {
		t.Fatal(err)
	}
	add(filepath.Join(d.Data, filepath.Base(aside)))
	replaced, err := newDataDir(d.Data, daemon.KeysDirPrefix)
	if err != nil {
		t.Fatal(err)
	}
	private = append(private, filepath.Join(d.Data, filepath.Base(replaced), "keys.json"))
	tmp, err := os.CreateTemp(d.Data, paths.TempPattern(d.CredentialsFile()))
	if err != nil {
		t.Fatal(err)
	}
	_ = tmp.Close()
	private = append(private, tmp.Name())

	matched := func(path string) bool {
		return slices.ContainsFunc(denyRules(d), func(rule string) bool {
			glob := regexp.QuoteMeta(strings.TrimSuffix(strings.TrimPrefix(rule, "Read(/"), ")"))
			glob = strings.NewReplacer(`\*\*`, ".*", `\*`, "[^/]*").Replace(glob)
			return regexp.MustCompile("^" + glob + "$").MatchString(path)
		})
	}
	for _, path := range private {
		if !matched(path) {
			t.Errorf("no rule covers %s", path)
		}
	}
	for _, path := range []string{filepath.Join(d.Inbox(), "s", "report.pdf"), d.DaemonLog()} {
		if matched(path) {
			t.Errorf("a rule covers %s, which agents or their user read", path)
		}
	}
}

func TestSetupOffersDenyRules(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
	rules := denyRules(h.dirs)
	question, added, note, noTerm, _ := denyTexts(settings, rules)
	allow, _, _, _, _ := allowTexts(settings, allTools, readRules)
	allowed := `{"model":"opus","permissions":{"deny":["Bash(rm:*)"%s],"allow":["` + strings.Join(readRules, `","`) + `"]},"n":1.50}`
	plain := fmt.Sprintf(allowed, "")
	write := func(content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	holds := func(what, want string) {
		t.Helper()
		if b, err := os.ReadFile(settings); err != nil || string(b) != want {
			t.Fatalf("%s: settings %s %v, want %s", what, b, err, want)
		}
	}

	// The second question, after the one about the allow rules.
	write(`{}`)
	h.term.answer("", "")
	if code, out := h.run(nil, "setup"); code != 0 || h.term.output() != allow+question || !strings.Contains(out, note) {
		t.Fatalf("exit %d:\n%s\nterminal %q", code, out, h.term.output())
	}
	holds("two times no", `{}`)
	claudeDir, _ := h.setupDirs()
	h.listed(claudeDir, "")

	write(plain)
	h.term.answer("y")
	if code, out := h.run(nil, "setup"); code != 0 || h.term.output() != question || !strings.Contains(out, added) {
		t.Fatalf("exit %d:\n%s\nterminal %q", code, out, h.term.output())
	}
	full := "{\n  \"model\": \"opus\",\n  \"permissions\": {\n    \"deny\": [\n      \"Bash(rm:*)\",\n      \"" + strings.Join(rules, "\",\n      \"") +
		"\"\n    ],\n    \"allow\": [\n      \"" + strings.Join(readRules, "\",\n      \"") + "\"\n    ]\n  },\n  \"n\": 1.50\n}\n"
	holds("yes", full)

	lines := h.term.lines
	if code, out := h.run(nil, "setup"); code != 0 || strings.Contains(out, "deny") || h.term.lines != lines {
		t.Fatalf("with the rules present: exit %d:\n%s", code, out)
	}

	h.noTerm = true
	write(plain)
	if code, out := h.run(nil, "setup"); code != 0 || !strings.Contains(out, noTerm) {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}
	holds("no terminal", plain)
}

func TestSetupRemoveTakesDenyRules(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
	rules := denyRules(h.dirs)
	_, _, _, _, removed := denyTexts(settings, rules)
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	b := `{"permissions":{"deny":["Read(//etc/**)","` + strings.Join(rules, `","`) + `","Bash(rm:*)"]}}`
	if err := os.WriteFile(settings, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := h.run(nil, "setup", "--remove"); code != 0 || !strings.Contains(out, removed) || strings.Contains(out, "allow rules") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := "{\n  \"permissions\": {\n    \"deny\": [\n      \"Read(//etc/**)\",\n      \"Bash(rm:*)\"\n    ]\n  }\n}\n"
	if got, err := os.ReadFile(settings); err != nil || string(got) != want {
		t.Fatalf("settings %s %v", got, err)
	}
}

// TestSetupRemoveNamesOtherRuntimeRules: a deny rule from a time with
// another runtime directory stays, since it may be the user's, and is named.
func TestSetupRemoveNamesOtherRuntimeRules(t *testing.T) {
	h := newSetupHarness(t)
	h.bins = map[string]bool{"claude": true}
	settings := filepath.Join(h.env["HOME"], ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	const session, data = "Read(//run/user/4242/falar/**)", "Read(//old/share/falar/run/**)"
	b := `{"permissions":{"deny":["Read(//etc/**)","` + strings.Join(append(denyRules(h.dirs), session, data), `","`) + `"]}}`
	if err := os.WriteFile(settings, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
	left := fmt.Sprintf("Claude Code: left %q, %q in permissions.deny in %s, for a runtime directory other than this one. Take out by hand whatever falar setup added.\n", session, data, settings)
	for range 2 { // also once the other rules are gone
		if code, out := h.run(nil, "setup", "--remove"); code != 0 || !strings.Contains(out, left) {
			t.Fatalf("exit %d:\n%s", code, out)
		}
	}
	want := "{\n  \"permissions\": {\n    \"deny\": [\n      \"Read(//etc/**)\",\n      \"" + session + "\",\n      \"" + data + "\"\n    ]\n  }\n}\n"
	if got, err := os.ReadFile(settings); err != nil || string(got) != want {
		t.Fatalf("settings %s %v", got, err)
	}
}
