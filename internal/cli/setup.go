package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"falar.dev/falar/internal/integrations"
	"golang.org/x/sys/unix"
)

// harnessTimeout bounds each harness command falar setup runs.
const harnessTimeout = 60 * time.Second

// runFunc runs a command and returns its combined output.
type runFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// outputFunc runs a command and returns its standard output and standard
// error apart.
type outputFunc func(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)

// setupOpts is what falar setup works with.
type setupOpts struct {
	Remove  bool
	Refresh bool   // only what is set up already
	Data    string // falar's data directory, which holds the marketplaces
	Falar   string // the absolute path of the falar binary
	Env     map[string]string
	Version string
	Shell   string
	Out     io.Writer
	Styles  styles // Out's
	// LookPath finds a harness's command.
	LookPath func(string) (string, error)
	// Restart stops a running daemon and starts this version's.
	Restart func(context.Context) error
	// Settings is Claude Code's user settings file, "" when unknown;
	// Terminal opens the controlling terminal to ask about it.
	Settings string
	Deny     []string // the deny rules to offer for it
	Terminal func() (terminal, error)
	// Output runs the commands whose standard output is read.
	Output outputFunc
}

func (o setupOpts) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(o.Out, format, args...)
}

// setupHarness is a harness falar setup configures through its plugin CLI.
type setupHarness struct {
	h         integrations.Harness
	name, bin string
	// add, install and update are the commands that add the marketplace,
	// install the plugin and update both after a change; uninstall
	// removes the plugin.
	add, install, uninstall []string
	update                  [][]string
	note                    func(o setupOpts) string
	// listed finds the marketplace named falar in the output of
	// listMarketplaces; nil when there is none.
	listed func(out []byte) (*marketplace, error)
}

// removeMarketplace removes falar's marketplace, in both harnesses;
// listMarketplaces lists the harness's marketplaces.
var (
	removeMarketplace = []string{"plugin", "marketplace", "remove", "falar"}
	listMarketplaces  = []string{"plugin", "marketplace", "list", "--json"}
)

// marketplace is a harness's marketplace named falar: falar's own when it
// is a local directory at falar's tree. source says where it is from.
type marketplace struct {
	local        bool
	path, source string
}

// foreign reports where a marketplace that is not falar's at dir is from.
func (m *marketplace) foreign(dir string) (string, bool) {
	if m == nil || (m.local && resolved(m.path) == resolved(dir)) {
		return "", false
	}
	return cmp.Or(m.source, "another source"), true
}

// resolved is path past any links, as a harness may list it, or cleaned
// when it cannot be resolved.
func resolved(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return filepath.Clean(path)
}

func claudeMarketplace(out []byte) (*marketplace, error) {
	var list []struct{ Name, Source, Path, Repo string }
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, err
	}
	for _, m := range list {
		if m.Name == "falar" {
			return &marketplace{local: m.Source == "directory", path: m.Path, source: cmp.Or(m.Path, m.Repo)}, nil
		}
	}
	return nil, nil
}

func codexMarketplace(out []byte) (*marketplace, error) {
	var list struct {
		Marketplaces []struct {
			Name   string
			Source struct{ SourceType, Source string } `json:"marketplaceSource"`
		}
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, err
	}
	for _, m := range list.Marketplaces {
		if m.Name == "falar" {
			return &marketplace{local: m.Source.SourceType == "local", path: m.Source.Source, source: m.Source.Source}, nil
		}
	}
	return nil, nil
}

var setupHarnesses = []setupHarness{
	{
		h: integrations.ClaudeCode, name: "Claude Code", bin: "claude",
		add:       []string{"plugin", "marketplace", "add"},
		install:   []string{"plugin", "install", "falar@falar", "--json", "-y"},
		update:    [][]string{{"plugin", "marketplace", "update", "falar"}, {"plugin", "update", "falar@falar"}},
		uninstall: []string{"plugin", "uninstall", "falar@falar"},
		note:      claudeNote,
		listed:    claudeMarketplace,
	},
	{
		h: integrations.Codex, name: "Codex", bin: "codex",
		add:       []string{"plugin", "marketplace", "add"},
		install:   []string{"plugin", "add", "falar@falar", "--json"},
		update:    [][]string{{"plugin", "add", "falar@falar", "--json"}},
		uninstall: []string{"plugin", "remove", "falar@falar"},
		note:      codexNote,
		listed:    codexMarketplace,
	},
}

// claudeNote tells the user to restart Claude Code after an install or update.
func claudeNote(o setupOpts) string {
	return o.Styles.warn("Restart running Claude Code sessions to load the falar plugin.") + "\n"
}

// codexNote tells the user what Codex asks after an install or update.
func codexNote(o setupOpts) string {
	var b strings.Builder
	b.WriteString(o.Styles.warn(`Codex asks you to review falar's hooks the next time it starts. Choose "Review hooks" and check that they run these commands:`) + "\n")
	for _, e := range integrations.Events[integrations.Codex] {
		b.WriteString("  " + integrations.Command(integrations.Codex, o.Falar, o.Env, e) + "\n")
	}
	b.WriteString(o.Styles.warn(`Do not choose "Trust all and continue" when other hooks are listed. Codex asks again after each falar update.`) + "\n")
	return b.String()
}

// posixShells are the login shells falar's hook commands are written for.
var posixShells = map[string]bool{"bash": true, "zsh": true, "dash": true, "sh": true}

// setupCmd runs falar setup [--remove | --refresh]. An earlier falar upgrade
// runs setup --refresh of the version it installed, so the flag keeps its
// name and its meaning.
func (c *CLI) setupCmd(ctx context.Context, args []string) error {
	remove, refresh := false, false
	switch {
	case len(args) == 1 && args[0] == "--remove":
		remove = true
	case len(args) == 1 && args[0] == "--refresh":
		refresh = true
	case len(args) > 0:
		return usagef("setup takes only --remove or --refresh")
	}
	if c.Executable == nil || c.LookPath == nil || c.RunCommand == nil || c.CommandOutput == nil {
		return errors.New("setup is not available")
	}
	exe, err := c.Executable()
	if err != nil {
		return fmt.Errorf("cannot locate the falar binary: %w", err)
	}
	// /usr/bin/env takes a word with "=" for a variable, so the hooks
	// would run whatever "hook" is first on the PATH.
	if strings.Contains(exe, "=") {
		return fmt.Errorf("the path of the falar binary, %q, contains \"=\", which the hook commands cannot hold; move the binary to a path without one and run falar setup again", escape(exe))
	}
	o := setupOpts{Remove: remove, Refresh: refresh, Data: c.Dirs.Data, Falar: exe, Version: Version, Shell: c.Getenv("SHELL"), Out: c.Out, Styles: c.outStyles(),
		LookPath: c.LookPath, Restart: c.restartDaemon, Settings: claudeSettingsPath(c.Getenv), Deny: denyRules(c.Dirs), Terminal: c.terminal,
		Output: c.CommandOutput}
	if runtime.GOOS == "linux" {
		o.Env = map[string]string{}
		for _, k := range integrations.EnvNames {
			// As paths.Resolve does, a relative value counts as unset.
			if v := c.Getenv(k); filepath.IsAbs(v) {
				o.Env[k] = v
			}
		}
	}
	if refresh {
		wanted, err := c.wantsDaemon()
		if err != nil {
			return err
		}
		if !wanted {
			o.Restart = func(context.Context) error { return nil }
		}
	}
	return setup(ctx, o, c.RunCommand)
}

// wantsDaemon reports whether this device is set up or a daemon runs, which
// its lock tells.
func (c *CLI) wantsDaemon() (bool, error) {
	if _, err := os.Stat(c.Dirs.CredentialsFile()); err == nil {
		return true, nil
	}
	f, err := os.Open(c.Dirs.DaemonLock())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	return unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil, nil
}

// restartDaemon stops a running daemon, waits until it has exited and
// starts this version's.
func (c *CLI) restartDaemon(ctx context.Context) error {
	f, err := c.takeDaemonLock(ctx)
	if err != nil {
		return err
	}
	_ = f.Close()
	d, err := c.daemonClient()
	if err != nil {
		return err
	}
	st, err := d.Status(ctx)
	if err != nil {
		return err
	}
	if st.Version != Version {
		return fmt.Errorf("the falar daemon that answered is version %q, not %q; stop it, then run falar setup again", escape(st.Version), Version)
	}
	return nil
}

// setup installs, updates or removes the falar plugin of each harness it
// finds. It changes harness state through the harness's own plugin
// commands, and in Claude Code's settings only the allow rules for
// falar's read tools and the deny rules for its private files.
func setup(ctx context.Context, o setupOpts, run runFunc) error {
	var failed []string
	for _, sh := range setupHarnesses {
		if _, err := o.LookPath(sh.bin); err != nil {
			if !o.Refresh {
				o.printf("%s\n", o.Styles.dim(sh.name+": not found, skipped."))
			}
			continue
		}
		var err error
		ours, there := false, true
		if o.Refresh {
			there, err = sh.installed(ctx, o)
		}
		switch {
		case err != nil || !there:
		case o.Remove:
			err = sh.remove(ctx, o, run)
		default:
			ours, err = sh.setup(ctx, o, run)
		}
		switch {
		case err == nil && !there:
		case err != nil:
			o.printf("%s %s\n", o.Styles.bad(sh.name+":"), err)
			failed = append(failed, sh.name)
		case sh.h == integrations.ClaudeCode && ours:
			for _, r := range ruleOffers(o) {
				offerRules(ctx, o, r)
			}
		case sh.h == integrations.Codex && !o.Remove:
			o.printf("%s\n", o.Styles.warn("Codex support is experimental. Report what breaks at https://github.com/itsh-cloud/falar/issues."))
		}
	}
	if o.Remove {
		// The rules are falar's own and mean nothing without it, so this
		// needs neither the plugin's removal nor Claude Code.
		for _, r := range ruleOffers(o) {
			removeRules(o, r)
		}
		return setupFailed(failed)
	}
	if !o.Refresh {
		mcp, err := integrations.MCPConfig(o.Falar, o.Env)
		if err != nil {
			return err
		}
		o.printf("%s\n%s\n", o.Styles.head("For other MCP clients, add this server to their configuration:"), o.Styles.dim(mcp))
	}
	if err := o.Restart(ctx); err != nil {
		return err
	}
	return setupFailed(failed)
}

func setupFailed(names []string) error {
	if len(names) == 0 {
		return nil
	}
	return fmt.Errorf("setting up %s failed", strings.Join(names, " and "))
}

func (sh setupHarness) dir(o setupOpts) string {
	return filepath.Join(o.Data, "integrations", string(sh.h))
}

// stamp is the file that holds the sum of the tree the harness last took
// in full. It sits beside the tree, which the harness reads.
func (sh setupHarness) stamp(o setupOpts) string {
	return sh.dir(o) + ".sum"
}

// setup writes the harness's marketplace and adds it, or updates it while
// the stamp or the tree on disk does not match the rendered tree. The
// stamp is written only once every command succeeded, so a failed or
// interrupted update runs again next time. A failed first install leaves
// nothing behind. ours reports that the harness lists falar's
// marketplace, or setup just added it.
func (sh setupHarness) setup(ctx context.Context, o setupOpts, run runFunc) (ours bool, err error) {
	if sh.h == integrations.Codex {
		checkShell(ctx, o, run)
	}
	dir, stamp := sh.dir(o), sh.stamp(o)
	tree, err := integrations.Render(sh.h, o.Falar, o.Env, o.Version)
	if err != nil {
		return false, err
	}
	sum := integrations.Sum(tree)
	if ours, err = sh.checkMarketplace(ctx, o); err != nil {
		return false, err
	}
	_, statErr := os.Stat(dir)
	switch old, _ := os.ReadFile(stamp); {
	case statErr == nil && string(old) == sum && treeMatches(dir, tree):
		o.printf("%s\n", o.Styles.ok(sh.name+": the falar plugin is up to date."))
		return ours, nil
	case statErr == nil:
		if err := writeTree(dir, tree); err != nil {
			return false, err
		}
		for _, args := range sh.update {
			if err := sh.run(ctx, run, args...); err != nil {
				return false, err
			}
		}
		o.printf("%s\n", o.Styles.ok(sh.name+": updated the falar plugin."))
	case errors.Is(statErr, fs.ErrNotExist):
		if err := writeTree(dir, tree); err != nil {
			return false, err
		}
		if err := sh.run(ctx, run, append(sh.add, dir)...); err != nil {
			sh.rollback(o, nil)
			return false, err
		}
		if err := sh.run(ctx, run, sh.install...); err != nil {
			sh.rollback(o, run)
			return false, err
		}
		o.printf("%s\n", o.Styles.ok(sh.name+": installed the falar plugin."))
		ours = true
	default:
		return false, statErr
	}
	if err := os.WriteFile(stamp, []byte(sum), 0o644); err != nil {
		return false, err
	}
	_, _ = io.WriteString(o.Out, sh.note(o))
	return ours, nil
}

// findMarketplace lists the harness's marketplaces and returns the one
// named falar, or nil.
func (sh setupHarness) findMarketplace(ctx context.Context, o setupOpts) (*marketplace, error) {
	ctx, cancel := context.WithTimeout(ctx, harnessTimeout)
	defer cancel()
	// A warning on standard error would not decode.
	out, stderr, err := o.Output(ctx, sh.bin, listMarketplaces...)
	if err != nil {
		return nil, sh.failed(listMarketplaces, err, append(stderr, out...))
	}
	m, err := sh.listed(out)
	if err != nil {
		return nil, fmt.Errorf("%s %s printed no marketplace list: %v", sh.bin, strings.Join(listMarketplaces, " "), err)
	}
	return m, nil
}

// installed reports whether falar setup set the harness up: its tree is
// there and the harness lists it.
func (sh setupHarness) installed(ctx context.Context, o setupOpts) (bool, error) {
	if _, err := os.Stat(sh.dir(o)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
		return false, err
	}
	m, err := sh.findMarketplace(ctx, o)
	if err != nil || m == nil {
		return false, err
	}
	_, foreign := m.foreign(sh.dir(o))
	return !foreign, nil
}

// checkMarketplace refuses to add, update or keep falar's marketplace while
// another one holds its name: Claude Code would replace that one without
// a word. listed reports that falar's own marketplace is listed.
func (sh setupHarness) checkMarketplace(ctx context.Context, o setupOpts) (listed bool, err error) {
	m, err := sh.findMarketplace(ctx, o)
	if err != nil {
		return false, err
	}
	if src, ok := m.foreign(sh.dir(o)); ok {
		return false, fmt.Errorf(`a plugin marketplace named "falar" is already configured from %s; remove it with "%s plugin marketplace remove falar" and run falar setup again`, escape(src), sh.bin)
	}
	return m != nil, nil
}

// rollbackTimeout bounds removing a marketplace after a failed install.
const rollbackTimeout = 10 * time.Second

// rollback undoes a first install: with run, it removes the marketplace
// it added, on a context of its own, since the install may have failed
// because the command was interrupted.
func (sh setupHarness) rollback(o setupOpts, run runFunc) {
	if run != nil {
		ctx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
		defer cancel()
		_ = sh.run(ctx, run, removeMarketplace...)
	}
	_ = os.RemoveAll(sh.dir(o))
	_ = os.Remove(sh.stamp(o))
}

// remove uninstalls the plugin and its marketplace, if falar setup added
// them, and deletes the tree once the marketplace is gone.
func (sh setupHarness) remove(ctx context.Context, o setupOpts, run runFunc) error {
	dir := sh.dir(o)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		o.printf("%s\n", o.Styles.dim(sh.name+": no falar plugin to remove."))
		return nil
	}
	m, err := sh.findMarketplace(ctx, o)
	if err != nil {
		return err
	}
	if src, ok := m.foreign(dir); ok {
		if err := sh.removeTree(o); err != nil {
			return err
		}
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("%s: left the plugin marketplace named \"falar\" from %s in place; it is not falar's.", sh.name, escape(src))))
		return nil
	}
	uninstallErr := sh.run(ctx, run, sh.uninstall...)
	if err := sh.run(ctx, run, removeMarketplace...); err != nil {
		return err
	}
	if err := sh.removeTree(o); err != nil {
		return err
	}
	if uninstallErr != nil {
		return uninstallErr
	}
	o.printf("%s\n", o.Styles.ok(sh.name+": removed the falar plugin."))
	return nil
}

// removeTree deletes falar's tree and its stamp.
func (sh setupHarness) removeTree(o setupOpts) error {
	if err := os.RemoveAll(sh.dir(o)); err != nil {
		return err
	}
	if err := os.Remove(sh.stamp(o)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// run runs one harness command; a failure carries the command's output.
func (sh setupHarness) run(ctx context.Context, run runFunc, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, harnessTimeout)
	defer cancel()
	if out, err := run(ctx, sh.bin, args...); err != nil {
		return sh.failed(args, err, out)
	}
	return nil
}

func (sh setupHarness) failed(args []string, err error, out []byte) error {
	return fmt.Errorf("%s %s failed: %v\n%s", sh.bin, strings.Join(args, " "), err, escape(strings.TrimSpace(string(out))))
}

// checkShell warns when Codex's hooks may not run as written: Codex runs
// them with the login shell's -lc, so the shell must take POSIX quoting
// and its profile must print nothing.
func checkShell(ctx context.Context, o setupOpts, run runFunc) {
	if o.Shell == "" {
		return
	}
	if !posixShells[filepath.Base(o.Shell)] {
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("Codex runs hooks with your login shell, %s. falar's hook commands are written for bash, zsh, dash and sh.", escape(o.Shell))))
	}
	ctx, cancel := context.WithTimeout(ctx, harnessTimeout)
	defer cancel()
	if out, err := run(ctx, o.Shell, "-lc", "true"); err != nil || len(out) > 0 {
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("%s -lc true printed output or failed, so Codex may not read falar's hook answers. Keep the login profile quiet when it is not interactive.", escape(o.Shell))))
	}
}

// treeMatches reports whether dir holds exactly the files of tree, with
// their bytes.
func treeMatches(dir string, tree map[string][]byte) bool {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		want, ok := tree[filepath.ToSlash(rel)]
		if !ok {
			return errTreeDiffers
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !bytes.Equal(b, want) {
			return errTreeDiffers
		}
		n++
		return nil
	})
	return err == nil && n == len(tree)
}

var errTreeDiffers = errors.New("the tree differs")

// writeTree replaces dir with tree. Nothing in it is secret, and the
// harness may copy it as it is.
func writeTree(dir string, tree map[string][]byte) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	for rel, b := range tree {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return err
		}
	}
	// The modes are exact whatever the umask.
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if d.IsDir() {
			mode = 0o755
		}
		return os.Chmod(p, mode)
	})
}

// runCommand runs a harness command with the caller's environment.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	return cmd.CombinedOutput()
}

// commandOutput runs a harness command as runCommand does, keeping its
// standard error apart.
func commandOutput(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return out, stderr.Bytes(), err
}
