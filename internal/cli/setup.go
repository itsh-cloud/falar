package cli

import (
	"bytes"
	"context"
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
)

// harnessTimeout bounds each harness command falar setup runs.
const harnessTimeout = 60 * time.Second

// runFunc runs a command and returns its combined output.
type runFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// setupOpts is what falar setup works with.
type setupOpts struct {
	Remove  bool
	Data    string // falar's data directory, which holds the marketplaces
	Falar   string // the absolute path of the falar binary
	Env     map[string]string
	Version string
	Shell   string
	Out     io.Writer
	// LookPath finds a harness's command.
	LookPath func(string) (string, error)
	// Restart stops a running daemon and starts this version's.
	Restart func(context.Context) error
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
}

// removeMarketplace removes falar's marketplace, in both harnesses.
var removeMarketplace = []string{"plugin", "marketplace", "remove", "falar"}

var setupHarnesses = []setupHarness{
	{
		h: integrations.ClaudeCode, name: "Claude Code", bin: "claude",
		add:       []string{"plugin", "marketplace", "add"},
		install:   []string{"plugin", "install", "falar@falar", "--json", "-y"},
		update:    [][]string{{"plugin", "marketplace", "update", "falar"}, {"plugin", "update", "falar@falar"}},
		uninstall: []string{"plugin", "uninstall", "falar@falar"},
		note:      func(setupOpts) string { return "Restart running Claude Code sessions to load the falar plugin.\n" },
	},
	{
		h: integrations.Codex, name: "Codex", bin: "codex",
		add:       []string{"plugin", "marketplace", "add"},
		install:   []string{"plugin", "add", "falar@falar", "--json"},
		update:    [][]string{{"plugin", "add", "falar@falar", "--json"}},
		uninstall: []string{"plugin", "remove", "falar@falar"},
		note:      codexNote,
	},
}

// codexNote tells the user what Codex asks after an install or update.
func codexNote(o setupOpts) string {
	var b strings.Builder
	b.WriteString(`Codex asks you to review falar's hooks the next time it starts. Choose "Review hooks" and check that they run these commands:` + "\n")
	for _, e := range integrations.Events[integrations.Codex] {
		b.WriteString("  " + integrations.Command(integrations.Codex, o.Falar, o.Env, e) + "\n")
	}
	b.WriteString(`Do not choose "Trust all and continue" when other hooks are listed. Codex asks again after each falar update.` + "\n")
	return b.String()
}

// posixShells are the login shells falar's hook commands are written for.
var posixShells = map[string]bool{"bash": true, "zsh": true, "dash": true, "sh": true}

// setupCmd runs falar setup [--remove].
func (c *CLI) setupCmd(ctx context.Context, args []string) error {
	remove := false
	switch {
	case len(args) == 1 && args[0] == "--remove":
		remove = true
	case len(args) > 0:
		return usagef("setup takes only --remove")
	}
	if c.Executable == nil || c.LookPath == nil || c.RunCommand == nil {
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
	o := setupOpts{Remove: remove, Data: c.Dirs.Data, Falar: exe, Version: Version, Shell: c.Getenv("SHELL"), Out: c.Out,
		LookPath: c.LookPath, Restart: c.restartDaemon}
	if runtime.GOOS == "linux" {
		o.Env = map[string]string{}
		for _, k := range integrations.EnvNames {
			// As paths.Resolve does, a relative value counts as unset.
			if v := c.Getenv(k); filepath.IsAbs(v) {
				o.Env[k] = v
			}
		}
	}
	return setup(ctx, o, c.RunCommand)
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
// finds. It changes harness state only through the harness's own plugin
// commands.
func setup(ctx context.Context, o setupOpts, run runFunc) error {
	var failed []string
	for _, sh := range setupHarnesses {
		if _, err := o.LookPath(sh.bin); err != nil {
			o.printf("%s: not found, skipped.\n", sh.name)
			continue
		}
		var err error
		if o.Remove {
			err = sh.remove(ctx, o, run)
		} else {
			err = sh.setup(ctx, o, run)
		}
		if err != nil {
			o.printf("%s: %s\n", sh.name, err)
			failed = append(failed, sh.name)
		}
	}
	if o.Remove {
		return setupFailed(failed)
	}
	mcp, err := integrations.MCPConfig(o.Falar, o.Env)
	if err != nil {
		return err
	}
	o.printf("For other MCP clients, add this server to their configuration:\n%s\n", mcp)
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
// nothing behind.
func (sh setupHarness) setup(ctx context.Context, o setupOpts, run runFunc) error {
	if sh.h == integrations.Codex {
		checkShell(ctx, o, run)
	}
	dir, stamp := sh.dir(o), sh.stamp(o)
	tree, err := integrations.Render(sh.h, o.Falar, o.Env, o.Version)
	if err != nil {
		return err
	}
	sum := integrations.Sum(tree)
	_, statErr := os.Stat(dir)
	switch old, _ := os.ReadFile(stamp); {
	case statErr == nil && string(old) == sum && treeMatches(dir, tree):
		o.printf("%s: the falar plugin is up to date.\n", sh.name)
		return nil
	case statErr == nil:
		if err := writeTree(dir, tree); err != nil {
			return err
		}
		for _, args := range sh.update {
			if err := sh.run(ctx, run, args...); err != nil {
				return err
			}
		}
		o.printf("%s: updated the falar plugin.\n", sh.name)
	case errors.Is(statErr, fs.ErrNotExist):
		if err := writeTree(dir, tree); err != nil {
			return err
		}
		if err := sh.run(ctx, run, append(sh.add, dir)...); err != nil {
			sh.rollback(o, nil)
			return err
		}
		if err := sh.run(ctx, run, sh.install...); err != nil {
			sh.rollback(o, run)
			return err
		}
		o.printf("%s: installed the falar plugin.\n", sh.name)
	default:
		return statErr
	}
	if err := os.WriteFile(stamp, []byte(sum), 0o644); err != nil {
		return err
	}
	_, _ = io.WriteString(o.Out, sh.note(o))
	return nil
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
		o.printf("%s: no falar plugin to remove.\n", sh.name)
		return nil
	}
	uninstallErr := sh.run(ctx, run, sh.uninstall...)
	if err := sh.run(ctx, run, removeMarketplace...); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.Remove(sh.stamp(o)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if uninstallErr != nil {
		return uninstallErr
	}
	o.printf("%s: removed the falar plugin.\n", sh.name)
	return nil
}

// run runs one harness command; a failure carries the command's output.
func (sh setupHarness) run(ctx context.Context, run runFunc, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, harnessTimeout)
	defer cancel()
	out, err := run(ctx, sh.bin, args...)
	if err != nil {
		return fmt.Errorf("%s %s failed: %v\n%s", sh.bin, strings.Join(args, " "), err, escape(strings.TrimSpace(string(out))))
	}
	return nil
}

// checkShell warns when Codex's hooks may not run as written: Codex runs
// them with the login shell's -lc, so the shell must take POSIX quoting
// and its profile must print nothing.
func checkShell(ctx context.Context, o setupOpts, run runFunc) {
	if o.Shell == "" {
		return
	}
	if !posixShells[filepath.Base(o.Shell)] {
		o.printf("Warning: Codex runs hooks with your login shell, %s. falar's hook commands are written for bash, zsh, dash and sh.\n", escape(o.Shell))
	}
	ctx, cancel := context.WithTimeout(ctx, harnessTimeout)
	defer cancel()
	if out, err := run(ctx, o.Shell, "-lc", "true"); err != nil || len(out) > 0 {
		o.printf("Warning: %s -lc true printed output or failed, so Codex may not read falar's hook answers. Keep the login profile quiet when it is not interactive.\n", escape(o.Shell))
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
