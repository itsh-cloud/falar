package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"falar.dev/falar/internal/release"
)

// build is how this program came to be, which decides how it is updated.
type build int

const (
	buildSource  build = iota // from a checkout, or a version that is no release
	buildModule               // by go install
	buildRelease              // by the release workflow, which stamps the version
)

// buildOf tells the build of the version stamped, "dev" when none was. Only
// a build in a checkout records its revision.
func buildOf(stamped string, bi *debug.BuildInfo, ok bool) build {
	if _, released := release.Parse(stamped); released {
		return buildRelease
	}
	checkout := func(s debug.BuildSetting) bool { return s.Key == "vcs.revision" }
	if buildVersion(stamped, bi, ok) == stamped || slices.ContainsFunc(bi.Settings, checkout) {
		return buildSource
	}
	return buildModule
}

// versionTimeout bounds asking a downloaded program for its version.
const versionTimeout = 10 * time.Second

// upgrade replaces this program with the latest release and has that one
// refresh the daemon and the plugins; with check it only says which it is.
func (c *CLI) upgrade(ctx context.Context, check bool) error {
	if c.Releases == nil || c.Executable == nil || c.RunHere == nil {
		return errors.New("upgrade is not available")
	}
	if !check {
		switch c.Build {
		case buildModule:
			return fmt.Errorf("falar %s was installed with go install; to update it, run go install falar.dev/falar/cmd/falar@latest, then falar setup", Version)
		case buildSource:
			return fmt.Errorf("falar %s was built from source, not released; update it the same way, then run falar setup", Version)
		}
	}
	latest, err := c.Releases.Latest(ctx)
	if err != nil {
		return fmt.Errorf("cannot look for the latest version: %w", err)
	}
	running, known := release.Parse(Version)
	newer := !known || latest.Newer(running)
	switch {
	case known && (latest == running || !check && !newer):
		c.printf("falar %s is up to date.\n", Version)
		return nil
	case check:
		c.printf("falar %s is running; the latest version is %s.\n", Version, latest)
		if newer {
			c.printf("Run %s to update.\n", c.outStyles().hi("falar upgrade"))
		}
		return nil
	}
	exe, err := c.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe) // a link to the program stays one
	}
	if err != nil {
		return fmt.Errorf("cannot locate the falar binary: %w", err)
	}
	c.printf("Downloading falar %s.\n", latest)
	if err := c.replaceProgram(ctx, exe, latest); err != nil {
		if ctx.Err() != nil { // an interrupt hides the error
			c.printf("falar %s stays installed.\n", Version)
		}
		return fmt.Errorf("falar %s stays installed: %w", Version, err)
	}
	c.printf("%s\n", c.outStyles().ok(fmt.Sprintf("Installed falar %s to %s.", latest, escape(exe))))
	if err := c.RunHere(ctx, exe, "setup", "--refresh"); err != nil {
		if ctx.Err() != nil {
			c.printf("Its setup did not finish; run falar setup.\n")
		}
		return fmt.Errorf("falar %s is installed, but its setup failed; run falar setup", latest)
	}
	c.printf("%s\n", c.outStyles().warn(fmt.Sprintf("Agent sessions that are already running keep the tools of falar %s until you restart them.", Version)))
	return nil
}

// replaceProgram puts the released program of v in the place of exe. Until
// that is checked and answers as v, exe stays as it is, and after a failure
// nothing else is left either.
func (c *CLI) replaceProgram(ctx context.Context, exe string, v release.Version) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP) // a closed terminal leaves no file either
	defer stop()
	dir := filepath.Dir(exe)
	f, err := os.CreateTemp(dir, ".falar.new.*")
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("cannot write to %s; run falar upgrade with the rights falar was installed with, then falar setup as yourself", dir)
	}
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name()) // gone once renamed
	}()
	if err := c.Releases.Download(ctx, v, runtime.GOOS, runtime.GOARCH, f); err != nil {
		return err
	}
	if err := errors.Join(f.Chmod(0o755), f.Sync(), f.Close()); err != nil {
		return err
	}
	vctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	out, err := programVersion(vctx, f.Name())
	if err != nil || out != "falar "+v.String() {
		return errors.Join(ctx.Err(), fmt.Errorf("the downloaded program does not run as falar %s", v))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(f.Name(), exe)
}

// programVersion asks the falar program file for its version. Every release
// has to answer falar version with "falar vX.Y.Z", without color under
// NO_COLOR, or the versions before it refuse to install it.
func programVersion(ctx context.Context, file string) (string, error) {
	cmd := exec.CommandContext(ctx, file, "version")
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// runHere runs a command on this process's terminal and output.
func runHere(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	return cmd.Run()
}
