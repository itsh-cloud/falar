// Package cli implements the falar command.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/mcpserver"
	"falar.dev/falar/internal/paths"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

// Version is the build's version.
var Version = "dev"

// buildVersion is the version a release stamps, else the module version
// go install records, else "dev".
func buildVersion(stamped string, bi *debug.BuildInfo, ok bool) string {
	if stamped != "dev" || !ok || bi == nil || bi.Main.Path != "falar.dev/falar" {
		return stamped
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return stamped
}

const usage = `usage:
  falar login [--email ADDR] [--name NAME] [--relay URL] [--rejoin] [--recover [--keep-devices]]
  falar devices [list | approve [DEVICE-ID] | revoke DEVICE-ID]
  falar devices rotations DEVICE-ID
  falar devices activity DEVICE-ID [--entries [--days N]]
  falar devices activity compare DEVICE-ID < BLOCK
  falar link [list | invite SESSION | redeem SESSION | accept LINK | scope LINK [--files on|off] [--wake on|off] | revoke LINK]
  falar sessions
  falar status
  falar daemon
  falar mcp
  falar setup [--remove]
  falar withdraw    Withdraw from contract here
  falar hook EVENT --harness HARNESS
  falar version
`

// adminAPI is the part of the daemon's admin socket the CLI uses.
type adminAPI interface {
	Devices(context.Context) ([]daemon.DeviceInfo, error)
	Pairings(context.Context) ([]api.PairingSummary, error)
	Approve(context.Context, string) (daemon.Approving, error)
	Confirm(context.Context, string) (daemon.Approved, error)
	Abort(context.Context, string) error
	Revoke(context.Context, devicekey.ID) (daemon.Revoked, error)
	Rotations(context.Context, devicekey.ID) ([]daemon.RotationInfo, error)
	Activity(context.Context, daemon.ActivityReq) (daemon.ActivityReport, error)
	LinkSessions(context.Context) ([]daemon.LinkSession, error)
	LinkInvite(context.Context, daemon.LinkInviteReq) (daemon.LinkInvite, error)
	LinkRedeem(context.Context, daemon.LinkRedeemReq) (daemon.LinkInfo, error)
	LinkAccept(context.Context, string, daemon.LinkAcceptReq) (daemon.LinkInfo, error)
	LinkScope(context.Context, string, daemon.LinkScope) (daemon.LinkInfo, error)
	LinkRevoke(context.Context, string) (daemon.LinkInfo, error)
	Account(context.Context) (api.Account, error)
	Withdraw(context.Context, api.Withdraw) (api.Withdrawn, error)
}

// daemonAPI is the part of the daemon socket the CLI uses.
type daemonAPI interface {
	Status(context.Context) (daemon.Status, error)
	Peers(context.Context) ([]daemon.Peer, error)
	Links(context.Context, daemon.LinksReq) ([]daemon.LinkInfo, error)
}

// CLI is one run of the falar command with its environment.
type CLI struct {
	In          io.Reader
	Out, Err    io.Writer
	Dirs        paths.Dirs
	Getenv      func(string) string
	HTTP        *http.Client
	Hostname    func() (string, error)
	StartDaemon func() error
	Admin       func() (adminAPI, error)
	Daemon      func() (daemonAPI, error)
	// Terminal opens the controlling terminal.
	Terminal func() (terminal, error)
	// ShutdownDaemon asks a running daemon to exit; it starts none.
	ShutdownDaemon func(context.Context) error
	// HookDaemon dials the daemon socket for falar hook. With start it may
	// start the daemon, waiting for it until deadline.
	HookDaemon func(start bool, deadline time.Time) (hookAPI, error)
	// Parent returns the parent and the name of a process.
	Parent  func(pid int) (int, string, error)
	Getppid func() int
	// Executable returns the resolved path of the falar binary.
	Executable func() (string, error)
	LookPath   func(string) (string, error)
	// RunCommand runs a harness command and returns its combined output;
	// CommandOutput returns its standard output and error apart.
	RunCommand    runFunc
	CommandOutput outputFunc
	// Now and Location are the clock and time zone of human output;
	// nil means the system's.
	Now      func() time.Time
	Location *time.Location

	in           *bufio.Reader
	outSt, errSt *styles
	// outSpin is whether waits show a spinner, decided on first use.
	outSpin *bool
}

// errShown ends a command with exit code 1 whose outcome it already showed.
var errShown = errors.New("shown")

// usageError ends the command with exit code 2.
type usageError struct{ text string }

func (e *usageError) Error() string { return e.text }

func usagef(format string, args ...any) error {
	return &usageError{text: fmt.Sprintf(format, args...)}
}

// Main runs the command with the process's arguments and environment and
// returns its exit code.
func Main() int {
	dirs, err := paths.Resolve()
	if err != nil {
		if len(os.Args) > 1 && os.Args[1] == "hook" {
			return 0
		}
		fmt.Fprintln(os.Stderr, detectStyles(os.Stderr, os.Getenv).bad("falar: "+escape(err.Error())))
		return 1
	}
	bi, ok := debug.ReadBuildInfo()
	Version = buildVersion(Version, bi, ok)
	mcpserver.Version = Version
	daemon.Version = Version
	c := &CLI{
		In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Dirs: dirs, Getenv: os.Getenv,
		HTTP:     &http.Client{Timeout: 2 * time.Minute},
		Hostname: os.Hostname,
		StartDaemon: func() error {
			_, err := daemonclient.Dial(dirs, false)
			return err
		},
		Admin:          func() (adminAPI, error) { return daemonclient.Dial(dirs, true) },
		Daemon:         func() (daemonAPI, error) { return daemonclient.Dial(dirs, false) },
		Terminal:       openTTY,
		ShutdownDaemon: func(ctx context.Context) error { return daemonclient.Shutdown(ctx, dirs) },
		HookDaemon: func(start bool, deadline time.Time) (hookAPI, error) {
			dial := daemonclient.DialRunning
			if start {
				dial = func(d paths.Dirs) (*daemonclient.Client, error) { return daemonclient.DialWithin(d, deadline) }
			}
			c, err := dial(dirs)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Parent:  procParent,
		Getppid: os.Getppid,
		Executable: func() (string, error) {
			exe, err := os.Executable()
			if err != nil {
				return "", err
			}
			return filepath.EvalSymlinks(exe)
		},
		LookPath:      exec.LookPath,
		RunCommand:    runCommand,
		CommandOutput: commandOutput,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return c.Run(ctx, os.Args[1:])
}

// Run runs one command and returns its exit code: 0 on success, 1 on an
// error, 2 on a usage error, 130 when ctx ended first, as on an interrupt.
func (c *CLI) Run(ctx context.Context, args []string) int {
	err := c.dispatch(ctx, args)
	var ue *usageError
	switch {
	case err == nil:
		return 0
	case ctx.Err() != nil:
		_, _ = fmt.Fprintln(c.Err, "\n"+c.errStyles().bad("falar: interrupted"))
		return 130
	case errors.Is(err, errShown):
		return 1
	case errors.As(err, &ue):
		if ue.text != "" {
			_, _ = fmt.Fprintln(c.Err, c.errStyles().bad("falar: "+ue.text))
		}
		_, _ = fmt.Fprint(c.Err, usage)
		return 2
	}
	var le *listError
	if errors.As(err, &le) {
		_, _ = fmt.Fprintln(c.Err, c.errStyles().bad("falar: "+escape(le.lines[0])))
		for _, l := range le.lines[1:] {
			_, _ = fmt.Fprintln(c.Err, escape(l))
		}
		return 1
	}
	_, _ = fmt.Fprintln(c.Err, c.errStyles().bad("falar: "+escape(err.Error())))
	return 1
}

func (c *CLI) dispatch(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("")
	}
	switch args[0] {
	case "login":
		return c.login(ctx, args[1:])
	case "devices":
		return c.devices(ctx, args[1:])
	case "link":
		return c.link(ctx, args[1:])
	case "hook":
		c.hook(ctx, args[1:])
		return nil
	case "setup":
		return c.setupCmd(ctx, args[1:])
	}
	noArgs := map[string]func(context.Context) error{
		"sessions": c.sessions,
		"status":   c.status,
		"daemon":   func(ctx context.Context) error { return daemon.Run(ctx, c.Dirs) },
		"mcp":      func(ctx context.Context) error { return mcpserver.Run(ctx, c.Dirs) },
		"withdraw": c.withdraw,
		"version": func(context.Context) error {
			_, _ = fmt.Fprintln(c.Out, "falar", c.outStyles().hi(Version))
			return nil
		},
	}
	run, ok := noArgs[args[0]]
	if !ok {
		return usagef("unknown command %q", args[0])
	}
	if len(args) > 1 {
		return usagef("%s takes no arguments", args[0])
	}
	return run(ctx)
}

// readLine reads one line of input without its line ending. io.EOF means
// the input ended before a line. It returns ctx's error once ctx ends; the
// read left running then belongs to a command that is ending.
func (c *CLI) readLine(ctx context.Context) (string, error) {
	if c.in == nil {
		c.in = bufio.NewReader(c.In)
	}
	return readLineCtx(ctx, c.in)
}

func (c *CLI) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(c.Out, format, args...)
}
