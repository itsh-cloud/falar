package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

// errNoTerminal refuses a command that needs the controlling terminal: an
// agent without one cannot start it.
var errNoTerminal = errors.New("this command asks for confirmation and secrets on the controlling terminal; run it in a terminal")

// errUserOnly answers a confirmation only the user may give without a
// terminal. It is the daemon's refusal: naming the missing terminal would
// tell an agent to get one.
var errUserOnly = errors.New(daemon.TextRefused)

// terminal is the controlling terminal. Recovery strings and the
// confirmations of rejoin and recovery go only through it, never through
// standard input or output, which an agent may hold.
type terminal interface {
	Printf(format string, args ...any)
	// ReadLine reads one line without its line ending.
	ReadLine(ctx context.Context) (string, error)
	// ReadSecret reads one line with echo off.
	ReadSecret(ctx context.Context) (string, error)
	// Flush drops input typed but not yet read.
	Flush() error
	Close() error
}

// openTTY opens the controlling terminal.
func openTTY() (terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errNoTerminal
	}
	return &tty{f: f, r: bufio.NewReader(f)}, nil
}

type tty struct {
	f *os.File
	r *bufio.Reader
}

func (t *tty) Printf(format string, args ...any) {
	_, _ = fmt.Fprintf(t.f, format, args...)
}

func (t *tty) ReadLine(ctx context.Context) (string, error) {
	return readLineCtx(ctx, t.r)
}

// ReadSecret turns echo off for one line and restores the terminal mode
// afterwards, also when ctx ends first.
func (t *tty) ReadSecret(ctx context.Context) (string, error) {
	fd := int(t.f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", errNoTerminal
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return "", errNoTerminal
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, ioctlSetTermios, old)
		t.Printf("\n")
	}()
	return readLineCtx(ctx, t.r)
}

func (t *tty) Flush() error {
	if err := flushInput(int(t.f.Fd())); err != nil {
		return errNoTerminal
	}
	_, err := t.r.Discard(t.r.Buffered())
	return err
}

func (t *tty) Close() error { return t.f.Close() }

// readLineCtx reads one line from r without its line ending, or returns
// ctx's error once ctx ends; the read left running then belongs to a
// command that is ending.
func readLineCtx(ctx context.Context, r *bufio.Reader) (string, error) {
	type read struct {
		line string
		err  error
	}
	done := make(chan read, 1)
	go func() {
		line, err := r.ReadString('\n')
		done <- read{line, err}
	}()
	select {
	case got := <-done:
		if got.err != nil && (got.line == "" || !errors.Is(got.err, io.EOF)) {
			return "", got.err
		}
		return strings.TrimRight(got.line, "\r\n"), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// terminal opens the controlling terminal, or refuses without one. Its
// styles are decided apart from standard output's and error's.
func (c *CLI) terminal() (terminal, error) {
	if c.Terminal == nil {
		return nil, errNoTerminal
	}
	t, err := c.Terminal()
	if err != nil {
		return nil, err
	}
	var w io.Writer
	if tt, ok := t.(*tty); ok {
		w = tt.f
	}
	return styledTerm{terminal: t, st: detectStyles(w, c.Getenv)}, nil
}

// userTerminal opens the controlling terminal for a confirmation only the
// user may give, and refuses when an agent may be running the command.
func (c *CLI) userTerminal(ctx context.Context) (terminal, error) {
	term, err := c.terminal()
	if err != nil {
		return nil, errUserOnly
	}
	if err := c.checkTerminal(ctx); err != nil {
		_ = term.Close()
		return nil, err
	}
	return term, nil
}

// checkTerminal asks the daemon, which knows the live sessions, whether
// this process may confirm on its terminal. No answer refuses.
func (c *CLI) checkTerminal(ctx context.Context) error {
	a, err := c.admin()
	if err != nil {
		return err
	}
	return a.TerminalCheck(ctx)
}

// refusedCaller reports whether err is the daemon's refusal, as opposed to
// no answer from it.
func refusedCaller(err error) bool {
	var de *daemonclient.Error
	return errors.As(err, &de) && de.Status == http.StatusForbidden
}

// confirmOn asks question on t and reports whether the answer is y.
func confirmOn(ctx context.Context, t terminal, question string) (bool, error) {
	answer, err := askLine(ctx, t, termStyles(t).ask(question)+" [y/N] ")
	if err != nil {
		return false, err
	}
	return strings.EqualFold(answer, "y"), nil
}

// requireYes is confirmOn with errNothingChanged for any other answer.
func requireYes(ctx context.Context, t terminal, question string) error {
	ok, err := confirmOn(ctx, t, question)
	if err == nil && !ok {
		err = errNothingChanged
	}
	return err
}

// askLine shows prompt on t and reads one line. What was typed before is
// dropped, so nothing typed ahead, by whomever, answers a question.
func askLine(ctx context.Context, t terminal, prompt string) (string, error) {
	if err := t.Flush(); err != nil {
		return "", err
	}
	t.Printf("%s", prompt)
	answer, err := t.ReadLine(ctx)
	return strings.TrimSpace(answer), err
}
