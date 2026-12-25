package cli

import (
	"os/exec"
	"runtime"
	"syscall"
)

// browserOpener is the program that opens an address in the user's browser,
// or "" where that browser would not be in front of them: over SSH, or
// without a display.
func browserOpener(goos string, getenv func(string) string) string {
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if getenv(k) != "" {
			return ""
		}
	}
	switch {
	case goos == "darwin":
		return "open"
	case getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != "":
		return "xdg-open"
	}
	return ""
}

// openBrowser starts the user's browser on page, an address
// daemon.CheckPlanPage passed, and reports whether it started.
func (c *CLI) openBrowser(page string) bool {
	name := browserOpener(runtime.GOOS, c.Getenv)
	if name == "" || c.LookPath == nil || c.StartDetached == nil {
		return false
	}
	path, err := c.LookPath(name)
	return err == nil && c.StartDetached(path, page) == nil
}

// startDetached starts a program in a session of its own, without input or
// output, so that an interrupt of falar does not reach it.
func startDetached(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
