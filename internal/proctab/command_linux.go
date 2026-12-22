package proctab

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Args returns the command line of process pid.
func Args(pid int) ([]string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(b, []byte{0})
	if len(b) == 0 {
		return nil, errors.New("proctab: no command line")
	}
	return strings.Split(string(b), "\x00"), nil
}

// Dir returns the working directory of process pid.
func Dir(pid int) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
}
