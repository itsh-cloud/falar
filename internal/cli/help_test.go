package cli

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestHelpEntryPoints(t *testing.T) {
	h := newHarness(t, nil)
	usage := usageText()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"help"}, usage},
		{[]string{"--help"}, usage},
		{[]string{"-h"}, usage},
		{[]string{"help", "link", "scope"}, commandAt("link scope").helpText()},
		{[]string{"link", "scope", "--help"}, commandAt("link scope").helpText()},
		{[]string{"link", "scope", "acme", "-h"}, commandAt("link scope").helpText()},
		{[]string{"login", "--help"}, commandAt("login").helpText()},
		{[]string{"login", "-h"}, commandAt("login").helpText()},
		{[]string{"login", "-help"}, commandAt("login").helpText()},
		{[]string{"sessions", "--help"}, commandAt("sessions").helpText()},
		{[]string{"hook", "--help"}, commandAt("hook").helpText()},
		{[]string{"devices", "--help"}, groupHelp("devices")},
		{[]string{"help", "devices"}, groupHelp("devices")},
		{[]string{"devices", "list", "--help"}, commandAt("devices list").helpText()},
	} {
		code, out, errOut := h.runSplit(nil, tc.args...)
		if code != 0 || out != tc.want || errOut != "" {
			t.Errorf("%q: exit %d, stderr %q, stdout:\n%s", tc.args, code, errOut, out)
		}
	}
	// A harness's own arguments are never taken for help.
	if code, out, errOut := h.runSplit(nil, "hook", "stop", "--harness", "--help"); code != 0 || out != "" || errOut != "" {
		t.Errorf("hook: exit %d, %q %q", code, out, errOut)
	}
}

func TestHelpTexts(t *testing.T) {
	texts := map[string]string{"usage": usageText()}
	for _, cmd := range commands {
		if cmd.summary == "" {
			t.Errorf("%s has no description", cmd.path)
		}
		texts[cmd.path] = cmd.helpText()
	}
	for _, g := range []string{"devices", "link", "project"} {
		texts["group "+g] = groupHelp(g)
	}
	for name, text := range texts {
		for _, l := range strings.Split(text, "\n") {
			if utf8.RuneCountInString(l) > 100 {
				t.Errorf("%s: line over 100 columns:\n%s", name, l)
			}
		}
	}
	checkGolden(t, "usage", usageText())
	checkGolden(t, "help-login", commandAt("login").helpText())
	checkGolden(t, "help-link-scope", commandAt("link scope").helpText())
	checkGolden(t, "help-devices", groupHelp("devices"))
	checkGolden(t, "help-project", groupHelp("project"))
	checkGolden(t, "help-project-remove", commandAt("project remove").helpText())
	checkGolden(t, "help-plan-upgrade", commandAt("plan upgrade").helpText())
}

func TestUsageErrors(t *testing.T) {
	h := newHarness(t, nil)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"sesions"}, "falar: unknown command \"sesions\"\nRun \"falar help\" to list the commands.\n"},
		{[]string{"devices", "frob"}, "falar: unknown command \"devices frob\"\nRun \"falar help\" to list the commands.\n"},
		{[]string{"help", "frob"}, "falar: unknown command \"frob\"\nRun \"falar help\" to list the commands.\n"},
		{[]string{"link", "scope", "acme"}, "falar: link scope takes at least one of --files on|off and --wake on|off\n" +
			"Usage: falar link scope LINK [--files on|off] [--wake on|off]\n" +
			"Run \"falar help link scope\" for details.\n"},
		{[]string{"status", "x"}, "falar: status takes no arguments\nUsage: falar status [--json]\nRun \"falar help status\" for details.\n"},
		{[]string{"link", "revoke"}, "falar: link revoke needs LINK\nUsage: falar link revoke LINK\nRun \"falar help link revoke\" for details.\n"},
		{[]string{"link", "accept", "a", "b"}, "falar: link accept takes only LINK\nUsage: falar link accept LINK\nRun \"falar help link accept\" for details.\n"},
		{[]string{"link", "scope", "a", "--wake"}, "falar: --wake takes on|off\n" +
			"Usage: falar link scope LINK [--files on|off] [--wake on|off]\n" +
			"Run \"falar help link scope\" for details.\n"},
		{[]string{"login", "--bogus"}, "falar: flag provided but not defined: -bogus\n" +
			"Usage: falar login [--email ADDR] [--name NAME] [--relay URL]\n" +
			"       falar login --rejoin\n" +
			"       falar login [--rejoin] --recover [--keep-devices]\n" +
			"Run \"falar help login\" for details.\n"},
	} {
		code, out, errOut := h.runSplit(nil, tc.args...)
		if code != 2 || out != "" || errOut != tc.want {
			t.Errorf("%q: exit %d, stdout %q, stderr:\n%s", tc.args, code, out, errOut)
		}
	}
	if code, out, errOut := h.runSplit(nil); code != 2 || out != "" || errOut != usageText() {
		t.Errorf("no command: exit %d, stdout %q, stderr:\n%s", code, out, errOut)
	}
}
