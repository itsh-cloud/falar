package mcpserver

import (
	"os"
	"path/filepath"
	"testing"

	"falar.dev/falar/protocol/api"
)

func baseSurface() surface {
	return surface{ClientName: "claude-code", ClientVersion: "2.1.353", FormElicitation: true, ParentHarness: api.HarnessClaudeCode,
		Entrypoint: "cli", PermissionMode: "default"}
}

func TestSurfaceVerified(t *testing.T) {
	for _, mode := range []string{"default", "acceptEdits", "auto", "bypassPermissions"} {
		s := baseSurface()
		s.PermissionMode = mode
		if !s.verified() {
			t.Errorf("the tested surface in mode %s is not verified", mode)
		}
	}
}

func TestSurfaceEachConditionAlone(t *testing.T) {
	for name, change := range map[string]func(*surface){
		"client":     func(s *surface) { s.ClientName = "vscode" },
		"no client":  func(s *surface) { s.ClientName = "" },
		"capability": func(s *surface) { s.FormElicitation = false },
		"parent":     func(s *surface) { s.ParentHarness = api.HarnessOther },
		"no parent":  func(s *surface) { s.ParentHarness = "" },
		"entrypoint": func(s *surface) { s.Entrypoint = "sdk-ts" },
		"no entry":   func(s *surface) { s.Entrypoint = "" },
		"sdk":        func(s *surface) { s.AgentSDK = true },
		"dontAsk":    func(s *surface) { s.PermissionMode = "dontAsk" },
		"plan":       func(s *surface) { s.PermissionMode = "plan" },
		"unknown":    func(s *surface) { s.PermissionMode = "unknown" },
		"no mode":    func(s *surface) { s.PermissionMode = "" },
		"hooks":      func(s *surface) { s.HooksFound = true },
		"codex":      func(s *surface) { s.ClientName, s.ParentHarness = "codex-mcp-client", api.HarnessCodex },
	} {
		s := baseSurface()
		change(&s)
		if s.verified() {
			t.Errorf("%s: still verified", name)
		}
	}
}

func TestSurfaceVersionOutsideRange(t *testing.T) {
	for v, want := range map[string]bool{claudeCodeMin: true, "2.1.354": true, "2.1.355": true, "2.1.1000": true, "2.1.352": false, "2.1.36": false,
		"2.0.353": false, "2.2.0": false, "2.2.353": false, "2.10.0": false, "3.0.0": false, "1.1.353": false, "2.1.355-beta.1": false, "2.1.355+1": false, "3.1.353": false, "": false, "2.1": false, "2.1.353.1": false, "2.1.353-beta": false, "2.1.+353": false, "v2.1.353": false} {
		s := baseSurface()
		s.ClientVersion = v
		if s.verified() != want {
			t.Errorf("version %q: verified %v", v, !want)
		}
	}
}

func TestHooksFoundReadsTheHarness(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	env := map[string]string{"HOME": home}
	getenv := func(k string) string { return env[k] }
	// This test's own process stands for the harness.
	if hooksFound(os.Getpid(), work, getenv) {
		t.Fatal("found a hook without any settings")
	}
	for k, v := range map[string]string{"CLAUDE_CODE_MANAGED_SETTINGS_PATH": "/x", "CLAUDE_CODE_REMOTE_SETTINGS_PATH": "/x",
		"CLAUDE_CODE_PLUGIN_DIRS": "/x", "CLAUDE_CONFIG_DIR": "relative", "HOME": ""} {
		old := env[k]
		env[k] = v
		if !hooksFound(os.Getpid(), work, getenv) {
			t.Errorf("%s=%q does not count as found", k, v)
		}
		env[k] = old
	}
	if !hooksFound(1<<30, work, getenv) {
		t.Error("a harness that cannot be read does not count as found")
	}
	writeFile(t, filepath.Join(home, ".claude", "remote-settings.json"), `{}`)
	if hooksFound(os.Getpid(), work, getenv) {
		t.Error("an empty object of server settings counts as found")
	}
	writeFile(t, filepath.Join(home, ".claude", "remote-settings.json"), elicitationHooks)
	if !hooksFound(os.Getpid(), work, getenv) {
		t.Error("a hook in the server settings was missed")
	}
	env["CLAUDE_CONFIG_DIR"] = t.TempDir()
	writeFile(t, filepath.Join(home, ".claude", "remote-settings.json"), `{}`)
	if hooksFound(os.Getpid(), work, getenv) {
		t.Error("found a hook in an empty CLAUDE_CONFIG_DIR")
	}
	writeFile(t, filepath.Join(env["CLAUDE_CONFIG_DIR"], "settings.json"), elicitationHooks)
	if !hooksFound(os.Getpid(), work, getenv) {
		t.Error("a hook under CLAUDE_CONFIG_DIR was missed")
	}
}
