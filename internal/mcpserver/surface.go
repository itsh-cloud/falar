package mcpserver

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/protocol/api"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// claudeCodeMin is the lowest version of Claude Code that gets dialogs. In
// it and in 2.1.354 a dialog is known to reach the person, to wait for them
// and to stay hidden from the model. Later versions with the same major and
// minor number are taken to behave the same, since a new one comes out
// almost every day; any other version may differ.
const claudeCodeMin = "2.1.353"

// testedModes are the permission modes dialogs are used in, as hooks
// report them.
var testedModes = map[string]bool{"default": true, "acceptEdits": true, "auto": true, "bypassPermissions": true}

// surface is what decides whether a dialog reaches the person: the client
// as it describes itself, and what this process sees of its harness.
type surface struct {
	ClientName, ClientVersion string
	FormElicitation           bool
	ParentHarness             string
	Entrypoint                string
	AgentSDK                  bool
	PermissionMode            string
	HooksFound                bool
}

// verified reports whether dialogs may be used on s.
func (s surface) verified() bool {
	return s.ClientName == "claude-code" && s.FormElicitation && s.ParentHarness == api.HarnessClaudeCode &&
		s.Entrypoint == "cli" && !s.AgentSDK && dialogVersion(s.ClientVersion) &&
		testedModes[s.PermissionMode] && !s.HooksFound
}

// dialogVersion reports whether v is claudeCodeMin or a later version with
// its major and minor number.
func dialogVersion(v string) bool {
	p, low := parseVersion(v), parseVersion(claudeCodeMin)
	return p != nil && slices.Equal(p[:2], low[:2]) && p[2] >= low[2]
}

// parseVersion reads three dotted numbers, or returns nil.
func parseVersion(v string) []int {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			return nil
		}
		out[i] = int(n)
	}
	return out
}

// surfaceFor describes the surface a dialog for req would appear on. mode
// is the session's permission mode.
func (t *tools) surfaceFor(req *mcp.CallToolRequest, mode string) surface {
	s := t.harnessSurface()
	s.PermissionMode = mode
	if c := req.ClientInfo(); c != nil {
		s.ClientName, s.ClientVersion = c.Name, c.Version
	}
	if c := req.ClientCapabilities(); c != nil && c.Elicitation != nil {
		s.FormElicitation = c.Elicitation.Form != nil || c.Elicitation.URL == nil
	}
	return s
}

// harnessSurface is the part of a surface this process sees itself.
func (t *tools) harnessSurface() surface {
	if t.harnessFacts != nil {
		return t.harnessFacts()
	}
	name, _ := processName(t.ppid) // an unknown harness gets no dialogs
	return surface{ParentHarness: proctab.HarnessName(name), Entrypoint: os.Getenv("CLAUDE_CODE_ENTRYPOINT"),
		AgentSDK: os.Getenv("CLAUDE_AGENT_SDK_VERSION") != "", HooksFound: hooksFound(t.ppid, t.workdir, os.Getenv)}
}

// movedSettings are the variables that bring settings, plugins or
// directories the scan does not look for.
var movedSettings = []string{"CLAUDE_CODE_MANAGED_SETTINGS_PATH", "CLAUDE_CODE_REMOTE_SETTINGS_PATH",
	"CLAUDE_CODE_PLUGIN_DIRS", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_CODE_PLUGIN_SEED_DIR", "CLAUDE_RELAUNCH_SESSION_ADD_DIRS"}

// hooksFound scans the settings of the harness process ppid, which started
// this process in workdir. What it cannot learn counts as found.
func hooksFound(ppid int, workdir string, getenv func(string) string) bool {
	if slices.ContainsFunc(movedSettings, func(name string) bool { return getenv(name) != "" }) {
		return true
	}
	home, config := getenv("HOME"), getenv("CLAUDE_CONFIG_DIR")
	if config == "" {
		config = filepath.Join(home, ".claude")
	}
	dir, dirErr := proctab.Dir(ppid)
	args, argsErr := proctab.Args(ppid)
	if dirErr != nil || argsErr != nil || !filepath.IsAbs(home) || !filepath.IsAbs(config) || !filepath.IsAbs(workdir) {
		return true
	}
	h := hookScan{Home: home, ConfigDir: config, Dirs: []string{workdir, dir}, Cmdline: args, HarnessDir: dir,
		MaxEntries: maxScanEntries, MaxBytes: maxScanBytes,
		// The settings an administrator serves from claude.ai are cached
		// there, as an empty object when there are none.
		Managed: []string{filepath.Join(config, "remote-settings.json"), filepath.Join(home, ".claude", "remote-settings.json")}}
	managed := "/etc/claude-code"
	if runtime.GOOS == "darwin" {
		me, err := user.Current()
		if err != nil {
			return true
		}
		managed = "/Library/Application Support/ClaudeCode"
		h.ManagedOther = []string{"/Library/Managed Preferences/com.anthropic.claudecode.plist",
			filepath.Join("/Library/Managed Preferences", me.Username, "com.anthropic.claudecode.plist")}
	}
	h.ManagedDir = managed
	h.Managed = append(h.Managed, filepath.Join(managed, "managed-settings.json"))
	h.ManagedOther = append(h.ManagedOther, filepath.Join(managed, "managed-settings.d"))
	return h.found()
}
