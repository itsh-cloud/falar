package mcpserver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"falar.dev/falar/internal/integrations"
)

const elicitationHooks = `{"hooks":{"Elicitation":[{"hooks":[{"type":"command","command":"x"}]}]}}`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newHookScan is a scan of an empty tree below root.
func newHookScan(root string) hookScan {
	at := func(p string) string { return filepath.Join(root, p) }
	return hookScan{ConfigDir: at("config"), Dirs: []string{at("proj/mcp"), at("harness/cwd")}, Managed: []string{at("etc/managed-settings.json")},
		ManagedOther: []string{at("etc/managed-settings.d"), at("etc/x.plist")}, Cmdline: []string{"claude"}, HarnessDir: at("harness/cwd")}
}

func enable(t *testing.T, root, plugins, installed string) {
	t.Helper()
	writeFile(t, filepath.Join(root, "config/settings.json"), `{"enabledPlugins":`+plugins+`}`)
	writeFile(t, filepath.Join(root, "config/plugins/installed_plugins.json"),
		fmt.Sprintf(`{"version":2,"plugins":{"p@m":[{"installPath":%q}]}}`, filepath.Join(root, installed)))
}

func TestHookScanLocations(t *testing.T) {
	if newHookScan(t.TempDir()).found() {
		t.Fatal("found a hook without any files")
	}
	for name, setup := range map[string]func(t *testing.T, root, hooks string, h *hookScan){
		"config settings": func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/config/settings.json", k) },
		"config local":    func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/config/settings.local.json", k) },
		"own directory":   func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/proj/mcp/.claude/settings.json", k) },
		"own directory, local": func(t *testing.T, r, k string, _ *hookScan) {
			writeFile(t, r+"/proj/mcp/.claude/settings.local.json", k)
		},
		"harness directory":      func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/harness/cwd/.claude/settings.json", k) },
		"above own directory":    func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/proj/.claude/settings.local.json", k) },
		"above the harness's":    func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/harness/.claude/settings.json", k) },
		"managed":                func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/etc/managed-settings.json", k) },
		"skill directory plugin": func(t *testing.T, r, k string, _ *hookScan) { writeFile(t, r+"/config/skills/s/hooks/hooks.json", k) },
		"project skill plugin": func(t *testing.T, r, k string, _ *hookScan) {
			writeFile(t, r+"/proj/.claude/skills/s/.claude-plugin/plugin.json", k)
		},
		"plugin hooks file": func(t *testing.T, r, k string, _ *hookScan) {
			enable(t, r, `{"p@m":true}`, "plugin")
			writeFile(t, r+"/plugin/hooks/hooks.json", k)
		},
		"plugin of versions": func(t *testing.T, r, k string, _ *hookScan) {
			enable(t, r, `{"p@m":["1.0.0"]}`, "plugin")
			writeFile(t, r+"/plugin/hooks/hooks.json", k)
		},
		"plugin manifest": func(t *testing.T, r, k string, _ *hookScan) {
			enable(t, r, `{"p@m":true}`, "plugin")
			writeFile(t, r+"/plugin/.claude-plugin/plugin.json", `{"name":"p","hooks":`+strings.TrimSuffix(strings.TrimPrefix(k, `{"hooks":`), "}")+`}`)
		},
		"file a manifest names": func(t *testing.T, r, k string, _ *hookScan) {
			enable(t, r, `{"p@m":true}`, "plugin")
			writeFile(t, r+"/plugin/.claude-plugin/plugin.json", `{"name":"p","hooks":"./more.json"}`)
			writeFile(t, r+"/plugin/more.json", k)
		},
		"files a manifest names": func(t *testing.T, r, k string, _ *hookScan) {
			enable(t, r, `{"p@m":true}`, "plugin")
			writeFile(t, r+"/plugin/.claude-plugin/plugin.json", `{"name":"p","hooks":["./a.json","./b.json"]}`)
			writeFile(t, r+"/plugin/a.json", `{}`)
			writeFile(t, r+"/plugin/b.json", k)
		},
		"plugin a project enables": func(t *testing.T, r, k string, _ *hookScan) {
			enable(t, r, `{}`, "plugin")
			writeFile(t, r+"/proj/.claude/settings.json", `{"enabledPlugins":{"p@m":true}}`)
			writeFile(t, r+"/plugin/hooks/hooks.json", k)
		},
		"--settings value":  func(_ *testing.T, _, k string, h *hookScan) { h.Cmdline = []string{"claude", "--settings", k} },
		"--settings= value": func(_ *testing.T, _, k string, h *hookScan) { h.Cmdline = []string{"claude", "--settings=" + k} },
		"--settings file": func(t *testing.T, r, k string, h *hookScan) {
			writeFile(t, r+"/s.json", k)
			h.Cmdline = []string{"claude", "--settings", r + "/s.json"}
		},
		"--settings relative file": func(t *testing.T, r, k string, h *hookScan) {
			writeFile(t, r+"/harness/cwd/s.json", k)
			h.Cmdline = []string{"claude", "--resume", "--settings", "s.json"}
		},
		"--plugin-dir": func(t *testing.T, r, k string, h *hookScan) {
			writeFile(t, r+"/dev/hooks/hooks.json", k)
			h.Cmdline = []string{"claude", "--plugin-dir", r + "/dev"}
		},
		"--plugin-dir of plugins": func(t *testing.T, r, k string, h *hookScan) {
			writeFile(t, r+"/dev/one/hooks/hooks.json", k)
			h.Cmdline = []string{"claude", "--plugin-dir=" + r + "/dev"}
		},
	} {
		// The second hook only sees that Claude Code waits.
		for event, want := range map[string]bool{"Elicitation": true, "ElicitationResult": true, "Notification": false} {
			root := t.TempDir()
			h := newHookScan(root)
			hooks := strings.Replace(elicitationHooks, "Elicitation", event, 1)
			if event == "Notification" {
				hooks = `{"hooks":{"Notification":[{"matcher":"elicitation_dialog","hooks":[]},{"matcher":"elicitation_response","hooks":[]},{"matcher":"*","hooks":[]}]}}`
			}
			setup(t, root, hooks, &h)
			if h.found() != want {
				t.Errorf("%s, %s hook: found %v", name, event, !want)
			}
		}
	}
}

func TestHookScanDisabledPlugin(t *testing.T) {
	root := t.TempDir()
	enable(t, root, `{"p@m":false}`, "plugin")
	writeFile(t, root+"/plugin/hooks/hooks.json", elicitationHooks)
	if newHookScan(root).found() {
		t.Error("found the hook of a disabled plugin")
	}
}

func TestHookScanOwnPlugin(t *testing.T) {
	root := t.TempDir()
	tree, err := integrations.Render(integrations.ClaudeCode, "/usr/bin/falar", nil, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	plugin := ""
	for p, b := range tree {
		writeFile(t, filepath.Join(root, "tree", p), string(b))
		if strings.HasSuffix(p, "hooks/hooks.json") {
			plugin = strings.TrimSuffix(p, "hooks/hooks.json")
		}
	}
	enable(t, root, `{"p@m":true}`, filepath.Join("tree", plugin))
	if plugin == "" && tree["hooks/hooks.json"] == nil || newHookScan(root).found() {
		t.Error("falar's own plugin counts as found")
	}
}

func TestHookScanUnparsableFailsClosed(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, root string, h *hookScan){
		"project settings that are not JSON": func(t *testing.T, r string, _ *hookScan) { writeFile(t, r+"/proj/.claude/settings.json", `{"hooks":`) },
		"empty settings":                     func(t *testing.T, r string, _ *hookScan) { writeFile(t, r+"/config/settings.json", "") },
		"settings that are no object":        func(t *testing.T, r string, _ *hookScan) { writeFile(t, r+"/config/settings.json", "null") },
		"settings that cannot be read":       func(t *testing.T, r string, _ *hookScan) { writeFile(t, r+"/config/settings.json/x", "") },
		"server settings not JSON":           func(t *testing.T, r string, h *hookScan) { writeFile(t, h.Managed[0], "x") },
		"a policy helper": func(t *testing.T, r string, h *hookScan) {
			writeFile(t, h.Managed[0], `{"policyHelper":{"path":"/x"}}`)
		},
		"a drop-in directory": func(t *testing.T, r string, h *hookScan) {
			writeFile(t, h.ManagedOther[0]+"/10-empty.json", "{}")
		},
		"a device profile": func(t *testing.T, r string, h *hookScan) { writeFile(t, h.ManagedOther[1], "") },
		"enabledPlugins not a map": func(t *testing.T, r string, _ *hookScan) {
			writeFile(t, r+"/config/settings.json", `{"enabledPlugins":["p@m"]}`)
		},
		"no plugin list": func(t *testing.T, r string, _ *hookScan) {
			writeFile(t, r+"/config/settings.json", `{"enabledPlugins":{"p@m":true}}`)
		},
		"a plugin not in the list": func(t *testing.T, r string, _ *hookScan) { enable(t, r, `{"q@m":true}`, "plugin") },
		"a plugin that is gone":    func(t *testing.T, r string, _ *hookScan) { enable(t, r, `{"p@m":true}`, "plugin") },
		"plugin hooks not JSON": func(t *testing.T, r string, _ *hookScan) {
			enable(t, r, `{"p@m":true}`, "plugin")
			writeFile(t, r+"/plugin/hooks/hooks.json", "x")
		},
		"a manifest naming a missing file": func(t *testing.T, r string, _ *hookScan) {
			enable(t, r, `{"p@m":true}`, "plugin")
			writeFile(t, r+"/plugin/.claude-plugin/plugin.json", `{"hooks":"./gone.json"}`)
		},
		"--settings not JSON":     func(_ *testing.T, _ string, h *hookScan) { h.Cmdline = []string{"claude", "--settings", "{x"} },
		"--settings missing file": func(_ *testing.T, _ string, h *hookScan) { h.Cmdline = []string{"claude", "--settings", "gone.json"} },
		"--plugin-dir missing":    func(_ *testing.T, _ string, h *hookScan) { h.Cmdline = []string{"claude", "--plugin-dir", "gone"} },
		"--plugin-dir of a zip": func(t *testing.T, r string, h *hookScan) {
			writeFile(t, r+"/harness/cwd/p.zip", "PK")
			h.Cmdline = []string{"claude", "--plugin-dir", "p.zip"}
		},
		"--plugin-url": func(_ *testing.T, _ string, h *hookScan) {
			h.Cmdline = []string{"claude", "--plugin-url", "https://x.example/p.zip"}
		},
		"project settings no reads": func(t *testing.T, r string, _ *hookScan) { writeFile(t, r+"/harness/.claude", "a file") },
	} {
		root := t.TempDir()
		h := newHookScan(root)
		setup(t, root, &h)
		if !h.found() {
			t.Errorf("%s: not found", name)
		}
	}
}
