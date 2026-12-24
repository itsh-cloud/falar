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

// scanTree is a file system for one scan, all of it below root.
type scanTree struct {
	t    *testing.T
	root string
	h    hookScan
}

func newScanTree(t *testing.T) *scanTree {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(p string) string { return filepath.Join(root, p) }
	return &scanTree{t: t, root: root, h: hookScan{Home: at("home"), ConfigDir: at("config"), Dirs: []string{at("proj/mcp"), at("harness/cwd")},
		Managed: []string{at("etc/managed-settings.json")}, ManagedDir: at("etc"), ManagedOther: []string{at("etc/managed-settings.d"), at("etc/x.plist")},
		Cmdline: []string{"claude"}, HarnessDir: at("harness/cwd"), MaxEntries: 1000, MaxBytes: 1 << 20}}
}

func (s *scanTree) write(path, content string) {
	s.t.Helper()
	writeFile(s.t, filepath.Join(s.root, path), content)
}

func (s *scanTree) link(target, path string) {
	s.t.Helper()
	path = filepath.Join(s.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		s.t.Fatal(err)
	}
}

func (s *scanTree) args(args ...string) { s.h.Cmdline = append([]string{"claude"}, args...) }

// plugin installs the plugin p@m, whose files are in plugin and whose
// marketplace entry has the members entry.
func (s *scanTree) plugin(enabled, entry string) {
	s.t.Helper()
	s.market(enabled, entry)
	s.write("config/plugins/installed_plugins.json", fmt.Sprintf(`{"version":2,"plugins":{"p@m":[{"installPath":%q}]}}`, filepath.Join(s.root, "plugin")))
	s.write("plugin/README.md", "a plugin")
}

// market is plugin without the installation.
func (s *scanTree) market(enabled, entry string) {
	s.t.Helper()
	s.write("config/settings.json", `{"enabledPlugins":`+enabled+`}`)
	s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"m":{"installLocation":%q}}`, filepath.Join(s.root, "market")))
	s.write("market/.claude-plugin/marketplace.json", `{"name":"m","plugins":[{"name":"q"},{"name":"p"`+entry+`}]}`)
}

const (
	on = `{"p@m":true}`
	// inMarket is the member of an entry whose plugin is in market/p.
	inMarket = `,"source":"./p"`
)

// hookPlaces are the places a hook can live in. Each gets the hook as a
// settings object, as the bare events of one, and as a markdown file.
var hookPlaces = map[string]func(s *scanTree, settings, events, markdown string){
	"user settings":        func(s *scanTree, k, _, _ string) { s.write("config/settings.json", k) },
	"user local settings":  func(s *scanTree, k, _, _ string) { s.write("config/settings.local.json", k) },
	"own directory":        func(s *scanTree, k, _, _ string) { s.write("proj/mcp/.claude/settings.json", k) },
	"own directory, local": func(s *scanTree, k, _, _ string) { s.write("proj/mcp/.claude/settings.local.json", k) },
	"harness directory":    func(s *scanTree, k, _, _ string) { s.write("harness/cwd/.claude/settings.json", k) },
	"above own directory":  func(s *scanTree, k, _, _ string) { s.write("proj/.claude/settings.local.json", k) },
	"above the harness's":  func(s *scanTree, k, _, _ string) { s.write("harness/.claude/settings.json", k) },
	"managed settings":     func(s *scanTree, k, _, _ string) { s.write("etc/managed-settings.json", k) },
	"linked settings": func(s *scanTree, k, _, _ string) {
		s.write("dotfiles/s.json", k)
		s.link(s.root+"/dotfiles/s.json", "config/settings.json")
	},

	"user skill":     func(s *scanTree, _, _, md string) { s.write("config/skills/x/SKILL.md", md) },
	"project skill":  func(s *scanTree, _, _, md string) { s.write("proj/.claude/skills/x/SKILL.md", md) },
	"managed skill":  func(s *scanTree, _, _, md string) { s.write("etc/.claude/skills/x/SKILL.md", md) },
	"synced skill":   func(s *scanTree, _, _, md string) { s.write("config/skills/synced/account/x/SKILL.md", md) },
	"user command":   func(s *scanTree, _, _, md string) { s.write("config/commands/x.md", md) },
	"nested command": func(s *scanTree, _, _, md string) { s.write("proj/.claude/commands/a/b/x.md", md) },
	"user agent":     func(s *scanTree, _, _, md string) { s.write("config/agents/review/x.md", md) },
	"project agent":  func(s *scanTree, _, _, md string) { s.write("harness/cwd/.claude/agents/x.md", md) },
	"managed agent":  func(s *scanTree, _, _, md string) { s.write("etc/.claude/agents/x.md", md) },
	"agent on the command line": func(s *scanTree, k, _, _ string) {
		s.args("--agents", `{"x":{"description":"d","prompt":"p",`+strings.TrimPrefix(k, "{")+`}`)
	},
	"skill linked in its directory": func(s *scanTree, _, _, md string) {
		s.write("config/skills/x/SKILL.md##host", md)
		s.link("SKILL.md##host", "config/skills/x/SKILL.md")
	},
	"skill linked from outside": func(s *scanTree, _, _, md string) {
		s.write("dotfiles/x/SKILL.md", md)
		s.link(s.root+"/dotfiles/x", "config/skills/x")
	},
	"skills directory linked from outside": func(s *scanTree, _, _, md string) {
		s.write("dotfiles/x/SKILL.md", md)
		s.link(s.root+"/dotfiles", "config/skills")
	},
	"command linked from outside": func(s *scanTree, _, _, md string) {
		s.write("dotfiles/x.md", md)
		s.link(s.root+"/dotfiles/x.md", "config/commands/x.md")
	},
	"agents linked from outside": func(s *scanTree, _, _, md string) {
		s.write("dotfiles/a/x.md", md)
		s.link(s.root+"/dotfiles/a", "config/agents/a")
	},
	"agents beside a loop of links": func(s *scanTree, _, _, md string) {
		s.link(s.root+"/config/agents", "config/agents/a/again")
		s.write("config/agents/b/x.md", md)
	},
	"marketplace entry of a plugin seen before": func(s *scanTree, _, ev, _ string) {
		s.plugin(on, `,"hooks":`+ev)
		s.args("--plugin-dir", s.root+"/plugin")
	},
	"skill directory plugin": func(s *scanTree, k, _, _ string) {
		s.write("config/skills/x/.claude-plugin/plugin.json", `{"name":"x"}`)
		s.write("config/skills/x/hooks/hooks.json", k)
	},

	"--add-dir skill": func(s *scanTree, _, _, md string) {
		s.write("more/.claude/skills/x/SKILL.md", md)
		s.args("--add-dir", s.root+"/more")
	},
	"--add-dir, a later value": func(s *scanTree, _, _, md string) {
		s.write("harness/more/.claude/agents/x.md", md)
		s.write("other/x", "")
		s.args("--add-dir", s.root+"/other", "../more", "--resume")
	},
	"--add-dir in the home directory": func(s *scanTree, _, _, md string) {
		s.write("home/more/.claude/agents/x.md", md)
		s.args("--add-dir=~/more")
	},
	"--add-dir= command": func(s *scanTree, _, _, md string) {
		s.write("more/.claude/commands/x.md", md)
		s.args("--add-dir=" + s.root + "/more")
	},
	"plugin an --add-dir enables": func(s *scanTree, k, _, _ string) {
		s.plugin(`{}`, "")
		s.write("more/.claude/settings.json", `{"enabledPlugins":`+on+`}`)
		s.write("plugin/hooks/hooks.json", k)
		s.args("--add-dir", s.root+"/more")
	},
	"additionalDirectories": func(s *scanTree, _, _, md string) {
		s.write("more/.claude/skills/x/SKILL.md", md)
		s.write("proj/.claude/settings.local.json", fmt.Sprintf(`{"permissions":{"additionalDirectories":[%q]}}`, s.root+"/more"))
	},
	"additionalDirectories, through a missing one": func(s *scanTree, k, _, _ string) {
		s.write("more/.claude/settings.json", k)
		s.write("config/settings.json", fmt.Sprintf(`{"permissions":{"additionalDirectories":[%q]}}`, s.root+"/gone/../more"))
	},
	"additionalDirectories, relative": func(s *scanTree, _, _, md string) {
		s.write("more/.claude/skills/x/SKILL.md", md)
		s.write("proj/.claude/settings.local.json", `{"permissions":{"additionalDirectories":["../more"]}}`)
	},
	"additionalDirectories in the home directory": func(s *scanTree, _, _, md string) {
		s.write("home/more/.claude/agents/x.md", md)
		s.write("config/settings.json", `{"permissions":{"additionalDirectories":["~/more"]}}`)
	},
	"main checkout of a worktree": func(s *scanTree, _, _, md string) {
		s.write("proj/.git", "gitdir: "+s.root+"/main/.git/worktrees/w\n")
		s.write("main/.git/worktrees/w/commondir", "../..\n")
		s.write("main/.claude/skills/x/SKILL.md", md)
	},

	"plugin hooks file": func(s *scanTree, k, _, _ string) { s.plugin(on, ""); s.write("plugin/hooks/hooks.json", k) },
	"plugin of versions": func(s *scanTree, k, _, _ string) {
		s.plugin(`{"p@m":["1.0.0"]}`, "")
		s.write("plugin/hooks/hooks.json", k)
	},
	"plugin no settings name": func(s *scanTree, k, _, _ string) { s.plugin(`{}`, ""); s.write("plugin/hooks/hooks.json", k) },
	"plugin one of two settings enables": func(s *scanTree, k, _, _ string) {
		s.plugin(`{"p@m":false}`, "")
		s.write("proj/.claude/settings.json", `{"enabledPlugins":`+on+`}`)
		s.write("plugin/hooks/hooks.json", k)
	},
	"plugin manifest": func(s *scanTree, _, ev, _ string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"name":"p","hooks":`+ev+`}`)
	},
	"file a manifest names": func(s *scanTree, k, _, _ string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"name":"p","hooks":"./more.json"}`)
		s.write("plugin/more.json", k)
	},
	"files and events a manifest names": func(s *scanTree, _, ev, _ string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"name":"p","hooks":["./a.json",`+ev+`]}`)
		s.write("plugin/a.json", `{"hooks":{}}`)
	},
	"plugin skill":   func(s *scanTree, _, _, md string) { s.plugin(on, ""); s.write("plugin/skills/x/SKILL.md", md) },
	"plugin command": func(s *scanTree, _, _, md string) { s.plugin(on, ""); s.write("plugin/commands/a/x.md", md) },
	"skills a manifest names": func(s *scanTree, _, _, md string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"skills":["./extra/"]}`)
		s.write("plugin/extra/x/SKILL.md", md)
	},
	"skill a manifest names": func(s *scanTree, _, _, md string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"skills":"./extra"}`)
		s.write("plugin/extra/SKILL.md", md)
	},
	"command a manifest names": func(s *scanTree, _, _, md string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"commands":"./x.md"}`)
		s.write("plugin/x.md", md)
	},
	"command source a manifest maps": func(s *scanTree, _, _, md string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", `{"commands":{"x":{"source":"./x.md"}}}`)
		s.write("plugin/x.md", md)
	},
	"command text a manifest maps": func(s *scanTree, _, _, md string) {
		s.plugin(on, "")
		s.write("plugin/.claude-plugin/plugin.json", fmt.Sprintf(`{"commands":{"x":{"content":%q}}}`, md))
	},
	"marketplace entry": func(s *scanTree, _, ev, _ string) { s.plugin(on, `,"hooks":`+ev) },
	"skills a marketplace entry names": func(s *scanTree, _, _, md string) {
		s.plugin(on, `,"skills":["./extra"]`)
		s.write("plugin/extra/x/SKILL.md", md)
	},
	"marketplace that is a file": func(s *scanTree, _, ev, _ string) {
		s.plugin(on, "")
		s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"m":{"installLocation":%q}}`, s.root+"/m.json"))
		s.write("m.json", `{"plugins":[{"name":"p","hooks":`+ev+`}]}`)
	},
	"marketplace on claude.ai": func(s *scanTree, _, ev, _ string) {
		s.plugin(on, `,"hooks":`+ev)
		if err := os.Rename(s.root+"/config/plugins/known_marketplaces.json", s.root+"/config/plugins/known_marketplaces_claudeai.json"); err != nil {
			s.t.Fatal(err)
		}
	},
	"plugin run from its marketplace": func(s *scanTree, k, _, _ string) {
		s.market(on, inMarket)
		s.write("market/p/hooks/hooks.json", k)
	},
	"plugin run from its marketplace, whose path is a file": func(s *scanTree, k, _, _ string) {
		s.market(`{}`, inMarket)
		s.write("proj/.claude/settings.json", `{"enabledPlugins":`+on+`}`)
		s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"m":{"installLocation":%q}}`, s.root+"/market/.claude-plugin/marketplace.json"))
		s.write("market/p/hooks/hooks.json", k)
	},
	"plugin run from the pluginRoot": func(s *scanTree, k, _, _ string) {
		s.market(on, "")
		s.write("market/.claude-plugin/marketplace.json", `{"metadata":{"pluginRoot":"./plugins"},"plugins":[{"name":"p","source":"p"}]}`)
		s.write("market/plugins/p/hooks/hooks.json", k)
	},
	"plugin that is its marketplace": func(s *scanTree, _, _, md string) {
		s.market(on, `,"source":"./"`)
		s.write("market/skills/x/SKILL.md", md)
	},
	"entry of a plugin run from its marketplace": func(s *scanTree, _, ev, _ string) {
		s.market(on, inMarket+`,"hooks":`+ev)
		s.write("market/p/README.md", "")
	},
	"installed plugin changed in its marketplace": func(s *scanTree, k, _, _ string) {
		s.plugin(on, inMarket)
		s.write("market/p/hooks/hooks.json", k)
	},
	"installed plugin no settings name, in its marketplace": func(s *scanTree, k, _, _ string) {
		s.plugin(`{}`, inMarket)
		s.write("market/p/hooks/hooks.json", k)
	},
	"mod of a session": func(s *scanTree, k, _, _ string) {
		s.write("config/dev-mods/3f2a9c1e-5b7d-4e8a-9c21-6d0f4b8a7e13/branch/.claude-plugin/plugin.json", `{"name":"branch"}`)
		s.write("config/dev-mods/3f2a9c1e-5b7d-4e8a-9c21-6d0f4b8a7e13/branch/hooks/hooks.json", k)
	},
	"mod of another session": func(s *scanTree, _, _, md string) {
		s.write("config/dev-mods/a/x/README.md", "")
		s.write("config/dev-mods/b/y/skills/z/SKILL.md", md)
	},
	"synced plugin": func(s *scanTree, k, _, _ string) {
		s.write("home/.claude/plugins/synced/account/x/hooks/hooks.json", k)
	},

	"--settings value":  func(s *scanTree, k, _, _ string) { s.args("--settings", k) },
	"--settings= value": func(s *scanTree, k, _, _ string) { s.args("--settings=" + k) },
	"--settings file":   func(s *scanTree, k, _, _ string) { s.write("s.json", k); s.args("--settings", s.root+"/s.json") },
	"--settings relative file": func(s *scanTree, k, _, _ string) {
		s.write("harness/cwd/s.json", k)
		s.args("--resume", "--settings", "s.json")
	},
	"--plugin-dir": func(s *scanTree, k, _, _ string) {
		s.write("dev/hooks/hooks.json", k)
		s.args("--plugin-dir", s.root+"/dev")
	},
	"--plugin-dir of plugins": func(s *scanTree, k, _, _ string) {
		s.write("dev/one/hooks/hooks.json", k)
		s.args("--plugin-dir=" + s.root + "/dev")
	},
}

func TestHookScanLocations(t *testing.T) {
	if newScanTree(t).h.found() {
		t.Fatal("found a hook without any files")
	}
	for name, place := range hookPlaces {
		// A Notification hook only learns that Claude Code waits.
		for event, want := range map[string]bool{"Elicitation": true, "ElicitationResult": true, "Notification": false} {
			s := newScanTree(t)
			events := `{"` + event + `":[{"matcher":"elicitation_dialog","hooks":[{"type":"command","command":"x"}]},{"matcher":"elicitation_response","hooks":[]},{"matcher":"*","hooks":[]}]}`
			place(s, `{"hooks":`+events+`}`, events,
				"---\nname: x\nhooks:\n  "+event+":\n    - hooks:\n        - type: command\n          command: x\n---\n\nAbout Elicitation.\n")
			if s.h.found() != want {
				t.Errorf("%s, %s hook: found %v", name, event, !want)
			}
		}
	}
}

func TestHookScanNotLoaded(t *testing.T) {
	for name, setup := range map[string]func(s *scanTree){
		"additionalDirectories that do not exist": func(s *scanTree) {
			s.write("config/settings.json", fmt.Sprintf(`{"permissions":{"additionalDirectories":[%q,"~/gone"]}}`, s.root+"/gone"))
		},
		"a disabled plugin": func(s *scanTree) { s.plugin(`{"p@m":false}`, ""); s.write("plugin/hooks/hooks.json", elicitationHooks) },
		// Claude Code ignores hooks in the agents of a plugin.
		"a plugin's agent": func(s *scanTree) {
			s.plugin(on, "")
			s.write("plugin/agents/x.md", "---\nname: x\nhooks:\n  Elicitation: []\n---\n")
		},
		"another plugin of the marketplace": func(s *scanTree) {
			s.plugin(on, "")
			s.write("market/.claude-plugin/marketplace.json", `{"plugins":[{"name":"p"},{"name":"q","hooks":{"Elicitation":[]}}]}`)
		},
		"a plugin that was never downloaded and is not enabled": func(s *scanTree) {
			s.plugin(`{}`, "")
			if err := os.RemoveAll(s.root + "/plugin"); err != nil {
				s.t.Fatal(err)
			}
		},
		"built-in and synced plugins that are enabled": func(s *scanTree) {
			s.write("config/settings.json", `{"enabledPlugins":{"a@builtin":true,"b@synced":true}}`)
		},
		"an enabled plugin that is not installed": func(s *scanTree) { s.plugin(`{"q@m":true}`, "") },
		"an enabled plugin and no plugin list":    func(s *scanTree) { s.write("config/settings.json", `{"enabledPlugins":{"p@m":true}}`) },
		"an enabled plugin from elsewhere that is not installed": func(s *scanTree) {
			s.market(on, `,"source":{"source":"github","repo":"o/r"}`)
			s.write("market/p/hooks/hooks.json", elicitationHooks)
		},
		"a disabled plugin of a marketplace": func(s *scanTree) {
			s.market(`{"p@m":false}`, inMarket)
			s.write("market/p/hooks/hooks.json", elicitationHooks)
		},
		"an empty mods folder": func(s *scanTree) { s.write("config/dev-mods/a/x/README.md", "") },
		"escapes and folds in a description": func(s *scanTree) {
			s.write("config/skills/x/SKILL.md", "---\ndescription: \"Ships \\u2014 with\\\n  \\ care \\xE9\\U0001F600\"\n---\n")
		},
		"links that lead nowhere": func(s *scanTree) {
			s.link(s.root+"/gone", "config/skills/x")
			s.link(s.root+"/gone.md", "config/commands/x.md")
			s.link("SKILL.md", "config/skills/y/SKILL.md")
			s.link("a", "config/agents/a")
		},
		"loops of links": func(s *scanTree) {
			s.link(s.root+"/config/agents", "config/agents/again")
			s.link(s.root+"/config/skills", "config/skills/synced/synced")
			s.write("config/skills/x/.claude-plugin/plugin.json", "{}")
			s.link(s.root+"/config/skills/x", "config/skills/x/skills/x")
		},
		"a file beside a skill": func(s *scanTree) { s.write("config/skills/x/hooks/hooks.json", elicitationHooks) },
		"other options": func(s *scanTree) {
			s.args("--resume", "x", "--model", "opus", "--mcp-config", elicitationHooks, "Elicitation")
		},
		"a submodule": func(s *scanTree) {
			s.write("proj/.git", "gitdir: ../sup/.git/modules/proj\n")
			s.write("sup/.git/modules/proj/HEAD", "ref: x")
		},
	} {
		s := newScanTree(t)
		setup(s)
		if s.h.found() {
			t.Errorf("%s: found", name)
		}
	}
}

func TestHookScanOwnPlugin(t *testing.T) {
	s := newScanTree(t)
	tree, err := integrations.Render(integrations.ClaudeCode, "/usr/bin/falar", nil, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	dir := ""
	for p, b := range tree {
		s.write("market/"+p, string(b))
		if strings.HasSuffix(p, "hooks/hooks.json") {
			dir = strings.TrimSuffix(p, "hooks/hooks.json")
		}
	}
	s.write("config/settings.json", `{"enabledPlugins":{"falar@falar":true}}`)
	s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"falar":{"installLocation":%q}}`, s.root+"/market"))
	if s.h.found() {
		t.Error("falar's own plugin, run from its marketplace, counts as found")
	}
	s.write("config/plugins/installed_plugins.json", fmt.Sprintf(`{"plugins":{"falar@falar":[{"installPath":%q}]}}`, filepath.Join(s.root, "market", dir)))
	if s.h.found() {
		t.Error("falar's own plugin counts as found")
	}
}

func TestHookScanUnparsableFailsClosed(t *testing.T) {
	const plain = "---\nname: x\n---\n"
	for name, setup := range map[string]func(s *scanTree){
		"project settings that are not JSON": func(s *scanTree) { s.write("proj/.claude/settings.json", `{"hooks":`) },
		"empty settings":                     func(s *scanTree) { s.write("config/settings.json", "") },
		"settings that are no object":        func(s *scanTree) { s.write("config/settings.json", "null") },
		"settings that cannot be read":       func(s *scanTree) { s.write("config/settings.json/x", "") },
		"managed settings not JSON":          func(s *scanTree) { s.write("etc/managed-settings.json", "x") },
		"a policy helper":                    func(s *scanTree) { s.write("etc/managed-settings.json", `{"policyHelper":{"path":"/x"}}`) },
		"a drop-in directory":                func(s *scanTree) { s.write("etc/managed-settings.d/10-empty.json", "{}") },
		"a device profile":                   func(s *scanTree) { s.write("etc/x.plist", "") },
		"a .claude that is a file":           func(s *scanTree) { s.write("harness/.claude", "x") },
		"enabledPlugins not a map":           func(s *scanTree) { s.write("config/settings.json", `{"enabledPlugins":["p@m"]}`) },
		"permissions not a map":              func(s *scanTree) { s.write("config/settings.json", `{"permissions":1}`) },
		"additionalDirectories not a list":   func(s *scanTree) { s.write("config/settings.json", `{"permissions":{"additionalDirectories":"/x"}}`) },
		"additionalDirectories of numbers":   func(s *scanTree) { s.write("config/settings.json", `{"permissions":{"additionalDirectories":[1]}}`) },
		"a plugin list that is not JSON":     func(s *scanTree) { s.plugin(on, ""); s.write("config/plugins/installed_plugins.json", "x") },
		"a plugin that is gone": func(s *scanTree) {
			s.plugin(on, "")
			if err := os.RemoveAll(s.root + "/plugin"); err != nil {
				s.t.Fatal(err)
			}
		},
		"no marketplaces":                func(s *scanTree) { s.plugin(on, ""); s.write("config/plugins/known_marketplaces.json", "{}") },
		"a marketplace that is not JSON": func(s *scanTree) { s.plugin(on, ""); s.write("market/.claude-plugin/marketplace.json", "x") },
		"a marketplace without the plugin": func(s *scanTree) {
			s.plugin(on, "")
			s.write("market/.claude-plugin/marketplace.json", `{"plugins":[]}`)
		},
		"an entry with an unknown hooks form":          func(s *scanTree) { s.plugin(on, `,"hooks":7`) },
		"a plugin with code named inline":              func(s *scanTree) { s.plugin(on, `,"hooks":{"modules":["./register.js"]}`) },
		"a mod with code":                              func(s *scanTree) { s.write("config/dev-mods/a/x/hooks/hooks.json", `{"modules":["./register.js"]}`) },
		"a marketplace without the plugin's directory": func(s *scanTree) { s.plugin(on, `,"source":"./gone"`) },
		"a plugin outside its marketplace":             func(s *scanTree) { s.plugin(on, `,"source":"../plugin"`) },
		"two entries of one plugin": func(s *scanTree) {
			s.plugin(on, "")
			s.write("market/.claude-plugin/marketplace.json", `{"plugins":[{"name":"p"},{"name":"p"}]}`)
		},
		"--add-dir missing":              func(s *scanTree) { s.args("--add-dir", "gone") },
		"--add-dir missing, absolute":    func(s *scanTree) { s.args("--add-dir", s.root+"/gone") },
		"--add-dir, a later one missing": func(s *scanTree) { s.write("more/x", ""); s.args("--add-dir", s.root+"/more", "gone") },
		"additionalDirectories missing, relative": func(s *scanTree) {
			s.write("config/settings.json", `{"permissions":{"additionalDirectories":["gone"]}}`)
		},
		"additionalDirectories naming a file": func(s *scanTree) {
			s.write("more", "")
			s.write("config/settings.json", fmt.Sprintf(`{"permissions":{"additionalDirectories":[%q]}}`, s.root+"/more"))
		},
		"plugin hooks not JSON": func(s *scanTree) { s.plugin(on, ""); s.write("plugin/hooks/hooks.json", "x") },
		"a plugin with code of its own": func(s *scanTree) {
			s.plugin(on, "")
			s.write("plugin/hooks/hooks.json", `{"modules":["./register.js"]}`)
		},
		"a manifest naming a missing file": func(s *scanTree) {
			s.plugin(on, "")
			s.write("plugin/.claude-plugin/plugin.json", `{"hooks":"./gone.json"}`)
		},
		"a manifest naming a file outside": func(s *scanTree) {
			s.plugin(on, "")
			s.write("more.json", "{}")
			s.write("plugin/.claude-plugin/plugin.json", `{"hooks":"../more.json"}`)
		},
		"a name written with escapes": func(s *scanTree) {
			s.write("config/skills/x/SKILL.md", "---\nhooks:\n  \"\\x45licitation\": []\n---\n")
		},
		"a name written with long escapes": func(s *scanTree) {
			s.write("config/skills/x/SKILL.md", "---\nhooks:\n  \"Elicit\\u0061tion\": []\n  \"\\U00000045licitation\": []\n---\n")
		},
		"a name on two lines, with a lone \\r": func(s *scanTree) {
			s.write("config/skills/x/SKILL.md", "---\nhooks:\n  \"Elici\\\r\n\n  tation\": []\n  \"Elici\\\rtation\": []\n---\n")
		},
		"a name on two lines": func(s *scanTree) {
			s.write("config/skills/x/SKILL.md", "---\nhooks:\n  \"Elici\\\n    tation\": []\n---\n")
		},
		"frontmatter that never ends": func(s *scanTree) { s.write("config/agents/x.md", "---\nname: x\nhooks:\n  Elicitation: []\n") },
		"frontmatter with \\r\\n": func(s *scanTree) {
			s.write("config/agents/x.md", "\ufeff---\r\nhooks:\r\n  Elicitation: []\r\n---\r\n")
		},
		"--settings not JSON":         func(s *scanTree) { s.args("--settings", "{x") },
		"--settings missing file":     func(s *scanTree) { s.args("--settings", "gone.json") },
		"--agents not JSON":           func(s *scanTree) { s.args("--agents", "./agents.json") },
		"--plugin-dir missing":        func(s *scanTree) { s.args("--plugin-dir", "gone") },
		"--plugin-dir of a zip":       func(s *scanTree) { s.write("harness/cwd/p.zip", "PK"); s.args("--plugin-dir", "p.zip") },
		"--plugin-url":                func(s *scanTree) { s.args("--plugin-url", "https://x.example/p.zip") },
		"a .git file that is no link": func(s *scanTree) { s.write("proj/.git", "x") },
		"a file that is too large": func(s *scanTree) {
			s.h.MaxBytes = 1 << 30
			s.write("config/commands/x.md", strings.Repeat("x", maxScanFile+1))
		},
		"more files than the bound": func(s *scanTree) {
			s.h.MaxEntries = 5
			s.write("config/commands/a.md", plain)
			s.write("config/commands/b.md", plain)
			s.write("config/commands/c.md", plain)
		},
		"more entries than the bound": func(s *scanTree) {
			s.h.MaxEntries = 5
			for i := range 6 {
				s.write(fmt.Sprintf("config/agents/%d.txt", i), "")
			}
		},
		"more bytes than the bound": func(s *scanTree) { s.h.MaxBytes = 100; s.write("config/commands/x.md", strings.Repeat("x", 101)) },
	} {
		s := newScanTree(t)
		setup(s)
		if !s.h.found() {
			t.Errorf("%s: not found", name)
		}
	}
}

// TestHookScanUnreadMarketplace: a plugin that could run from its
// marketplace counts as a hook when that is there and cannot be read. One
// that is gone has nothing to load.
func TestHookScanUnreadMarketplace(t *testing.T) {
	for name, setup := range map[string]func(s *scanTree){
		// Claude Code skips only the entry it cannot use.
		"one entry that is no object": func(s *scanTree) {
			s.write("market/.claude-plugin/marketplace.json", `{"name":"m","plugins":["x",{"name":"p","source":"./p"}]}`)
		},
		"a marketplace file over the size limit": func(s *scanTree) {
			s.h.MaxBytes = maxScanBytes
			s.write("market/.claude-plugin/marketplace.json", fmt.Sprintf(`{"name":"m","description":%q,"plugins":[{"name":"p","source":"./p"}]}`, strings.Repeat("a", maxScanFile)))
		},
		"a marketplace file at a path of its own": func(s *scanTree) {
			s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"m":{"source":{"source":"github","repo":"o/r","path":"catalog/marketplace.json"},"installLocation":%q}}`, filepath.Join(s.root, "market")))
			s.write("market/catalog/marketplace.json", `{"name":"m","plugins":[{"name":"p","source":"./p"}]}`)
		},
		"a marketplace at no location": func(s *scanTree) {
			s.write("config/plugins/known_marketplaces.json", `{"m":{"source":{"source":"directory","path":"market"}}}`)
		},
		"a plugin listed without an installation": func(s *scanTree) {
			s.write("market/.claude-plugin/marketplace.json", "{")
			s.write("config/plugins/installed_plugins.json", `{"version":2,"plugins":{"p@m":[]}}`)
		},
		"a plugin no settings name, whose copy is gone": func(s *scanTree) {
			s.write("market/.claude-plugin/marketplace.json", "{")
			s.write("config/settings.json", "{}")
			s.write("config/plugins/installed_plugins.json", fmt.Sprintf(`{"version":2,"plugins":{"p@m":[{"installPath":%q}]}}`, filepath.Join(s.root, "gone")))
		},
	} {
		s := newScanTree(t)
		s.write("config/settings.json", `{"enabledPlugins":`+on+`}`)
		s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"m":{"source":{"source":"directory","path":%[1]q},"installLocation":%[1]q}}`, filepath.Join(s.root, "market")))
		s.write("market/p/hooks/hooks.json", elicitationHooks)
		setup(s)
		if !s.h.found() {
			t.Errorf("%s: not found", name)
		}
	}
	s := newScanTree(t)
	s.write("config/settings.json", `{"enabledPlugins":`+on+`}`)
	s.write("config/plugins/known_marketplaces.json", fmt.Sprintf(`{"m":{"installLocation":%q}}`, filepath.Join(s.root, "gone")))
	if s.h.found() {
		t.Error("a marketplace that is gone counts as a hook")
	}
}

func TestHookScanWithinTheBound(t *testing.T) {
	s := newScanTree(t)
	s.h.MaxEntries, s.h.MaxBytes = 6, 100
	for _, f := range []string{"a", "b", "c"} {
		s.write("config/commands/"+f+".md", strings.Repeat("x", 30))
	}
	if s.h.found() {
		t.Error("a scan within its bound counts as found")
	}
}
