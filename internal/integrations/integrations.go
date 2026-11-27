// Package integrations renders the plugins that connect Claude Code and
// Codex to falar: a local marketplace per harness, holding one plugin that
// registers falar mcp and the falar hooks.
package integrations

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"text/template"

	"falar.dev/falar/protocol/api"
)

// Harness is a harness falar setup configures, named as falar hook
// --harness takes it.
type Harness string

const (
	ClaudeCode Harness = api.HarnessClaudeCode
	Codex      Harness = api.HarnessCodex
)

// EnvNames are the variables every command sets, in this order, so the
// harness reaches the directories falar setup resolved.
var EnvNames = []string{"XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"}

// Events are the falar hook events each harness's plugin runs.
var Events = map[Harness][]string{
	ClaudeCode: {"session-start", "user-prompt-submit", "post-tool-use", "stop", "stop-failure", "session-end"},
	Codex:      {"session-start", "user-prompt-submit", "post-tool-use", "stop", "interrupt", "session-end"},
}

//go:embed all:templates
var templates embed.FS

// Quote quotes s as one word for a POSIX shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Command is the shell command a hook of harness h runs for event. With
// env, it sets the EnvNames variables through /usr/bin/env first.
func Command(h Harness, falarPath string, env map[string]string, event string) string {
	var b strings.Builder
	if env != nil {
		b.WriteString("/usr/bin/env")
		for _, k := range EnvNames {
			fmt.Fprintf(&b, " %s=%s", k, Quote(env[k]))
		}
		b.WriteByte(' ')
	}
	fmt.Fprintf(&b, "%s hook %s --harness %s", Quote(falarPath), event, h)
	return b.String()
}

// Render returns the files of harness h's marketplace, by their paths
// below its directory. version is falar's version; the plugin's version
// adds a hash of the tree, so the harness sees every change as an update.
func Render(h Harness, falarPath string, env map[string]string, version string) (map[string][]byte, error) {
	tree, err := render(h, falarPath, env, version)
	if err != nil {
		return nil, err
	}
	return render(h, falarPath, env, version+"+"+Sum(tree)[:12])
}

// Sum is the SHA-256 of a tree, in hex.
func Sum(tree map[string][]byte) string {
	sum := sha256.New()
	for _, p := range slices.Sorted(maps.Keys(tree)) {
		_, _ = fmt.Fprintf(sum, "%s\x00%d\x00", p, len(tree[p]))
		sum.Write(tree[p])
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func render(h Harness, falarPath string, env map[string]string, version string) (map[string][]byte, error) {
	root := path.Join("templates", string(h))
	if _, ok := Events[h]; !ok {
		return nil, fmt.Errorf("integrations: unknown harness %q", h)
	}
	funcs := template.FuncMap{
		"json": marshal,
		"mcp":  func() (string, error) { return marshal(mcpServer(falarPath, env)) },
		"hook": func(event string) (string, error) { return marshal(Command(h, falarPath, env, event)) },
	}
	tree := map[string][]byte{}
	err := fs.WalkDir(templates, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		src, err := templates.ReadFile(p)
		if err != nil {
			return err
		}
		t, err := template.New(p).Funcs(funcs).Option("missingkey=error").Parse(string(src))
		if err != nil {
			return err
		}
		var b bytes.Buffer
		if err := t.Execute(&b, struct{ Version string }{version}); err != nil {
			return err
		}
		if !json.Valid(b.Bytes()) {
			return fmt.Errorf("integrations: %s does not render as JSON", p)
		}
		tree[strings.TrimPrefix(p, root+"/")] = b.Bytes()
		return nil
	})
	return tree, err
}

// mcpServer is the MCP server entry that runs falar mcp.
func mcpServer(falarPath string, env map[string]string) map[string]any {
	s := map[string]any{"command": falarPath, "args": []string{"mcp"}}
	if env != nil {
		vars := map[string]string{}
		for _, k := range EnvNames {
			vars[k] = env[k]
		}
		s["env"] = vars
	}
	return s
}

// MCPConfig is the MCP configuration, in the common mcpServers form, for
// clients falar setup does not configure itself.
func MCPConfig(falarPath string, env map[string]string) (string, error) {
	b, err := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"falar": mcpServer(falarPath, env)}}, "", "  ")
	return string(b), err
}

func marshal(v any) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}
