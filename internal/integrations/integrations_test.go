package integrations

import (
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

var goldenEnv = map[string]string{"XDG_DATA_HOME": "/home/u/.local/share", "XDG_CONFIG_HOME": "", "XDG_RUNTIME_DIR": "/run/user/1000"}

const goldenFalar = "/opt/fa lar/bin/falar"

// flatten writes a tree as one text, each file under a line naming it.
func flatten(tree map[string][]byte) string {
	var b strings.Builder
	for _, p := range slices.Sorted(maps.Keys(tree)) {
		fmt.Fprintf(&b, "== %s\n%s", p, tree[p])
	}
	return b.String()
}

func checkGolden(t *testing.T, h Harness) map[string][]byte {
	t.Helper()
	tree, err := Render(h, goldenFalar, goldenEnv, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", string(h)+".golden")
	got := flatten(tree)
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("rendered tree differs from %s:\n%s", golden, got)
	}
	return tree
}

var pluginVersion = regexp.MustCompile(`^1\.2\.3\+[0-9a-f]{12}$`)

// checkVersion checks the manifest's version and that it follows every
// change of the inputs.
func checkVersion(t *testing.T, h Harness, manifest string, tree map[string][]byte) {
	t.Helper()
	var m struct{ Name, Version string }
	if err := json.Unmarshal(tree[manifest], &m); err != nil || m.Name != "falar" || !pluginVersion.MatchString(m.Version) {
		t.Fatalf("manifest %s: %+v %v", manifest, m, err)
	}
	other, err := Render(h, "/usr/bin/falar", goldenEnv, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	var o struct{ Version string }
	if err := json.Unmarshal(other[manifest], &o); err != nil || o.Version == m.Version {
		t.Fatalf("version %q after a change of the binary path", o.Version)
	}
}

func TestRenderClaudeCode(t *testing.T) {
	tree := checkGolden(t, ClaudeCode)
	want := []string{".claude-plugin/marketplace.json", "falar/.claude-plugin/plugin.json", "falar/.mcp.json", "falar/hooks/hooks.json"}
	if got := slices.Sorted(maps.Keys(tree)); !slices.Equal(got, want) {
		t.Fatalf("files %v", got)
	}
	checkVersion(t, ClaudeCode, "falar/.claude-plugin/plugin.json", tree)
}

func TestRenderCodex(t *testing.T) {
	tree := checkGolden(t, Codex)
	want := []string{".agents/plugins/marketplace.json", "falar/.codex-plugin/plugin.json", "falar/.mcp.json", "falar/hooks/hooks.json"}
	if got := slices.Sorted(maps.Keys(tree)); !slices.Equal(got, want) {
		t.Fatalf("files %v", got)
	}
	checkVersion(t, Codex, "falar/.codex-plugin/plugin.json", tree)
}

func TestRenderWithoutEnv(t *testing.T) {
	tree, err := Render(Codex, goldenFalar, nil, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	var hooks struct {
		Hooks map[string][]struct {
			Hooks []struct{ Command string }
		}
	}
	if err := json.Unmarshal(tree["falar/hooks/hooks.json"], &hooks); err != nil {
		t.Fatal(err)
	}
	if got := hooks.Hooks["Stop"][0].Hooks[0].Command; got != `'/opt/fa lar/bin/falar' hook stop --harness codex` {
		t.Fatalf("command %q", got)
	}
	if strings.Contains(string(tree["falar/.mcp.json"]), "env") {
		t.Fatalf(".mcp.json sets an environment:\n%s", tree["falar/.mcp.json"])
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{"": "''", "a b": "'a b'", "it's": `'it'\''s'`, "$(x)`y`": "'$(x)`y`'"} {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

// A hook of falar's own would keep its dialogs from ever being used, or
// read them.
func TestPluginTreesHaveNoElicitationHooks(t *testing.T) {
	for _, h := range []Harness{ClaudeCode, Codex} {
		tree, err := Render(h, goldenFalar, goldenEnv, "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		for path, b := range tree {
			if strings.Contains(strings.ToLower(string(b)), "elicitation") {
				t.Errorf("%s: %s names an elicitation hook", h, path)
			}
		}
	}
}
