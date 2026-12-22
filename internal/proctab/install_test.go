package proctab

import "testing"

func TestInstallName(t *testing.T) {
	for path, want := range map[string]string{
		"/home/x/.local/share/claude/versions/2.1.353":           "claude",
		"/home/x/.local/share/claude/versions/2.1.353 (deleted)": "claude",
		"/opt/codex/versions/0.9":                                "codex",
		"/home/x/.nvm/versions/node/v22/bin/node":                "",
		"/home/x/claude/projects/versions/tool":                  "",
		"/home/x/claude/versions/2.1.353/bin/rg":                 "",
		"/home/x/my-claude/versions/tool":                        "",
		"/versions/tool":                                         "",
		"":                                                       "",
	} {
		if got := installName(path); got != want {
			t.Errorf("installName(%q) = %q, want %q", path, got, want)
		}
	}
}
