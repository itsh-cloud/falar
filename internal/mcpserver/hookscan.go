package mcpserver

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// hookScan looks for a hook that could read or answer a dialog in what
// Claude Code would load for this session. It is a heuristic, and takes
// what it cannot read or parse for a hook. The paths are absolute.
type hookScan struct {
	ConfigDir string
	// Dirs are the working directories of this process and of the harness;
	// settings are looked for in each and in the directories above it.
	Dirs []string
	// Managed are settings files of an administrator. ManagedOther are
	// sources this scan does not read, which count once they exist.
	Managed, ManagedOther []string
	// Cmdline is the harness's command line, and HarnessDir the directory
	// its relative paths start from.
	Cmdline    []string
	HarnessDir string
}

// errHook ends a scan: there is a hook, or something that may hide one.
var errHook = errors.New("a hook may answer the dialog")

func (h hookScan) found() bool { return h.scan() != nil }

func (h hookScan) scan() error {
	enabled := map[string]bool{}
	claudeDirs := []string{h.ConfigDir}
	for _, dir := range h.Dirs {
		for ; ; dir = filepath.Dir(dir) {
			claudeDirs = append(claudeDirs, filepath.Join(dir, ".claude"))
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	slices.Sort(claudeDirs)
	files := slices.Clone(h.Managed)
	for _, dir := range slices.Compact(claudeDirs) {
		files = append(files, filepath.Join(dir, "settings.json"), filepath.Join(dir, "settings.local.json"))
		// A skill directory can be a plugin that no settings name.
		if err := scanPlugins(filepath.Join(dir, "skills")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, f := range files {
		if err := scanSettingsFile(f, enabled); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, path := range h.ManagedOther {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return errHook
		}
	}
	if err := h.scanCmdline(enabled); err != nil {
		return err
	}
	return h.scanEnabled(enabled)
}

// scanCmdline scans what the harness was started with. A file it names
// has to be there.
func (h hookScan) scanCmdline(enabled map[string]bool) error {
	for i, arg := range h.Cmdline {
		name, value, joined := strings.Cut(arg, "=")
		if !joined && i+1 < len(h.Cmdline) {
			value = h.Cmdline[i+1]
		}
		path := value
		if !filepath.IsAbs(path) {
			path = filepath.Join(h.HarnessDir, path)
		}
		var err error
		switch name {
		case "--settings":
			if strings.HasPrefix(strings.TrimSpace(value), "{") {
				err = scanSettings([]byte(value), enabled)
			} else {
				err = scanSettingsFile(path, enabled)
			}
		case "--plugin-dir": // one plugin, or a directory of them
			if err = scanPlugin(path); err == nil {
				err = scanPlugins(path)
			}
		case "--plugin-url":
			err = errHook
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// scanEnabled scans the installed plugins the settings enable.
func (h hookScan) scanEnabled(enabled map[string]bool) error {
	if len(enabled) == 0 {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(h.ConfigDir, "plugins", "installed_plugins.json"))
	if err != nil {
		return err
	}
	var list struct {
		Plugins map[string][]struct {
			InstallPath string `json:"installPath"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	for name := range enabled {
		if len(list.Plugins[name]) == 0 {
			return errHook
		}
		for _, in := range list.Plugins[name] {
			if !filepath.IsAbs(in.InstallPath) {
				return errHook
			}
			if _, err := os.Stat(in.InstallPath); err != nil {
				return err
			}
			if err := scanPlugin(in.InstallPath); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanSettingsFile(path string, enabled map[string]bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return scanSettings(b, enabled)
}

// scanSettings scans one settings object and adds the plugins it enables.
// A policyHelper is a program that prints further settings.
func scanSettings(b []byte, enabled map[string]bool) error {
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if _, helper := s["policyHelper"]; s == nil || helper || namesElicitation(s) {
		return errHook
	}
	plugins, isObject := s["enabledPlugins"].(map[string]any)
	if s["enabledPlugins"] != nil && !isObject {
		return errHook
	}
	for name, on := range plugins {
		if on != false {
			enabled[name] = true
		}
	}
	return nil
}

// scanPlugins scans each directory in dir as a plugin.
func scanPlugins(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			if err := scanPlugin(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// scanPlugin scans the hooks of the plugin in dir: its hooks file, and
// what its manifest gives as hooks, which are objects or paths of files.
func scanPlugin(dir string) error {
	if _, err := scanHooks(filepath.Join(dir, "hooks", "hooks.json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	manifest, err := scanHooks(filepath.Join(dir, ".claude-plugin", "plugin.json"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	m, _ := manifest.(map[string]any)
	paths, isList := m["hooks"].([]any)
	if !isList {
		paths = []any{m["hooks"]}
	}
	for _, p := range paths {
		if p, isPath := p.(string); isPath {
			if _, err := scanHooks(filepath.Join(dir, p)); err != nil {
				return errHook
			}
		}
	}
	return nil
}

// scanHooks reads the JSON file at path, which names no hook for a dialog.
func scanHooks(path string) (any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if namesElicitation(v) {
		return nil, errHook
	}
	return v, nil
}

// namesElicitation reports whether an object anywhere in v has a member
// named for the events that see a dialog or its answer. A Notification
// hook sees neither.
func namesElicitation(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, m := range v {
			if k == "Elicitation" || k == "ElicitationResult" || namesElicitation(m) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, namesElicitation)
	}
	return false
}
