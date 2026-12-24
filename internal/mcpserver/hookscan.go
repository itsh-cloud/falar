package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// hookScan looks for a hook that could read or answer a dialog in what
// Claude Code would load for this session. It takes for a hook whatever it
// cannot read or parse, does not know, or has no budget left for. The paths
// are absolute.
type hookScan struct {
	Home, ConfigDir string
	// Dirs are the working directories of this process and of the harness.
	// Each counts with the directories above it.
	Dirs []string
	// Managed are settings files of an administrator, and ManagedDir the
	// directory of their skills and agents. ManagedOther are sources this
	// scan does not read, which count once they exist.
	Managed      []string
	ManagedDir   string
	ManagedOther []string
	// Cmdline is the harness's command line, and HarnessDir the directory
	// its relative paths start from.
	Cmdline    []string
	HarnessDir string
	// MaxEntries and MaxBytes bound the scan: the files read and directory
	// entries seen, and the size of the files together.
	MaxEntries int
	MaxBytes   int64
}

const (
	maxScanEntries = 20000
	maxScanBytes   = 64 << 20
	maxScanFile    = 2 << 20
)

func (h hookScan) found() bool {
	s := scanner{hookScan: h, visited: map[string]bool{}, plugins: map[string]bool{}}
	s.scan()
	return s.hook
}

// scanner is a scan under way. Once hook is set, what is left of the scan
// reads no more files.
type scanner struct {
	hookScan
	hook    bool // there is a hook, or something that may hide one
	visited map[string]bool
	bases   []string        // Dirs and the directories above them
	dirs    []string        // the directories whose .claude is to be scanned
	plugins map[string]bool // by plugin ID, whether any settings switch it on
}

// require takes it for a hook when ok is false.
func (s *scanner) require(ok bool) { s.hook = s.hook || !ok }

// note takes err for a hook unless it says that there is no file. A link
// that leads nowhere or in a circle leads to none.
func (s *scanner) note(err error) {
	s.require(err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP))
}

func (s *scanner) scan() {
	for _, dir := range s.Dirs {
		for ; !slices.Contains(s.bases, dir); dir = filepath.Dir(dir) {
			s.bases = append(s.bases, dir)
			s.mainCheckout(dir)
		}
	}
	for _, path := range s.ManagedOther {
		_, err := os.Lstat(path)
		s.require(errors.Is(err, fs.ErrNotExist))
	}
	for _, path := range s.Managed {
		s.file(path, s.settings)
	}
	s.cmdline()
	s.configDir(s.ConfigDir)
	s.dirs = append(s.dirs, s.bases...)
	s.dirs = append(s.dirs, s.ManagedDir)
	for ; len(s.dirs) > 0; s.dirs = s.dirs[1:] { // settings add to it
		s.configDir(filepath.Join(s.dirs[0], ".claude"))
	}
	for _, dir := range []string{s.ConfigDir, filepath.Join(s.Home, ".claude")} {
		s.each("synced plugins", filepath.Join(dir, "plugins", "synced"), s.pluginsIn, nil)
	}
	// The mods of a session lie in a folder of its own. Which one is this
	// session's is not known here, so all count.
	s.each("mods", filepath.Join(s.ConfigDir, "dev-mods"), s.pluginsIn, nil)
	s.installed()
}

// configDir scans a user's, a project's or an added directory's
// configuration: settings, skills, commands and agents.
func (s *scanner) configDir(dir string) {
	dir = s.visit("config", dir)
	if dir == "" {
		return
	}
	s.file(filepath.Join(dir, "settings.json"), s.settings)
	s.file(filepath.Join(dir, "settings.local.json"), s.settings)
	s.skillsIn(filepath.Join(dir, "skills"))
	s.markdownIn(filepath.Join(dir, "commands"))
	s.markdownIn(filepath.Join(dir, "agents"))
}

// mainCheckout notes the main checkout of the git worktree at dir, whose
// configuration Claude Code can load too.
func (s *scanner) mainCheckout(dir string) {
	git := filepath.Join(dir, ".git")
	if fi, err := os.Stat(git); err == nil && fi.IsDir() {
		return
	}
	s.file(git, func(b []byte) {
		gitDir, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
		s.require(ok)
		gitDir = from(dir, gitDir)
		s.file(filepath.Join(gitDir, "commondir"), func(b []byte) { // a submodule has none
			if common := from(gitDir, strings.TrimSpace(string(b))); filepath.Base(common) == ".git" {
				s.dirs = append(s.dirs, filepath.Dir(common))
			}
		})
	})
}

// from is path, which starts at dir when it is relative.
func from(dir, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(dir, path)
}

// cmdline scans what the options of the harness bring in. Other options
// bring no hooks. A file one names has to be there.
func (s *scanner) cmdline() {
	for i, arg := range s.Cmdline {
		name, value, joined := strings.Cut(arg, "=")
		if !joined && i+1 < len(s.Cmdline) {
			value = s.Cmdline[i+1]
		}
		path := from(s.HarnessDir, value)
		switch name {
		case "--settings":
			if strings.HasPrefix(strings.TrimSpace(value), "{") {
				s.settings([]byte(value))
			} else {
				_, err := os.Stat(path)
				s.require(err == nil)
				s.file(path, s.settings)
			}
		case "--agents":
			s.hooks([]byte(value))
		case "--plugin-dir": // one plugin, or a directory of them
			s.plugin(path)
			s.pluginsIn(path)
		case "--plugin-url":
			s.hook = true
		case "--add-dir":
			s.addDir(value, false, s.HarnessDir)
			for j := i + 2; !joined && j < len(s.Cmdline) && !strings.HasPrefix(s.Cmdline[j], "-"); j++ {
				s.addDir(s.Cmdline[j], false, s.HarnessDir)
			}
		}
	}
}

// installed scans the installed plugins but those the settings only switch
// off: one they do not name can start by default or for another plugin. One
// they switch on that is not installed runs only from its marketplace's own
// directory. Any other has no hooks to run, as when a project's shared
// settings name a plugin of its team.
func (s *scanner) installed() {
	var list struct {
		Plugins map[string][]struct {
			InstallPath string `json:"installPath"`
		} `json:"plugins"`
	}
	dir := filepath.Join(s.ConfigDir, "plugins")
	s.json(filepath.Join(dir, "installed_plugins.json"), &list)
	entries, unread := s.marketplaces(dir)
	for id, on := range s.plugins {
		if _, ok := list.Plugins[id]; on && !ok {
			s.inPlace(id, entries, unread)
		}
	}
	for id, installs := range list.Plugins {
		on, named := s.plugins[id]
		if named && !on {
			continue
		}
		s.inPlace(id, entries, unread)
		for _, in := range installs {
			s.require(filepath.IsAbs(in.InstallPath))
			if _, err := os.Stat(in.InstallPath); !named && errors.Is(err, fs.ErrNotExist) {
				continue // there is nothing to load
			}
			// Of two entries either could be the one in use.
			s.require(len(entries[id]) == 1)
			for _, entry := range entries[id] {
				s.components(in.InstallPath, entry.plugin)
			}
			s.plugin(in.InstallPath)
		}
	}
}

// inPlace scans the plugin id where its source is a path in its
// marketplace. Claude Code can load such a plugin from there, installed or
// not, and then not from the copy the installation made. An unread
// marketplace may hold one.
func (s *scanner) inPlace(id string, entries map[string][]marketEntry, unread map[string]bool) {
	s.require(!unread[id[strings.LastIndex(id, "@")+1:]])
	for _, e := range entries[id] {
		source, ok := e.plugin["source"].(string)
		if !ok {
			continue // from elsewhere, so it runs only once installed
		}
		paths := []string{source}
		if e.pluginRoot != "" {
			paths = append(paths, filepath.Join(e.pluginRoot, source))
		}
		found := false
		for _, path := range paths {
			s.require(filepath.IsLocal(path))
			path = filepath.Join(e.root, path)
			if _, err := os.Stat(path); err != nil {
				s.note(err)
				continue
			}
			found = true
			s.components(path, e.plugin)
			s.plugin(path)
		}
		s.require(found)
	}
}

// marketEntry is a plugin as the marketplace at root lists it. Sources can
// be relative to pluginRoot there.
type marketEntry struct {
	plugin           map[string]any
	root, pluginRoot string
}

// marketplaces returns the entries of the known marketplaces by plugin ID,
// and the names of those that are there but cannot be read. An entry can
// bring hooks the plugin's own files do not have.
func (s *scanner) marketplaces(dir string) (entries map[string][]marketEntry, unread map[string]bool) {
	entries, unread = map[string][]marketEntry{}, map[string]bool{}
	for _, file := range []string{"known_marketplaces.json", "known_marketplaces_claudeai.json"} {
		var known map[string]struct {
			InstallLocation string `json:"installLocation"`
		}
		s.json(filepath.Join(dir, file), &known)
		for name, k := range known {
			path := k.InstallLocation
			fi, err := os.Stat(path)
			if filepath.IsAbs(path) && errors.Is(err, fs.ErrNotExist) {
				continue // there is nothing to load
			}
			if err == nil && fi.IsDir() {
				path = filepath.Join(path, ".claude-plugin", "marketplace.json")
			}
			root := filepath.Dir(filepath.Dir(path))
			var m struct {
				Plugins  []map[string]any `json:"plugins"`
				Metadata struct {
					PluginRoot string `json:"pluginRoot"`
				} `json:"metadata"`
			}
			b, err := s.read(path)
			if err != nil || !filepath.IsAbs(path) || json.Unmarshal(b, &m) != nil {
				unread[name] = true
				continue
			}
			for _, p := range m.Plugins {
				plugin, _ := p["name"].(string)
				id := plugin + "@" + name
				entries[id] = append(entries[id], marketEntry{p, root, m.Metadata.PluginRoot})
			}
		}
	}
	return entries, unread
}

// settings scans one settings object and notes the plugins and directories
// it names. A policyHelper is a program that prints further settings.
func (s *scanner) settings(b []byte) {
	v := s.parse(b)
	_, helper := v["policyHelper"]
	s.require(!helper)
	for id, on := range member[map[string]any](s, v, "enabledPlugins") {
		s.plugins[id] = s.plugins[id] || on != false
	}
	permissions := member[map[string]any](s, v, "permissions")
	for _, d := range member[[]any](s, permissions, "additionalDirectories") {
		dir, ok := d.(string)
		s.require(ok)
		// A relative one starts at the project's root, which is a base.
		s.addDir(dir, true, s.bases...)
	}
}

// member is m[name], or empty when there is none. One of another type
// counts as a hook.
func member[T any](s *scanner, m map[string]any, name string) T {
	v, ok := m[name].(T)
	s.require(ok || m[name] == nil)
	return v
}

// addDir notes the directory dir, which a relative path names from each of
// bases. There has to be one, unless mayMiss is set and dir is absolute: a
// relative one may start at a directory the scan does not know.
func (s *scanner) addDir(dir string, mayMiss bool, bases ...string) {
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		dir = filepath.Join(s.Home, dir[1:])
	}
	exists := false
	for _, base := range bases {
		path := from(base, dir)
		fi, err := os.Stat(path)
		if err == nil && fi.IsDir() {
			s.dirs = append(s.dirs, path)
			exists = true
		} else if mayMiss && filepath.IsAbs(dir) && errors.Is(err, fs.ErrNotExist) {
			return
		}
	}
	s.require(exists)
}

// skillsIn scans the skills in dir. Those in synced come from claude.ai and
// lie one directory deeper.
func (s *scanner) skillsIn(dir string) {
	s.each("skills", dir, func(skill string) {
		s.skill(skill)
		if strings.EqualFold(filepath.Base(skill), "synced") {
			s.each("synced skills", skill, s.skillsIn, nil)
		}
	}, nil)
}

// skill scans the skill in dir, which is also a plugin when it has a
// manifest.
func (s *scanner) skill(dir string) {
	s.file(filepath.Join(dir, "SKILL.md"), s.markdown)
	if _, err := os.Lstat(filepath.Join(dir, ".claude-plugin")); !errors.Is(err, fs.ErrNotExist) {
		s.plugin(dir)
	}
}

func (s *scanner) pluginsIn(dir string) {
	s.each("plugins", dir, s.plugin, nil)
}

// plugin scans the plugin in dir, which has to be there. Hooks in a
// plugin's agents are not loaded.
func (s *scanner) plugin(dir string) {
	_, err := os.Stat(dir)
	s.require(err == nil)
	dir = s.visit("plugin", dir)
	if dir == "" {
		return
	}
	var manifest map[string]any
	s.json(filepath.Join(dir, ".claude-plugin", "plugin.json"), &manifest)
	s.components(dir, manifest)
	s.file(filepath.Join(dir, "hooks", "hooks.json"), s.hooks)
	s.file(filepath.Join(dir, "SKILL.md"), s.markdown)
	s.skillsIn(filepath.Join(dir, "skills"))
	s.markdownIn(filepath.Join(dir, "commands"))
}

// components scans the hooks, skills and commands a manifest or a
// marketplace entry names.
func (s *scanner) components(root string, m map[string]any) {
	for _, item := range items(m["hooks"]) {
		if inline, ok := item.(map[string]any); ok {
			s.require(!mayAnswer(inline))
		} else {
			s.component(root, item, s.hooks, nil)
		}
	}
	for _, item := range items(m["skills"]) {
		s.component(root, item, nil, func(dir string) { s.skill(dir); s.skillsIn(dir) })
	}
	commands := items(m["commands"])
	if named, ok := m["commands"].(map[string]any); ok {
		commands = nil
		for _, c := range named {
			c, _ := c.(map[string]any)
			if content, ok := c["content"].(string); ok {
				s.markdown([]byte(content))
			} else {
				commands = append(commands, c["source"])
			}
		}
	}
	for _, item := range commands {
		s.component(root, item, s.markdown, s.markdownIn)
	}
}

// items is v as a list: an absent value has none, a single one is its own.
func items(v any) []any {
	l, ok := v.([]any)
	if !ok && v != nil {
		l = []any{v}
	}
	return l
}

// component scans what the path item names in the plugin at root: a file
// with file, a directory with dir.
func (s *scanner) component(root string, item any, file func([]byte), dir func(string)) {
	path, ok := item.(string)
	s.require(ok && filepath.IsLocal(path))
	path = filepath.Join(root, path)
	fi, err := os.Stat(path)
	switch {
	case err == nil && fi.IsDir() && dir != nil:
		dir(path)
	case err == nil && !fi.IsDir() && file != nil:
		s.file(path, file)
	default:
		s.hook = true
	}
}

// markdownIn scans the markdown files in dir and below it.
func (s *scanner) markdownIn(dir string) {
	s.each("markdown", dir, s.markdownIn, func(path string) {
		if strings.EqualFold(filepath.Ext(path), ".md") {
			s.file(path, s.markdown)
		}
	})
}

// each calls onDir for each directory in dir and onFile, unless it is nil,
// for each other entry. It follows links.
func (s *scanner) each(purpose, dir string, onDir, onFile func(path string)) {
	dir = s.visit(purpose, dir)
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	s.MaxEntries -= len(entries)
	s.require(err == nil && s.MaxEntries >= 0)
	for _, e := range entries {
		if s.hook {
			return
		}
		path := filepath.Join(dir, e.Name())
		fi, err := os.Stat(path)
		switch {
		case err != nil:
			s.note(err)
		case fi.IsDir():
			onDir(path)
		case onFile != nil:
			onFile(path)
		}
	}
}

// visit returns the directory dir leads to, or "" when there is none or
// this scan has visited it for the same purpose, which ends loops of links.
func (s *scanner) visit(purpose, dir string) string {
	_, err := os.Stat(dir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	s.note(err)
	key := purpose + " " + dir
	if err != nil || s.visited[key] {
		return ""
	}
	s.visited[key] = true
	return dir
}

// read returns the file at path while the budget lasts.
func (s *scanner) read(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	s.MaxEntries--
	s.MaxBytes -= fi.Size()
	if s.hook || !fi.Mode().IsRegular() || fi.Size() > maxScanFile || s.MaxEntries < 0 || s.MaxBytes < 0 {
		return nil, errors.New("no regular file, or no budget for it")
	}
	return os.ReadFile(path)
}

// file calls scan with the content of the file at path, if there is one.
func (s *scanner) file(path string, scan func([]byte)) {
	b, err := s.read(path)
	if err != nil {
		s.note(err)
		return
	}
	scan(b)
}

// json decodes the file at path into v, if there is one.
func (s *scanner) json(path string, v any) {
	s.file(path, func(b []byte) { s.require(json.Unmarshal(b, v) == nil) })
}

// parse reads the JSON object b, which must hold no hook that answers
// dialogs.
func (s *scanner) parse(b []byte) map[string]any {
	var v map[string]any
	err := json.Unmarshal(b, &v)
	s.require(err == nil && v != nil && !mayAnswer(v))
	return v
}

func (s *scanner) hooks(b []byte) { s.parse(b) }

// answersDialogs matches a member named for an event that sees a dialog or
// its answer, as json.Marshal writes it. A Notification hook sees neither.
var answersDialogs = regexp.MustCompile(`"Elicitation(Result)?":`)

// mayAnswer reports whether the settings or hooks v name a hook that
// answers dialogs, or modules, whose code can add one.
func mayAnswer(v map[string]any) bool {
	_, modules := v["modules"]
	b, err := json.Marshal(v) // without the escapes the file may have used
	return modules || err != nil || answersDialogs.Match(b)
}

var (
	// yamlEnd is the line that closes the YAML at the top of a markdown file.
	yamlEnd = regexp.MustCompile(`(?m)\n---[ \t\r]*$`)
	// yamlFold is a line break inside a quoted string that YAML leaves out.
	yamlFold = regexp.MustCompile(`\\[\r\n]\s*`)
	// yamlEvent matches the name of an event of answersDialogs, and an
	// escape that writes an ASCII letter.
	yamlEvent = regexp.MustCompile(`Elicitation|\\(x|u00|U000000)[4-7][0-9A-Fa-f]`)
)

// markdown scans the YAML at the top of a markdown file, up to the end of
// the file where the YAML is not closed.
func (s *scanner) markdown(b []byte) {
	b = bytes.TrimLeft(bytes.TrimPrefix(b, []byte("\ufeff")), " \t\r\n")
	if end := yamlEnd.FindIndex(b); end != nil {
		b = b[:end[0]+1]
	}
	s.require(!bytes.HasPrefix(b, []byte("---")) || !yamlEvent.Match(yamlFold.ReplaceAll(b, nil)))
}
