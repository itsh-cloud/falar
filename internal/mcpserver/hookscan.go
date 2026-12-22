package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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

// errHook ends a scan: there is a hook, or something that may hide one.
var errHook = errors.New("a hook may answer the dialog")

func (h hookScan) found() bool {
	s := scanner{hookScan: h, seen: map[string]bool{}, plugins: map[string]bool{}}
	return s.scan() != nil
}

type scanner struct {
	hookScan
	seen    map[string]bool
	bases   []string        // Dirs and the directories above them
	added   []string        // directories the settings or the command line add
	plugins map[string]bool // by plugin ID, whether any settings switch it on
}

func (s *scanner) scan() error {
	for _, dir := range s.Dirs {
		for ; !slices.Contains(s.bases, dir); dir = filepath.Dir(dir) {
			s.bases = append(s.bases, dir)
		}
	}
	for _, f := range s.Managed {
		if err := absent(s.settingsFile(f)); err != nil {
			return err
		}
	}
	for _, path := range s.ManagedOther {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return errHook
		}
	}
	if err := s.cmdline(); err != nil {
		return err
	}
	if err := s.configDir(s.ConfigDir); err != nil {
		return err
	}
	dirs := append(slices.Clone(s.bases), s.ManagedDir)
	for _, dir := range s.bases {
		main, err := s.mainCheckout(dir)
		if err != nil {
			return err
		}
		if main != "" {
			dirs = append(dirs, main)
		}
	}
	for _, dir := range dirs {
		if err := s.configDir(filepath.Join(dir, ".claude")); err != nil {
			return err
		}
	}
	for len(s.added) > 0 {
		dir := s.added[0]
		s.added = s.added[1:]
		if err := s.configDir(filepath.Join(dir, ".claude")); err != nil {
			return err
		}
	}
	for _, dir := range []string{s.ConfigDir, filepath.Join(s.Home, ".claude")} {
		if err := s.each(filepath.Join(dir, "plugins", "synced"), s.pluginsIn); err != nil {
			return err
		}
	}
	return s.installed()
}

// absent drops the error of a file that does not exist.
func absent(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// configDir scans a user's, a project's or an added directory's
// configuration: settings, skills, commands and agents.
func (s *scanner) configDir(dir string) error {
	if s.seen[dir] {
		return nil
	}
	s.seen[dir] = true
	return errors.Join(
		absent(s.settingsFile(filepath.Join(dir, "settings.json"))),
		absent(s.settingsFile(filepath.Join(dir, "settings.local.json"))),
		s.skillsIn(filepath.Join(dir, "skills")),
		s.markdownIn(filepath.Join(dir, "commands")),
		s.markdownIn(filepath.Join(dir, "agents")))
}

// mainCheckout returns the main checkout of the git worktree at dir, whose
// configuration Claude Code can load too, or "" when dir is none.
func (s *scanner) mainCheckout(dir string) (string, error) {
	fi, err := os.Stat(filepath.Join(dir, ".git"))
	if err != nil || fi.IsDir() {
		return "", absent(err)
	}
	b, err := s.read(filepath.Join(dir, ".git"))
	if err != nil {
		return "", err
	}
	gitDir, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
	if !ok {
		return "", errHook
	}
	gitDir = from(dir, gitDir)
	b, err = s.read(filepath.Join(gitDir, "commondir"))
	if err != nil { // a submodule has none
		return "", absent(err)
	}
	if common := from(gitDir, strings.TrimSpace(string(b))); filepath.Base(common) == ".git" {
		return filepath.Dir(common), nil
	}
	return "", nil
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
func (s *scanner) cmdline() error {
	for i, arg := range s.Cmdline {
		name, value, joined := strings.Cut(arg, "=")
		if !joined && i+1 < len(s.Cmdline) {
			value = s.Cmdline[i+1]
		}
		path := from(s.HarnessDir, value)
		var err error
		switch name {
		case "--settings":
			if strings.HasPrefix(strings.TrimSpace(value), "{") {
				err = s.settings([]byte(value))
			} else {
				err = s.settingsFile(path)
			}
		case "--agents":
			_, err = parseHooks([]byte(value))
		case "--plugin-dir": // one plugin, or a directory of them
			if err = s.plugin(path, nil); err == nil {
				err = s.pluginsIn(path)
			}
		case "--plugin-url":
			err = errHook
		case "--add-dir":
			err = s.addDir(value, s.HarnessDir)
			for j := i + 2; err == nil && !joined && j < len(s.Cmdline) && !strings.HasPrefix(s.Cmdline[j], "-"); j++ {
				err = s.addDir(s.Cmdline[j], s.HarnessDir)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// installed scans the installed plugins but those the settings only switch
// off: one they do not name can start by default or for another plugin.
func (s *scanner) installed() error {
	var list struct {
		Plugins map[string][]struct {
			InstallPath string `json:"installPath"`
		} `json:"plugins"`
	}
	dir := filepath.Join(s.ConfigDir, "plugins")
	if err := absent(s.json(filepath.Join(dir, "installed_plugins.json"), &list)); err != nil {
		return err
	}
	for id, on := range s.plugins {
		// The other origins are scanned where their plugins are; built-in
		// plugins are Claude Code's own.
		_, origin, _ := strings.Cut(id, "@")
		if on && len(list.Plugins[id]) == 0 && !slices.Contains([]string{"builtin", "inline", "skills-dir", "synced"}, origin) {
			return errHook
		}
	}
	entries, err := s.marketplaces(dir)
	if err != nil {
		return err
	}
	for id, installs := range list.Plugins {
		on, named := s.plugins[id]
		if named && !on {
			continue
		}
		for _, in := range installs {
			if !filepath.IsAbs(in.InstallPath) {
				return errHook
			}
			if _, err := os.Stat(in.InstallPath); err != nil && !named && errors.Is(err, fs.ErrNotExist) {
				continue // there is nothing to load
			}
			entry := entries[id]
			if entry == nil {
				return errHook
			}
			if err := s.plugin(in.InstallPath, entry); err != nil {
				return err
			}
		}
	}
	return nil
}

// marketplaces returns the entries of the known marketplaces by plugin ID.
// An entry can bring hooks the plugin's own files do not have. An ID that
// occurs twice has a nil entry, since either could be the one in use.
func (s *scanner) marketplaces(dir string) (map[string]map[string]any, error) {
	entries := map[string]map[string]any{}
	for _, file := range []string{"known_marketplaces.json", "known_marketplaces_claudeai.json"} {
		var known map[string]struct {
			InstallLocation string `json:"installLocation"`
		}
		if err := absent(s.json(filepath.Join(dir, file), &known)); err != nil {
			return nil, err
		}
		for name, k := range known {
			path := k.InstallLocation
			fi, err := os.Stat(path)
			if err == nil && fi.IsDir() {
				path = filepath.Join(path, ".claude-plugin", "marketplace.json")
			}
			var m struct {
				Plugins []map[string]any `json:"plugins"`
			}
			// One that cannot be read leaves its plugins without an entry.
			if !filepath.IsAbs(path) || s.json(path, &m) != nil {
				continue
			}
			for _, p := range m.Plugins {
				plugin, _ := p["name"].(string)
				id := plugin + "@" + name
				if _, twice := entries[id]; twice {
					p = nil
				}
				entries[id] = p
			}
		}
	}
	return entries, nil
}

func (s *scanner) settingsFile(path string) error {
	b, err := s.read(path)
	if err != nil {
		return err
	}
	return s.settings(b)
}

// settings scans one settings object and notes the plugins and directories
// it names. A policyHelper is a program that prints further settings.
func (s *scanner) settings(b []byte) error {
	v, err := parseHooks(b)
	if err != nil {
		return err
	}
	if _, ok := v["policyHelper"]; ok {
		return errHook
	}
	plugins, ok := object(v["enabledPlugins"])
	if !ok {
		return errHook
	}
	for id, on := range plugins {
		s.plugins[id] = s.plugins[id] || on != false
	}
	permissions, ok := object(v["permissions"])
	if !ok {
		return errHook
	}
	dirs, isList := permissions["additionalDirectories"].([]any)
	if permissions["additionalDirectories"] != nil && !isList {
		return errHook
	}
	for _, d := range dirs {
		dir, ok := d.(string)
		if !ok {
			return errHook
		}
		// A relative one starts at the project's root, which is a base.
		if err := s.addDir(dir, s.bases...); err != nil {
			return err
		}
	}
	return nil
}

// addDir notes the directory dir, which a relative path names from each of
// bases. There has to be one.
func (s *scanner) addDir(dir string, bases ...string) error {
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		dir = filepath.Join(s.Home, dir[1:])
	}
	n := len(s.added)
	for _, base := range bases {
		path := from(base, dir)
		if fi, err := os.Stat(path); err == nil && fi.IsDir() {
			s.added = append(s.added, path)
		}
	}
	if len(s.added) == n {
		return errHook
	}
	return nil
}

// object is v as an object; an absent one is empty.
func object(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok || v == nil
}

// each calls scan for each directory in dir, which need not exist.
func (s *scanner) each(dir string, scan func(string) error) error {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return absent(err)
	}
	entries, err := s.list(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		path, isDir, err := s.resolve(root, filepath.Join(root, e.Name()), e)
		if err == nil && isDir {
			err = scan(path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *scanner) pluginsIn(dir string) error {
	return s.each(dir, func(plugin string) error { return s.plugin(plugin, nil) })
}

// skillsIn scans the skills in dir. Those in synced come from claude.ai and
// lie one directory deeper.
func (s *scanner) skillsIn(dir string) error {
	return s.each(dir, func(skill string) error {
		if strings.EqualFold(filepath.Base(skill), "synced") {
			return s.each(skill, s.skillsIn)
		}
		return s.skill(skill)
	})
}

// skill scans the skill in dir, which is also a plugin when it has a
// manifest.
func (s *scanner) skill(dir string) error {
	if err := absent(s.markdown(dir, filepath.Join(dir, "SKILL.md"))); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, ".claude-plugin")); err != nil {
		return absent(err)
	}
	return s.plugin(dir, nil)
}

// plugin scans the plugin in dir, with its marketplace entry when it has
// one. Hooks in a plugin's agents are not loaded.
func (s *scanner) plugin(dir string, entry map[string]any) error {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return errHook
	}
	var manifest map[string]any
	b, err := s.readIn(root, filepath.Join(root, ".claude-plugin", "plugin.json"))
	if err == nil {
		err = json.Unmarshal(b, &manifest)
	}
	if err = absent(err); err != nil {
		return err
	}
	return errors.Join(
		absent(s.hooksFile(root, filepath.Join(root, "hooks", "hooks.json"))),
		absent(s.markdown(root, filepath.Join(root, "SKILL.md"))),
		s.each(filepath.Join(root, "skills"), s.skill),
		s.markdownIn(filepath.Join(root, "commands")),
		s.components(root, manifest),
		s.components(root, entry))
}

// components scans the hooks, skills and commands a manifest or a
// marketplace entry names.
func (s *scanner) components(root string, m map[string]any) error {
	for _, item := range items(m["hooks"]) {
		if path, ok := item.(string); ok {
			if err := s.component(root, path, s.hooksFile, nil); err != nil {
				return err
			}
		} else if inline, ok := item.(map[string]any); !ok || mayAnswer(inline) {
			return errHook
		}
	}
	for _, item := range items(m["skills"]) {
		path, ok := item.(string)
		if !ok {
			return errHook
		}
		err := s.component(root, path, nil, func(dir string) error { return errors.Join(s.skill(dir), s.each(dir, s.skill)) })
		if err != nil {
			return err
		}
	}
	commands := items(m["commands"])
	if named, ok := m["commands"].(map[string]any); ok {
		commands = nil
		for _, c := range named {
			c, _ := c.(map[string]any)
			content, inline := c["content"].(string)
			if inline && frontmatterHook([]byte(content)) {
				return errHook
			}
			if !inline {
				commands = append(commands, c["source"])
			}
		}
	}
	for _, item := range commands {
		path, ok := item.(string)
		if !ok {
			return errHook
		}
		if err := s.component(root, path, s.markdown, s.markdownIn); err != nil {
			return err
		}
	}
	return nil
}

// items is v as a list: an absent value has none, a single one is its own.
func items(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	if v == nil {
		return nil
	}
	return []any{v}
}

// component scans the file or directory path names in the plugin at root.
func (s *scanner) component(root, path string, file func(root, path string) error, dir func(string) error) error {
	path = filepath.Join(root, path)
	fi, err := os.Lstat(path)
	if err != nil {
		return errHook
	}
	path, isDir, err := s.resolve(root, path, fs.FileInfoToDirEntry(fi))
	switch {
	case err != nil:
		return err
	case isDir && dir != nil:
		return dir(path)
	case !isDir && file != nil:
		return file(root, path)
	}
	return errHook
}

// markdownIn scans the markdown files in dir and below it.
func (s *scanner) markdownIn(dir string) error {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return absent(err)
	}
	for todo := []string{root}; len(todo) > 0; {
		dir := todo[0]
		todo = todo[1:]
		entries, err := s.list(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			_, isDir, err := s.resolve(root, path, e)
			switch {
			case err != nil:
				return err
			case e.IsDir():
				todo = append(todo, path)
			case !isDir && strings.EqualFold(filepath.Ext(path), ".md"):
				if err := absent(s.markdown(root, path)); err != nil {
					return err
				}
			}
			// A link to a directory leads to one this loop visits itself.
		}
	}
	return nil
}

func (s *scanner) markdown(root, path string) error {
	b, err := s.readIn(root, path)
	if err == nil && frontmatterHook(b) {
		err = errHook
	}
	return err
}

func (s *scanner) hooksFile(root, path string) error {
	b, err := s.readIn(root, path)
	if err == nil {
		_, err = parseHooks(b)
	}
	return err
}

// resolve follows the link e at path, and refuses one that leaves root. A
// link to nothing is no directory.
func (s *scanner) resolve(root, path string, e fs.DirEntry) (string, bool, error) {
	if e.Type()&fs.ModeSymlink == 0 {
		return path, e.IsDir(), nil
	}
	path, err := inside(root, path)
	if err != nil {
		return "", false, absent(err)
	}
	fi, err := os.Stat(path)
	return path, err == nil && fi.IsDir(), err
}

// inside returns the file path leads to, which has to lie in root.
func inside(root, path string) (string, error) {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if rel, err := filepath.Rel(root, path); err != nil || !filepath.IsLocal(rel) {
		return "", errHook
	}
	return path, nil
}

// list returns the entries of dir while the budget lasts.
func (s *scanner) list(dir string) ([]fs.DirEntry, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(s.MaxEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if s.MaxEntries -= len(entries); s.MaxEntries < 0 {
		return nil, errHook
	}
	return entries, nil
}

func (s *scanner) readIn(root, path string) ([]byte, error) {
	path, err := inside(root, path)
	if err != nil {
		return nil, err
	}
	return s.read(path)
}

// read returns the file at path while the budget lasts.
func (s *scanner) read(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	s.MaxEntries--
	s.MaxBytes -= fi.Size()
	if !fi.Mode().IsRegular() || fi.Size() > maxScanFile || s.MaxEntries < 0 || s.MaxBytes < 0 {
		return nil, errHook
	}
	return os.ReadFile(path)
}

func (s *scanner) json(path string, v any) error {
	b, err := s.read(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// parseHooks reads the JSON object b, which must hold no hook that answers
// dialogs.
func parseHooks(b []byte) (map[string]any, error) {
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if v == nil || mayAnswer(v) {
		return nil, errHook
	}
	return v, nil
}

// mayAnswer reports whether the settings or hooks v name a hook that
// answers dialogs, or modules, whose code can add one.
func mayAnswer(v map[string]any) bool {
	_, modules := v["modules"]
	return modules || answersDialogs(v)
}

// answersDialogs reports whether an object anywhere in v has a member named
// for the events that see a dialog or its answer. A Notification hook sees
// neither.
func answersDialogs(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, m := range v {
			if k == "Elicitation" || k == "ElicitationResult" || answersDialogs(m) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, answersDialogs)
	}
	return false
}

// yamlEscape can write a letter of a name in another way.
var yamlEscape = regexp.MustCompile(`\\[xuU\r\n]`)

// frontmatterHook reports whether the YAML at the top of a markdown file
// can name an event of answersDialogs. It looks for the name anywhere in
// it, and reads on to the end where the YAML is not closed.
func frontmatterHook(b []byte) bool {
	b = bytes.TrimLeft(bytes.TrimPrefix(b, []byte("\ufeff")), " \t\r\n")
	if !bytes.HasPrefix(b, []byte("---")) {
		return false
	}
	head := b
	end := bytes.IndexByte(b, '\n') + 1
	for end > 0 && end < len(b) {
		line, _, _ := bytes.Cut(b[end:], []byte("\n"))
		if string(bytes.TrimRight(line, " \t\r")) == "---" {
			head = b[:end]
			break
		}
		end += len(line) + 1
	}
	return bytes.Contains(head, []byte("Elicitation")) || yamlEscape.Match(head)
}
