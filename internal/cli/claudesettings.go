package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// readTools are the tools of falar's Claude Code plugin that setup offers
// allow rules for, since auto mode's classifier may block them and a
// plugin cannot ship rules. The tools that send or rename stay under
// Claude Code's own review.
var readTools = []string{"falar_read", "falar_wait", "falar_sessions", "falar_status", "falar_sent"}

// serverRule is the rule for all of falar's tools, and with "__" the
// prefix of the rules for single ones.
const serverRule = "mcp__plugin_falar_falar"

func toolRule(tool string) string { return serverRule + "__" + tool }

// claudeSettingsPath is Claude Code's user settings file, or "" when the
// environment does not name an absolute one.
func claudeSettingsPath(getenv func(string) string) string {
	dir := getenv("CLAUDE_CONFIG_DIR")
	if dir == "" {
		dir = filepath.Join(getenv("HOME"), ".claude")
	}
	if !filepath.IsAbs(dir) {
		return ""
	}
	return filepath.Join(dir, "settings.json")
}

// offerAllowRules asks on the terminal to add the allow rules for the
// read tools permissions.allow lacks, unless the settings already allow
// all of falar's tools or restrict any.
func offerAllowRules(ctx context.Context, o setupOpts) {
	if o.Settings == "" {
		return
	}
	path := escape(o.Settings)
	note := func(tools []string) {
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("Claude Code: in auto mode Claude Code may block falar's read tools; to allow them, add %s to permissions.allow in %s.", quotedRules(tools), path)))
	}
	f, err := loadSettings(o.Settings)
	if err != nil {
		note(readTools)
		return
	}
	missing, err := f.s.missingTools()
	if err != nil {
		note(readTools)
		return
	}
	if len(missing) == 0 {
		return
	}
	t, err := o.Terminal()
	if err != nil {
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("Claude Code: run falar setup in a terminal to add allow rules for falar's read tools to %s.", path)))
		return
	}
	defer func() { _ = t.Close() }()
	question := fmt.Sprintf("Claude Code's auto mode can block falar's read tools. Add allow rules for %s to %s? Sending stays under Claude Code's review.", andList(missing), path)
	if ok, err := confirmOn(ctx, t, question); err != nil || !ok {
		note(missing)
		return
	}
	// The file may have changed, or become a link, while the question
	// waited.
	f, err = loadSettings(o.Settings)
	if err != nil {
		note(missing)
		return
	}
	now, err := f.s.missingTools()
	if err != nil {
		note(missing)
		return
	}
	add := slices.DeleteFunc(missing, func(tool string) bool { return !slices.Contains(now, tool) })
	if len(add) == 0 {
		return
	}
	err = f.edit(func(allow []json.RawMessage) []json.RawMessage {
		for _, tool := range add {
			allow = append(allow, jsonString(toolRule(tool)))
		}
		return allow
	})
	if err != nil {
		note(add)
		return
	}
	o.printf("%s\n", o.Styles.ok(fmt.Sprintf("Claude Code: added allow rules for falar's read tools to %s.", path)))
}

// removeAllowRules takes exactly the read tools' allow rules out of the
// settings again. A file Claude Code cannot read either is left as it is.
func removeAllowRules(o setupOpts) {
	if o.Settings == "" {
		return
	}
	f, err := loadSettings(o.Settings)
	if err != nil {
		return
	}
	found := false
	err = f.edit(func(allow []json.RawMessage) []json.RawMessage {
		kept := []json.RawMessage{}
		for _, r := range allow {
			if slices.ContainsFunc(readTools, func(tool string) bool { return rawString(r) == toolRule(tool) }) {
				found = true
			} else {
				kept = append(kept, r)
			}
		}
		if !found {
			return nil
		}
		return kept
	})
	switch {
	case err != nil:
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("Claude Code: to remove the allow rules for falar's read tools, take %s out of permissions.allow in %s.", quotedRules(readTools), escape(o.Settings))))
	case found:
		o.printf("%s\n", o.Styles.ok(fmt.Sprintf("Claude Code: removed the allow rules for falar's read tools from %s.", escape(o.Settings))))
	}
}

// quotedRules lists the rules of tools, quoted.
func quotedRules(tools []string) string {
	q := make([]string, len(tools))
	for i, tool := range tools {
		q[i] = `"` + toolRule(tool) + `"`
	}
	return strings.Join(q, ", ")
}

// andList joins words as "a, b and c".
func andList(words []string) string {
	if len(words) == 1 {
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// settingsFile is Claude Code's settings file as setup edits it.
type settingsFile struct {
	path string // the file itself, past any links
	mode fs.FileMode
	s    *settings
}

// loadSettings reads the settings at path; a missing file holds none.
func loadSettings(path string) (*settingsFile, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return nil, err // a link to nothing, which setup leaves alone
		}
		return &settingsFile{path: path, mode: 0o600, s: &settings{}}, nil
	}
	if err != nil {
		return nil, err
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	s, err := parseSettings(b)
	if err != nil {
		return nil, err
	}
	return &settingsFile{path: target, mode: fi.Mode().Perm(), s: s}, nil
}

// edit replaces permissions.allow with change's result and writes the
// file, unless change returns nil.
func (f *settingsFile) edit(change func([]json.RawMessage) []json.RawMessage) error {
	allow, err := f.s.list("allow")
	if err != nil {
		return err
	}
	allow = change(allow)
	if allow == nil {
		return nil
	}
	f.s.setList("allow", allow)
	b, err := f.s.bytes()
	if err != nil {
		return err
	}
	return writeAtomic(f.path, b, f.mode)
}

// writeAtomic replaces path with b, which a reader sees whole or not at
// all, since Claude Code reloads the file as it changes.
func writeAtomic(path string, b []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".settings-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// member is one member of a JSON object, its value as written.
type member struct {
	key   string
	value json.RawMessage
}

// settings is a settings object's members in their order, and those of
// its permissions object.
type settings struct{ top, permissions []member }

func parseSettings(b []byte) (*settings, error) {
	top, err := decodeObject(b)
	if err != nil {
		return nil, err
	}
	s := &settings{top: top}
	if i := last(top, "permissions"); i >= 0 {
		if s.permissions, err = decodeObject(top[i].value); err != nil {
			return nil, fmt.Errorf("permissions: %w", err)
		}
	}
	return s, nil
}

// last returns the index of the last member named key, which is the one
// a JSON parser keeps, or -1.
func last(ms []member, key string) int {
	for i := len(ms) - 1; i >= 0; i-- {
		if ms[i].key == key {
			return i
		}
	}
	return -1
}

// list returns the permission list name, nil when it is absent.
func (s *settings) list(name string) ([]json.RawMessage, error) {
	i := last(s.permissions, name)
	if i < 0 {
		return nil, nil
	}
	var l []json.RawMessage
	if err := json.Unmarshal(s.permissions[i].value, &l); err != nil || l == nil {
		return nil, fmt.Errorf("permissions.%s is not a list", name)
	}
	return l, nil
}

// missingTools returns the read tools whose allow rule permissions.allow
// lacks: none when it allows all of falar's tools, or when deny or ask
// holds any rule for them, which is the user restricting falar.
func (s *settings) missingTools() ([]string, error) {
	var rules []string
	for _, name := range []string{"allow", "deny", "ask"} {
		l, err := s.list(name)
		if err != nil {
			return nil, err
		}
		for _, r := range l {
			rule := rawString(r)
			switch {
			case name == "allow" && (rule == serverRule+"__*" || rule == serverRule):
				return nil, nil
			case name == "allow":
				rules = append(rules, rule)
			case rule == serverRule || strings.HasPrefix(rule, serverRule+"__"):
				return nil, nil
			}
		}
	}
	var missing []string
	for _, tool := range readTools {
		if !slices.Contains(rules, toolRule(tool)) {
			missing = append(missing, tool)
		}
	}
	return missing, nil
}

// setList sets the permission list name, adding it and the permissions
// object at their ends where they are absent.
func (s *settings) setList(name string, l []json.RawMessage) {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, r := range l {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(r)
	}
	b.WriteByte(']')
	s.permissions = set(s.permissions, name, b.Bytes())
	s.top = set(s.top, "permissions", encodeObject(s.permissions))
}

func set(ms []member, key string, v json.RawMessage) []member {
	if i := last(ms, key); i >= 0 {
		ms[i].value = v
		return ms
	}
	return append(ms, member{key, v})
}

// bytes writes the settings as Claude Code does, indented by two spaces.
func (s *settings) bytes() ([]byte, error) {
	var b bytes.Buffer
	if err := json.Indent(&b, encodeObject(s.top), "", "  "); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// decodeObject decodes a JSON object into its members, keeping their
// order and each value's bytes.
func decodeObject(b []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	var ms []member
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := t.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		ms = append(ms, member{key, v})
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	return ms, nil
}

func encodeObject(ms []member) json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range ms {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(jsonString(m.key))
		b.WriteByte(':')
		b.Write(m.value)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// jsonString encodes s without HTML escaping.
func jsonString(s string) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// rawString is r's string value, "" when r is not a string.
func rawString(r json.RawMessage) string {
	var s string
	if json.Unmarshal(r, &s) != nil {
		return ""
	}
	return s
}
