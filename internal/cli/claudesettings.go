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

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/paths"
)

// readTools are the tools of falar's Claude Code plugin that setup offers
// allow rules for, since auto mode's classifier may block them and a
// plugin cannot ship rules. The tools that send or rename stay under
// Claude Code's own review.
var readTools = []string{"falar_read", "falar_wait", "falar_sessions", "falar_status", "falar_sent", "falar_links"}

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

// ruleOffer is a set of permission rules setup offers for one list of the
// settings. missing names those the settings lack, none when the user does
// not need or want them.
type ruleOffer struct {
	list     string
	rules    []string
	missing  func(*settings) ([]string, error)
	question func(missing []string) string
	note     func(missing []string) string
	noTerm   string
	added    string
	removed  string
	left     string // when the rules could not be taken out
	// other reports a rule that setup may have added with other directories;
	// nil when there can be none. Setup names it and leaves it.
	other func(rule string) bool
}

// readToolRules are the allow rules for the read tools.
func readToolRules() []string {
	rules := make([]string, len(readTools))
	for i, tool := range readTools {
		rules[i] = toolRule(tool)
	}
	return rules
}

func allowOffer(path string) ruleOffer {
	rules := readToolRules()
	return ruleOffer{list: "allow", rules: rules, missing: (*settings).missingTools,
		question: func(missing []string) string {
			tools := make([]string, len(missing))
			for i, rule := range missing {
				tools[i] = strings.TrimPrefix(rule, toolRule(""))
			}
			return fmt.Sprintf("Claude Code's auto mode can block falar's read tools. Add allow rules for %s to %s? Sending stays under Claude Code's review.", andList(tools), path)
		},
		note: func(missing []string) string {
			return fmt.Sprintf("Claude Code: in auto mode Claude Code may block falar's read tools; to allow them, add %s to permissions.allow in %s.", quotedRules(missing), path)
		},
		noTerm:  fmt.Sprintf("Claude Code: run falar setup in a terminal to add allow rules for falar's read tools to %s.", path),
		added:   fmt.Sprintf("Claude Code: added allow rules for falar's read tools to %s.", path),
		removed: fmt.Sprintf("Claude Code: removed the allow rules for falar's read tools from %s.", path),
		left:    fmt.Sprintf("Claude Code: to remove the allow rules for falar's read tools, take %s out of permissions.allow in %s.", quotedRules(rules), path)}
}

// denyRules are the rules that keep Claude Code's file tools from what
// falar keeps for its user: the keys, the store with its fingerprints, the
// relay login, what a login moved aside of these, and the sockets. Received
// files stay readable, since agents open them by their paths. A path with a
// character that means something in a rule gets none.
func denyRules(d paths.Dirs) []string {
	data, runtime := filepath.Clean(d.Data), filepath.Clean(d.Runtime)
	if !filepath.IsAbs(data) || !filepath.IsAbs(runtime) || strings.ContainsAny(data+runtime, "*?[]!\\()") {
		return nil
	}
	rules := []string{}
	for _, name := range []string{"keys/**", "state.db*", "credentials.json", paths.TempPattern(d.CredentialsFile()),
		daemon.KeysDirPrefix + "*/**", daemon.RejoinDirPrefix + "*/**"} {
		rules = append(rules, data+"/"+name)
	}
	rules = append(rules, runtime+"/**")
	for i, path := range rules {
		rules[i] = "Read(/" + path + ")" // an absolute path starts with two slashes
	}
	return rules
}

func denyOffer(path string, rules []string) ruleOffer {
	const what = "falar's keys, login, message store and sockets"
	return ruleOffer{list: "deny", rules: rules,
		// The runtime directory moves with XDG_RUNTIME_DIR, and a directory
		// named falar can also be the user's own.
		other: func(rule string) bool {
			return strings.HasPrefix(rule, "Read(//") && (strings.HasSuffix(rule, "/falar/**)") || strings.HasSuffix(rule, "/falar/run/**)"))
		},
		missing: func(s *settings) ([]string, error) { return s.lacks("deny", rules) },
		question: func(missing []string) string {
			return fmt.Sprintf("Add deny rules to %s that keep Claude Code's file tools from %s? They are %s. Received files stay readable.", path, what, quotedRules(missing))
		},
		note: func(missing []string) string {
			return fmt.Sprintf("Claude Code: to keep its file tools from %s, add %s to permissions.deny in %s.", what, quotedRules(missing), path)
		},
		noTerm:  fmt.Sprintf("Claude Code: run falar setup in a terminal to add deny rules for %s to %s.", what, path),
		added:   fmt.Sprintf("Claude Code: added deny rules for %s to %s.", what, path),
		removed: fmt.Sprintf("Claude Code: removed the deny rules for %s from %s.", what, path),
		left:    fmt.Sprintf("Claude Code: to remove the deny rules for %s, take %s out of permissions.deny in %s.", what, quotedRules(rules), path)}
}

// ruleOffers are the offers setup makes, in order.
func ruleOffers(o setupOpts) []ruleOffer {
	if o.Settings == "" {
		return nil
	}
	path := escape(o.Settings)
	offers := []ruleOffer{allowOffer(path)}
	if len(o.Deny) > 0 {
		offers = append(offers, denyOffer(path, o.Deny))
	}
	return offers
}

// offerRules asks on the terminal to add the rules of r the settings lack.
func offerRules(ctx context.Context, o setupOpts, r ruleOffer) {
	note := func(missing []string) { o.printf("%s\n", o.Styles.warn(r.note(missing))) }
	f, err := loadSettings(o.Settings)
	if err != nil {
		note(r.rules)
		return
	}
	missing, err := r.missing(f.s)
	if err != nil {
		note(r.rules)
		return
	}
	if len(missing) == 0 {
		return
	}
	t, err := o.Terminal()
	if err != nil {
		o.printf("%s\n", o.Styles.warn(r.noTerm))
		return
	}
	defer func() { _ = t.Close() }()
	if ok, err := confirmOn(ctx, t, r.question(missing)); err != nil || !ok {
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
	now, err := r.missing(f.s)
	if err != nil {
		note(missing)
		return
	}
	add := slices.DeleteFunc(missing, func(rule string) bool { return !slices.Contains(now, rule) })
	if len(add) == 0 {
		return
	}
	err = f.edit(r.list, func(l []json.RawMessage) []json.RawMessage {
		for _, rule := range add {
			l = append(l, jsonString(rule))
		}
		return l
	})
	if err != nil {
		note(add)
		return
	}
	o.printf("%s\n", o.Styles.ok(r.added))
}

// removeRules takes exactly the rules of r out of the settings again. A
// file Claude Code cannot read either is left as it is.
func removeRules(o setupOpts, r ruleOffer) {
	f, err := loadSettings(o.Settings)
	if err != nil {
		return
	}
	found := false
	var others []string
	err = f.edit(r.list, func(l []json.RawMessage) []json.RawMessage {
		kept := []json.RawMessage{}
		for _, rule := range l {
			if slices.Contains(r.rules, rawString(rule)) {
				found = true
				continue
			}
			kept = append(kept, rule)
			if r.other != nil && r.other(rawString(rule)) {
				others = append(others, rawString(rule))
			}
		}
		if !found {
			return nil
		}
		return kept
	})
	switch {
	case err != nil:
		o.printf("%s\n", o.Styles.warn(r.left))
	case found:
		o.printf("%s\n", o.Styles.ok(r.removed))
	}
	if len(others) > 0 {
		o.printf("%s\n", o.Styles.warn(fmt.Sprintf("Claude Code: left %s in permissions.deny in %s, for a runtime directory other than this one. Take out by hand whatever falar setup added.",
			quotedRules(others), escape(o.Settings))))
	}
}

// quotedRules lists rules, quoted.
func quotedRules(rules []string) string {
	q := make([]string, len(rules))
	for i, rule := range rules {
		q[i] = quote(rule)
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

// edit replaces the permission list name with change's result and writes
// the file, unless change returns nil.
func (f *settingsFile) edit(name string, change func([]json.RawMessage) []json.RawMessage) error {
	l, err := f.s.list(name)
	if err != nil {
		return err
	}
	l = change(l)
	if l == nil {
		return nil
	}
	f.s.setList(name, l)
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

// missingTools returns the allow rules of the read tools permissions.allow
// lacks: none when it allows all of falar's tools, or when deny or ask
// holds any rule for them, which is the user restricting falar.
func (s *settings) missingTools() ([]string, error) {
	for _, name := range []string{"allow", "deny", "ask"} {
		l, err := s.list(name)
		if err != nil {
			return nil, err
		}
		for _, r := range l {
			rule := rawString(r)
			all := rule == serverRule || name == "allow" && rule == serverRule+"__*"
			if all || name != "allow" && strings.HasPrefix(rule, serverRule+"__") {
				return nil, nil
			}
		}
	}
	return s.lacks("allow", readToolRules())
}

// lacks returns those of rules that the permission list name lacks.
func (s *settings) lacks(name string, rules []string) ([]string, error) {
	l, err := s.list(name)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(rules), func(rule string) bool {
		return slices.ContainsFunc(l, func(r json.RawMessage) bool { return rawString(r) == rule })
	}), nil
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
