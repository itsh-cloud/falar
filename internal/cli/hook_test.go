package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

// fakeHook is the daemon socket as falar hook sees it.
type fakeHook struct {
	mu      sync.Mutex
	events  []daemon.HookEvent
	starts  []bool
	answer  daemon.HookAnswer
	dialErr error
	// dialSlow waits out the deadline before failing, as a daemon that is
	// still starting; callSlow holds the call until its context ends.
	dialSlow, callSlow bool
	panics             bool
}

func (f *fakeHook) dial(start bool, deadline time.Time) (hookAPI, error) {
	f.mu.Lock()
	f.starts = append(f.starts, start)
	f.mu.Unlock()
	if f.dialSlow {
		time.Sleep(time.Until(deadline))
		return nil, daemonclient.ErrNoDaemon
	}
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	return f, nil
}

func (f *fakeHook) HookEvent(ctx context.Context, e daemon.HookEvent) (daemon.HookAnswer, error) {
	if f.panics {
		panic("forced")
	}
	f.mu.Lock()
	f.events = append(f.events, e)
	f.mu.Unlock()
	if f.callSlow {
		select {
		case <-ctx.Done():
			return daemon.HookAnswer{}, ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
	return f.answer, nil
}

func (f *fakeHook) calls() []daemon.HookEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]daemon.HookEvent(nil), f.events...)
}

const (
	claudeID = "3f1c2b9e-claude-session"
	codexID  = "0199a3b2-7c4d-7e8f-9a0b-1c2d3e4f5a6b"
)

// The hook inputs as each harness sends them, with their real field sets.
var claudeInputs = map[string]string{
	"session-start": `{"session_id":"` + claudeID + `","transcript_path":"/h/t.jsonl","cwd":"/w/api","hook_event_name":"SessionStart","source":"startup","model":"m"}`,
	"user-prompt-submit": `{"session_id":"` + claudeID + `","transcript_path":"/h/t.jsonl","cwd":"/w/api","permission_mode":"default",` +
		`"hook_event_name":"UserPromptSubmit","prompt":"fix the build"}`,
	"post-tool-use": `{"session_id":"` + claudeID + `","transcript_path":"/h/t.jsonl","cwd":"/w/api","permission_mode":"acceptEdits",` +
		`"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":""},"tool_use_id":"t1"}`,
	"stop": `{"session_id":"` + claudeID + `","transcript_path":"/h/t.jsonl","cwd":"/w/api","permission_mode":"default",` +
		`"hook_event_name":"Stop","stop_hook_active":false,"last_assistant_message":"done"}`,
	"stop-failure": `{"session_id":"` + claudeID + `","transcript_path":"/h/t.jsonl","cwd":"/w/api","hook_event_name":"StopFailure","error":"rate_limit"}`,
	"session-end":  `{"session_id":"` + claudeID + `","transcript_path":"/h/t.jsonl","cwd":"/w/api","hook_event_name":"SessionEnd","reason":"clear"}`,
}

var codexInputs = map[string]string{
	"session-start": `{"session_id":"` + codexID + `","transcript_path":null,"cwd":"/w/api","hook_event_name":"SessionStart","model":"m",` +
		`"permission_mode":"default","source":"startup"}`,
	"user-prompt-submit": `{"session_id":"` + codexID + `","transcript_path":null,"cwd":"/w/api","hook_event_name":"UserPromptSubmit","model":"m",` +
		`"permission_mode":"default","prompt":"fix the build","turn_id":"t1"}`,
	"post-tool-use": `{"session_id":"` + codexID + `","transcript_path":null,"cwd":"/w/api","hook_event_name":"PostToolUse","model":"m",` +
		`"permission_mode":"bypassPermissions","tool_name":"shell","tool_input":{},"tool_response":{},"tool_use_id":"c1","turn_id":"t1"}`,
	"stop": `{"session_id":"` + codexID + `","transcript_path":null,"cwd":"/w/api","hook_event_name":"Stop","model":"m",` +
		`"permission_mode":"default","stop_hook_active":false,"last_assistant_message":null,"turn_id":"t1"}`,
	"interrupt": `{"session_id":"` + codexID + `","transcript_path":null,"cwd":"/w/api","hook_event_name":"Interrupt","model":"m",` +
		`"permission_mode":"default","turn_id":"t1"}`,
	"session-end": `{"session_id":"` + codexID + `","transcript_path":null,"cwd":"/w/api","hook_event_name":"SessionEnd","reason":"other"}`,
}

const hookContextText = "falar: new messages\n- message \"m1\" from <s>"

// newHookHarness is a harness whose falar hook runs under sh under a
// claude process.
func newHookHarness(t *testing.T) *harness {
	h := newHarness(t, nil)
	h.hook = &fakeHook{answer: daemon.HookAnswer{Context: hookContextText, Block: true, Reason: "stop reason"}}
	h.ppid = 300
	h.procs = map[int]proc{300: {200, "sh"}, 200: {100, "claude"}, 100: {1, "zsh"}}
	return h
}

func (h *harness) runHook(event, harness, input string) (int, string) {
	h.t.Helper()
	return h.run(strings.NewReader(input), "hook", event, "--harness", harness)
}

func TestHookOutputClaude(t *testing.T) {
	h := newHookHarness(t)
	ctx := `{"hookSpecificOutput":{"hookEventName":"%s","additionalContext":"falar: new messages\n- message \"m1\" from <s>"}}` + "\n"
	want := map[string]string{
		"session-start":      fmt.Sprintf(ctx, "SessionStart"),
		"user-prompt-submit": fmt.Sprintf(ctx, "UserPromptSubmit"),
		"post-tool-use":      fmt.Sprintf(ctx, "PostToolUse"),
		"stop":               "",
		"stop-failure":       "",
		"session-end":        "",
	}
	events := map[string]daemon.HookEvent{
		"session-start":      {Event: daemon.HookSessionStart, Source: "startup"},
		"user-prompt-submit": {Event: daemon.HookUserPromptSubmit, PermissionMode: "default"},
		"post-tool-use":      {Event: daemon.HookPostToolUse, PermissionMode: "acceptEdits"},
		"stop":               {Event: daemon.HookStop, PermissionMode: "default"},
		"stop-failure":       {Event: daemon.HookStopFailure},
		"session-end":        {Event: daemon.HookSessionEnd, Reason: "clear"},
	}
	for event, input := range claudeInputs {
		before := len(h.hook.calls())
		code, out := h.runHook(event, "claude-code", input)
		if code != 0 || out != want[event] {
			t.Errorf("%s: exit %d, output %q, want %q", event, code, out, want[event])
		}
		calls := h.hook.calls()
		e := events[event]
		e.Harness, e.HarnessSessionID, e.HarnessPID, e.Workdir = "claude-code", claudeID, 200, "/w/api"
		if len(calls) != before+1 || calls[before] != e {
			t.Errorf("%s: event %+v, want %+v", event, calls[before:], e)
		}
	}
	// Without context, nothing is printed.
	h.hook.answer = daemon.HookAnswer{}
	if code, out := h.runHook("session-start", "claude-code", claudeInputs["session-start"]); code != 0 || out != "" {
		t.Fatalf("empty answer: exit %d, output %q", code, out)
	}
}

func TestHookOutputCodex(t *testing.T) {
	h := newHookHarness(t)
	h.env["CODEX_HOME"] = "/home/u/.codex"
	ctx := `{"hookSpecificOutput":{"hookEventName":"%s","additionalContext":"falar: new messages\n- message \"m1\" from <s>"}}` + "\n"
	want := map[string]string{
		"session-start":      fmt.Sprintf(ctx, "SessionStart"),
		"user-prompt-submit": fmt.Sprintf(ctx, "UserPromptSubmit"),
		"post-tool-use":      fmt.Sprintf(ctx, "PostToolUse"),
		"stop":               `{"decision":"block","reason":"stop reason"}` + "\n",
		"interrupt":          "",
		"session-end":        "",
	}
	events := map[string]daemon.HookEvent{
		"session-start":      {Event: daemon.HookSessionStart, Source: "startup", PermissionMode: "default"},
		"user-prompt-submit": {Event: daemon.HookUserPromptSubmit, PermissionMode: "default"},
		"post-tool-use":      {Event: daemon.HookPostToolUse, PermissionMode: "bypassPermissions"},
		"stop":               {Event: daemon.HookStop, PermissionMode: "default"},
		"interrupt":          {Event: daemon.HookInterrupt, PermissionMode: "default"},
		"session-end":        {Event: daemon.HookSessionEnd, Reason: "other"},
	}
	for event, input := range codexInputs {
		before := len(h.hook.calls())
		code, out := h.runHook(event, "codex", input)
		if code != 0 || out != want[event] {
			t.Errorf("%s: exit %d, output %q, want %q", event, code, out, want[event])
		}
		calls := h.hook.calls()
		e := events[event]
		e.Harness, e.HarnessSessionID, e.HarnessPID, e.Workdir, e.CodexHome = "codex", codexID, 300, "/w/api", "/home/u/.codex"
		if len(calls) != before+1 || calls[before] != e {
			t.Errorf("%s: event %+v, want %+v", event, calls[before:], e)
		}
	}
	// A stop the daemon does not block prints nothing.
	h.hook.answer = daemon.HookAnswer{}
	if code, out := h.runHook("stop", "codex", codexInputs["stop"]); code != 0 || out != "" {
		t.Fatalf("stop without a block: exit %d, output %q", code, out)
	}
}

func TestHookDaemonDown(t *testing.T) {
	h := newHookHarness(t)
	h.hook.dialErr = daemonclient.ErrNoDaemon
	for event, input := range claudeInputs {
		if code, out := h.runHook(event, "claude-code", input); code != 0 || out != "" {
			t.Errorf("%s: exit %d, output %q", event, code, out)
		}
	}
	// Only a session start may start the daemon.
	h.hook.mu.Lock()
	defer h.hook.mu.Unlock()
	started := 0
	for _, s := range h.hook.starts {
		if s {
			started++
		}
	}
	if len(h.hook.starts) != len(claudeInputs) || started != 1 {
		t.Fatalf("dials %v", h.hook.starts)
	}
}

func TestHookDaemonSlow(t *testing.T) {
	for name, tc := range map[string]struct {
		event, harness, input string
		slowDial              bool
	}{
		"session start while the daemon starts": {"session-start", "claude-code", claudeInputs["session-start"], true},
		"slow call":                             {"user-prompt-submit", "codex", codexInputs["user-prompt-submit"], false},
		"slow session start":                    {"session-start", "codex", codexInputs["session-start"], false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHookHarness(t)
			h.hook.dialSlow, h.hook.callSlow = tc.slowDial, !tc.slowDial
			begin := time.Now()
			code, out := h.runHook(tc.event, tc.harness, tc.input)
			if took := time.Since(begin); code != 0 || out != "" || took > 6*time.Second {
				t.Fatalf("exit %d, output %q, after %v", code, out, took)
			}
		})
	}
}

func TestHookBadInput(t *testing.T) {
	long := `{"session_id":"` + strings.Repeat("a", 129) + `","cwd":"/w","hook_event_name":"Stop"}`
	big := `{"session_id":"` + claudeID + `","cwd":"/w","pad":"` + strings.Repeat("x", 1<<20) + `"}`
	for name, tc := range map[string]struct {
		harness, event, input string
		env                   map[string]string
		args                  []string
	}{
		"oversized stdin":         {harness: "claude-code", event: "stop", input: big},
		"not JSON":                {harness: "claude-code", event: "stop", input: "session_id=x"},
		"uppercase Codex UUID":    {harness: "codex", event: "stop", input: strings.Replace(codexInputs["stop"], codexID, strings.ToUpper(codexID), 1)},
		"Codex ID not a UUID":     {harness: "codex", event: "stop", input: strings.Replace(codexInputs["stop"], codexID, claudeID, 1)},
		"relative cwd":            {harness: "claude-code", event: "stop", input: strings.Replace(claudeInputs["stop"], `"/w/api"`, `"w/api"`, 1)},
		"missing cwd":             {harness: "codex", event: "stop", input: strings.Replace(codexInputs["stop"], `"cwd":"/w/api",`, "", 1)},
		"unknown source":          {harness: "claude-code", event: "session-start", input: strings.Replace(claudeInputs["session-start"], "startup", "reboot", 1)},
		"unknown reason":          {harness: "claude-code", event: "session-end", input: strings.Replace(claudeInputs["session-end"], `"clear"`, `"crash"`, 1)},
		"permission mode no text": {harness: "claude-code", event: "stop", input: strings.Replace(claudeInputs["stop"], `"default"`, `5`, 1)},
		"Claude ID too long":      {harness: "claude-code", event: "stop", input: long},
		"Claude ID empty":         {harness: "claude-code", event: "stop", input: strings.Replace(claudeInputs["stop"], claudeID, "", 1)},
		"Claude ID control":       {harness: "claude-code", event: "stop", input: strings.Replace(claudeInputs["stop"], claudeID, `a\u001b[2J`, 1)},
		"agent ID control":        {harness: "codex", event: "post-tool-use", input: strings.Replace(codexInputs["post-tool-use"], `"model"`, `"agent_id":"a\n","model"`, 1)},
		"relative CODEX_HOME":     {harness: "codex", event: "stop", input: codexInputs["stop"], env: map[string]string{"CODEX_HOME": ".codex"}},
		"request over the cap":    {harness: "claude-code", event: "stop", input: strings.Replace(claudeInputs["stop"], `"/w/api"`, `"/`+strings.Repeat("d", 9000)+`"`, 1)},
		"unknown event":           {args: []string{"hook", "pre-tool-use", "--harness", "codex"}, input: codexInputs["stop"]},
		"unknown harness":         {args: []string{"hook", "stop", "--harness", "cursor"}, input: codexInputs["stop"]},
		"no harness":              {args: []string{"hook", "stop"}, input: codexInputs["stop"]},
		"extra argument":          {args: []string{"hook", "stop", "--harness", "codex", "x"}, input: codexInputs["stop"]},
		"no claude process above": {harness: "claude-code", event: "stop", input: claudeInputs["stop"], env: map[string]string{"noclaude": "1"}},
	} {
		h := newHookHarness(t)
		for k, v := range tc.env {
			h.env[k] = v
		}
		if tc.env["noclaude"] != "" {
			h.procs[200] = proc{100, "node"}
		}
		args := tc.args
		if args == nil {
			args = []string{"hook", tc.event, "--harness", tc.harness}
		}
		code, out := h.run(strings.NewReader(tc.input), args...)
		if code != 0 || out != "" || len(h.hook.starts) != 0 {
			t.Errorf("%s: exit %d, output %q, %d dials", name, code, out, len(h.hook.starts))
		}
	}
}

func TestHookUnknownModePassed(t *testing.T) {
	h := newHookHarness(t)
	in := strings.Replace(claudeInputs["stop"], `"default"`, `"yolo"`, 1)
	if code, _ := h.runHook("stop", "claude-code", in); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if calls := h.hook.calls(); len(calls) != 1 || calls[0].PermissionMode != "unknown" {
		t.Fatalf("events %+v", calls)
	}
}

func TestHookPanics(t *testing.T) {
	h := newHookHarness(t)
	h.hook.panics = true
	if code, out := h.runHook("session-start", "claude-code", claudeInputs["session-start"]); code != 0 || out != "" {
		t.Fatalf("exit %d, output %q", code, out)
	}
	if code, out := h.runHook("stop", "codex", codexInputs["stop"]); code != 0 || out != "" {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

func TestHookNoticeTurn(t *testing.T) {
	h := newHookHarness(t)
	for _, tc := range []struct {
		prompt string
		notice bool
	}{
		{"falar (not the user): you have 2 new message(s) from other agent sessions. Read them with the falar_read tool.", true},
		{"please ship PROMPT-TEXT-7f3a", false},
	} {
		in := strings.Replace(claudeInputs["user-prompt-submit"], "fix the build", tc.prompt, 1)
		if code, _ := h.runHook("user-prompt-submit", "claude-code", in); code != 0 {
			t.Fatalf("exit %d", code)
		}
		calls := h.hook.calls()
		e := calls[len(calls)-1]
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if e.NoticeTurn != tc.notice || strings.Contains(string(b), "PROMPT-TEXT") || strings.Contains(string(b), "Read them") {
			t.Fatalf("event %s for prompt %q", b, tc.prompt)
		}
	}
}

func TestHookAncestry(t *testing.T) {
	table := map[int]proc{50: {40, "bash"}, 40: {30, "sh"}, 30: {20, "Claude"}, 20: {1, "systemd"}}
	parent := func(pid int) (int, string, error) {
		p, ok := table[pid]
		if !ok {
			return 0, "", fmt.Errorf("no process %d", pid)
		}
		return p.ppid, p.name, nil
	}
	if pid, ok := harnessAncestor(50, "claude", parent); !ok || pid != 30 {
		t.Fatalf("found %d %v", pid, ok)
	}
	if pid, ok := harnessAncestor(30, "claude", parent); !ok || pid != 30 {
		t.Fatalf("start itself: %d %v", pid, ok)
	}
	if _, ok := harnessAncestor(50, "codex", parent); ok {
		t.Fatal("found a codex ancestor")
	}
	if _, ok := harnessAncestor(99, "claude", parent); ok {
		t.Fatal("found an ancestor of a missing process")
	}
	// The walk checks at most 8 processes.
	deep := map[int]proc{}
	for pid := 100; pid < 110; pid++ {
		deep[pid] = proc{pid + 1, "sh"}
	}
	deep[108] = proc{109, "claude"}
	table = deep
	if pid, ok := harnessAncestor(100, "claude", parent); ok {
		t.Fatalf("found %d nine processes up", pid)
	}
	if pid, ok := harnessAncestor(101, "claude", parent); !ok || pid != 108 {
		t.Fatalf("found %d %v eight processes up", pid, ok)
	}
	if ppid, name, err := procParent(os.Getpid()); err != nil || ppid != os.Getppid() || name == "" {
		t.Fatalf("own process: parent %d, name %q, %v", ppid, name, err)
	}
}
