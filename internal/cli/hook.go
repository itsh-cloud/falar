package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
)

const (
	// hookTimeout covers the daemon start and the call, inside the 10 s
	// the plugins give most hooks. Codex clamps SessionEnd and Interrupt
	// to 3 s, so it may cut those short; they answer with nothing anyway.
	hookTimeout = 5 * time.Second
	// maxHookInput bounds what falar hook reads of the harness's input.
	maxHookInput = 1 << 20
	// noticeMarker starts the wake notice, so a prompt holding it is a
	// turn the notice started.
	noticeMarker = "falar (not the user)"
)

// hookEvents maps the argument of falar hook to the daemon's event and the
// harness's own event name.
var hookEvents = map[string]struct{ event, name string }{
	"session-start":      {daemon.HookSessionStart, "SessionStart"},
	"user-prompt-submit": {daemon.HookUserPromptSubmit, "UserPromptSubmit"},
	"post-tool-use":      {daemon.HookPostToolUse, "PostToolUse"},
	"stop":               {daemon.HookStop, "Stop"},
	"stop-failure":       {daemon.HookStopFailure, "StopFailure"},
	"interrupt":          {daemon.HookInterrupt, "Interrupt"},
	"session-end":        {daemon.HookSessionEnd, "SessionEnd"},
}

// hookAPI is the part of the daemon socket falar hook uses.
type hookAPI interface {
	HookEvent(context.Context, daemon.HookEvent) (daemon.HookAnswer, error)
}

// hookInput is the part of a harness's hook input falar uses; the rest is
// ignored.
type hookInput struct {
	SessionID      string `json:"session_id"`
	Cwd            string `json:"cwd"`
	Source         string `json:"source"`
	Reason         string `json:"reason"`
	PermissionMode string `json:"permission_mode"`
	AgentID        string `json:"agent_id"`
	StopHookActive bool   `json:"stop_hook_active"`
	Prompt         string `json:"prompt"`
}

// hook runs falar hook EVENT --harness HARNESS. Whatever goes wrong, it
// prints nothing and lets the command exit 0, so the harness carries on.
func (c *CLI) hook(ctx context.Context, args []string) {
	defer func() { _ = recover() }()
	if out := c.hookAnswer(ctx, args); out != nil {
		_, _ = c.Out.Write(out)
	}
}

// hookAnswer returns what falar hook prints, or nil for nothing.
func (c *CLI) hookAnswer(ctx context.Context, args []string) []byte {
	if len(args) != 3 || args[1] != "--harness" {
		return nil
	}
	ev, ok := hookEvents[args[0]]
	harness := args[2]
	if !ok || (harness != api.HarnessClaudeCode && harness != api.HarnessCodex) || c.HookDaemon == nil {
		return nil
	}
	deadline := time.Now().Add(hookTimeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	raw, ok := readLimited(ctx, c.In, maxHookInput)
	if !ok {
		return nil
	}
	e, ok := c.hookEvent(raw, ev.event, harness)
	if !ok {
		return nil
	}
	// The daemon refuses bodies over its cap for small requests.
	if b, err := json.Marshal(e); err != nil || len(b) > daemon.MaxLocalSmall {
		return nil
	}
	d, err := c.HookDaemon(e.Event == daemon.HookSessionStart, deadline)
	if err != nil {
		return nil
	}
	a, err := d.HookEvent(ctx, e)
	if err != nil {
		return nil
	}
	return hookOutput(harness, e.Event, ev.name, a)
}

// readLimited reads r to its end unless it holds more than limit bytes or
// ctx ends first.
func readLimited(ctx context.Context, r io.Reader, limit int64) ([]byte, bool) {
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := io.ReadAll(io.LimitReader(r, limit+1))
		ch <- result{b, err}
	}()
	select {
	case res := <-ch:
		return res.b, res.err == nil && int64(len(res.b)) <= limit
	case <-ctx.Done():
		return nil, false
	}
}

// hookEvent checks the harness's input and turns it into the daemon's
// event. Anything invalid drops the event, except an unknown permission
// mode, which is passed on as unknown.
func (c *CLI) hookEvent(raw []byte, event, harness string) (daemon.HookEvent, bool) {
	var in hookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return daemon.HookEvent{}, false
	}
	e := daemon.HookEvent{Event: event, Harness: harness, HarnessSessionID: in.SessionID, Workdir: in.Cwd,
		Source: in.Source, Reason: in.Reason, PermissionMode: in.PermissionMode, AgentID: in.AgentID,
		StopHookActive: in.StopHookActive}
	if harness == api.HarnessCodex {
		// Codex runs every thread in one host process, so its PID tells
		// nothing about the session.
		e.HarnessPID = c.Getppid()
		e.CodexHome = c.Getenv("CODEX_HOME")
	} else {
		pid, ok := harnessAncestor(c.Getppid(), "claude", c.Parent)
		if !ok {
			return daemon.HookEvent{}, false
		}
		e.HarnessPID = pid
	}
	if daemon.CheckHook(&e) != nil {
		return daemon.HookEvent{}, false
	}
	if event == daemon.HookUserPromptSubmit {
		e.NoticeTurn = strings.Contains(in.Prompt, noticeMarker)
	}
	return e, true
}

type hookContext struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}

// hookOutput renders the daemon's answer as the harness expects it. Only
// session starts, prompts and tool results carry context, and only a
// Codex stop blocks.
func hookOutput(harness, event, name string, a daemon.HookAnswer) []byte {
	var v any
	switch event {
	case daemon.HookSessionStart, daemon.HookUserPromptSubmit, daemon.HookPostToolUse:
		if a.Context != "" {
			v = struct {
				Out hookContext `json:"hookSpecificOutput"`
			}{hookContext{name, a.Context}}
		}
	case daemon.HookStop:
		if harness == api.HarnessCodex && a.Block && a.Reason != "" {
			v = struct {
				Decision string `json:"decision"`
				Reason   string `json:"reason"`
			}{"block", a.Reason}
		}
	}
	if v == nil {
		return nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return b.Bytes()
}
