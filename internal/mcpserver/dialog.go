package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/textsafe"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// opsAdmin is the part of the admin socket falar mcp uses, and only for an
// operation of its own session.
type opsAdmin interface {
	OpView(ctx context.Context, ref string) (daemon.OpView, error)
	ConfirmOp(ctx context.Context, id string, r daemon.OpConfirm) (daemon.OpResult, error)
}

// A field is one input of a form. Its Name reaches the model when a client
// rejects the form, so names are fixed words that say nothing of the
// operation.
type field struct {
	Name, Title, Description string
	Bool                     bool
	Default                  string // of a text field; a boolean starts as no
}

// A round is one form of an operation. Confirm names the field that has to
// be yes for the step to run; without it the round only shows something,
// and any answer ends it.
type round struct {
	Key     string // <kind>.<step>, the key its answer has to come under
	Message string
	Fields  []field
	Confirm string
}

func roundKey(kind string, step int) string { return fmt.Sprintf("%s.%d", kind, step) }

// params is the form of r. The message is escaped where it is composed,
// since its lines are its own.
func (r round) params() *mcp.ElicitParams {
	var props bytes.Buffer
	for i, f := range r.Fields {
		p := map[string]any{"type": "string", "title": textsafe.Escape(f.Title), "description": textsafe.Escape(f.Description)}
		if f.Bool {
			p["type"], p["default"] = "boolean", false
		} else if f.Default != "" {
			p["default"] = textsafe.Escape(f.Default)
		}
		b, _ := json.Marshal(p) // strings and booleans only
		if i > 0 {
			props.WriteByte(',')
		}
		fmt.Fprintf(&props, "%q:%s", f.Name, b)
	}
	required := ""
	if r.Confirm != "" {
		required = fmt.Sprintf(`,"required":[%q]`, r.Confirm)
	}
	// Written by hand, since a map would lose the order of the fields.
	schema := fmt.Sprintf(`{"type":"object","properties":{%s}%s}`, &props, required)
	return &mcp.ElicitParams{Mode: "form", Message: r.Message, RequestedSchema: json.RawMessage(schema)}
}

// head opens every dialog: the operation in fixed words, who asks, and the
// session that prepared it, its directory first.
func head(v daemon.OpView) string {
	s := fmt.Sprintf("falar: %s\n"+
		"This request comes from the MCP server \"plugin:falar:falar\". falar never asks for an invite, a fingerprint or a code in the chat.\n"+
		"Prepared by the agent session in %s (%s) at %s\n"+
		"Session name your agent set: %s\n",
		daemon.OpTitle(v.Kind), textsafe.Escape(v.SessionDir), textsafe.Escape(v.Harness), v.PreparedAt.Local().Format("15:04:05"), quoted(v.SessionName))
	if v.HolderDir != "" {
		s += fmt.Sprintf("Link held by the session in %s, named %s\n", textsafe.Escape(v.HolderDir), quoted(v.HolderName))
	}
	return s
}

// header is head with the facts of v, and last the strings an agent chose.
func header(v daemon.OpView) string {
	var b strings.Builder
	b.WriteString(head(v))
	for _, f := range v.Facts {
		fmt.Fprintf(&b, "%s: %s\n", textsafe.Escape(f.Label), textsafe.Escape(f.Value))
	}
	for _, f := range v.Chosen {
		fmt.Fprintf(&b, "%s: %s\n", textsafe.Escape(f.Label), quoted(f.Value))
	}
	return b.String()
}

func quoted(s string) string { return `"` + textsafe.Escape(s) + `"` }

func stopField(step int) field {
	return field{Name: fmt.Sprintf("stop%d", step), Bool: true, Title: "Decline and stop asking",
		Description: "Declines, and this session prepares nothing more until you allow it again in a terminal"}
}

// answer is what the person made of a round. One with neither Run nor
// Cancel is a decline.
type answer struct {
	Run, Stop, Cancel bool
	Values            map[string]any
}

func (a answer) text(name string) string { s, _ := a.Values[name].(string); return s }
func (a answer) yes(name string) bool    { b, _ := a.Values[name].(bool); return b }

var errAnswer = errors.New("not an answer to this dialog")

// readAnswer reads the answer to r out of res, without fields r does not
// have.
func readAnswer(res mcp.InputResponseMap, r round) (answer, error) {
	e, ok := res[r.Key].(*mcp.ElicitResult)
	if !ok || e == nil {
		return answer{}, errAnswer
	}
	switch e.Action {
	case "cancel":
		return answer{Cancel: true}, nil
	case "decline":
		return answer{}, nil
	case "accept":
	default:
		return answer{}, errAnswer
	}
	a := answer{Values: map[string]any{}}
	for _, f := range r.Fields {
		v := e.Content[f.Name]
		if v == nil {
			continue
		}
		_, isBool := v.(bool)
		_, isText := v.(string)
		if f.Bool && !isBool || !f.Bool && !isText {
			return answer{}, errAnswer
		}
		a.Values[f.Name] = v
	}
	if _, ok := a.Values[r.Confirm]; !ok {
		return answer{}, errAnswer
	}
	a.Stop = a.yes("stop" + r.Confirm[len(r.Confirm)-1:]) // the same step's
	a.Run = a.yes(r.Confirm) && !a.Stop
	return a, nil
}

// seen reports whether the person confirmed that they saw r, a form that
// only shows something.
func seen(res mcp.InputResponseMap, r round) bool {
	e, ok := res[r.Key].(*mcp.ElicitResult)
	return ok && e != nil && e.Action == "accept" && e.Content[r.Fields[0].Name] == true
}

// multiRound is the first protocol version on which a tool asks by
// returning, and the client calls it again with the answer.
const multiRound = "2026-07-28"

// ask shows r. On newer sessions it returns the result that makes the
// client show it, and the answer comes with the next call. On older ones it
// waits for the answer, at most until until.
func (t *tools) ask(ctx context.Context, req *mcp.CallToolRequest, state string, until time.Time, r round) (*mcp.CallToolResult, mcp.InputResponseMap, error) {
	if req.ProtocolVersion() >= multiRound {
		return &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{r.Key: r.params()}, RequestState: state}, nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(t.dialogs.box.now()))
	defer cancel()
	res, err := req.Session.Elicit(ctx, r.params())
	if err != nil {
		return nil, nil, err
	}
	return nil, mcp.InputResponseMap{r.Key: res}, nil
}

// dialogs are the dialogs of this process, at most one of them open.
type dialogs struct {
	box *stateBox

	mu    sync.Mutex
	open  string // the operation of the open dialog
	until time.Time
	ops   map[string]*dialogOp
}

// dialogOp is an operation this process shows: what the person was shown,
// and the outcome once it ran. Done carries the hint for a person who did
// not see last.
type dialogOp struct {
	prepared daemon.OpPrepared
	view     daemon.OpView
	// approving is what the first step of a device approval returned. Once
	// it is set, the pairing is under way and has to end with a yes or an
	// abort.
	approving *daemon.Approving
	done      *opOut
	last      round // the form that shows the outcome
}

func newDialogs(now func() time.Time) *dialogs {
	return &dialogs{box: newStateBox(now), ops: map[string]*dialogOp{}}
}

// claim opens the dialog of p unless another one is open. A client that
// drops a dialog never says so, so it counts as open until it expires.
func (d *dialogs) claim(p daemon.OpPrepared) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.open != "" && d.box.now().Before(d.until) {
		return false
	}
	d.open, d.until = p.ID, p.ExpiresAt
	d.ops[p.ID] = &dialogOp{prepared: p}
	d.box.prepared(p.ID)
	return true
}

// hold keeps the dialog of op open until until.
func (d *dialogs) hold(op string, until time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.open, d.until = op, until
}

// release ends the dialog of op.
func (d *dialogs) release(op string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.ops, op)
	if d.open == op {
		d.open = ""
	}
}

func (d *dialogs) get(op string) (dialogOp, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	o, ok := d.ops[op]
	if !ok {
		return dialogOp{}, false
	}
	return *o, true
}

func (d *dialogs) set(op string, change func(*dialogOp)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if o, ok := d.ops[op]; ok {
		change(o)
	}
}

// shownFor is how long a round that only shows something waits.
const shownFor = 10 * time.Minute

// confirmOp shows p in a dialog where one reaches the person, and carries
// out what they decide. Everywhere else, and when a dialog ends without a
// decision the daemon takes, p waits for its code.
func (t *tools) confirmOp(ctx context.Context, req *mcp.CallToolRequest, tool string, p daemon.OpPrepared) (*mcp.CallToolResult, opOut, error) {
	if t.admin == nil || !t.surfaceFor(req, p.PermissionMode).verified() || !t.dialogs.claim(p) {
		return nil, pendingOut(p), nil
	}
	a, err := t.admin()
	if err != nil {
		return t.leave(p)
	}
	v, err := a.OpView(ctx, p.ID)
	if err != nil {
		return t.leave(p)
	}
	r, ok := askRound(v)
	if !ok {
		return t.leave(p)
	}
	t.dialogs.set(p.ID, func(o *dialogOp) { o.view = v })
	return t.show(ctx, req, dialogState{Op: p.ID, Step: 1, Tool: tool, Kind: v.Kind, Exp: p.ExpiresAt.Unix()}, r)
}

// leave ends the dialog of p and leaves p waiting for its code.
func (t *tools) leave(p daemon.OpPrepared) (*mcp.CallToolResult, opOut, error) {
	t.dialogs.release(p.ID)
	return nil, pendingOut(p), nil
}

// show shows r and, where the client answers at once, goes on with the
// answer.
func (t *tools) show(ctx context.Context, req *mcp.CallToolRequest, st dialogState, r round) (*mcp.CallToolResult, opOut, error) {
	until := time.Unix(st.Exp, 0)
	t.dialogs.hold(st.Op, until)
	state := t.dialogs.box.seal(st)
	res, answers, _ := t.ask(ctx, req, state, until, r) // a failure is no answer
	if res != nil {
		return res, opOut{}, nil
	}
	return t.answered(ctx, req, st.Tool, state, answers)
}

// resumes reports whether req carries the answer to a dialog.
func resumes(req *mcp.CallToolRequest) bool {
	return req.Params.RequestState != "" || req.Params.InputResponses != nil
}

// resume goes on with the dialog whose answer req carries. The arguments of
// such a call are not read: the operation is the prepared one.
func (t *tools) resume(ctx context.Context, req *mcp.CallToolRequest, tool string) (*mcp.CallToolResult, opOut, error) {
	return t.answered(ctx, req, tool, req.Params.RequestState, req.Params.InputResponses)
}

// answered carries out the answer to the dialog state was sealed for.
func (t *tools) answered(ctx context.Context, req *mcp.CallToolRequest, tool, state string, answers mcp.InputResponseMap) (*mcp.CallToolResult, opOut, error) {
	st, err := t.dialogs.box.open(state, tool)
	expired := errors.Is(err, errStateExpired)
	o, ok := t.dialogs.get(st.Op)
	if err != nil && !expired || !ok || st.Kind != o.view.Kind {
		return nil, opOut{Status: opPending, Text: textUnmatched}, nil
	}
	if o.approving != nil {
		return t.finishApproval(ctx, st.Op, o, answers, expired)
	}
	if o.done != nil { // the round only showed the outcome
		t.dialogs.release(st.Op)
		out := *o.done
		if seen(answers, o.last) {
			out.Text = ""
		}
		return nil, out, nil
	}
	r, ok := askRound(o.view)
	if !ok || expired {
		return t.leave(o.prepared)
	}
	ans, err := readAnswer(answers, r)
	if err != nil {
		return t.leave(o.prepared)
	}
	if ans.Run {
		return t.run(ctx, req, st, o, ans)
	}
	// Closing the dialog leaves a link operation waiting and declines any
	// other, as the daemon has it.
	waits := ans.Cancel && strings.HasPrefix(st.Kind, "link_")
	if err := t.c.DeclineOp(ctx, st.Op, daemon.OpDecline{Stop: ans.Stop, Cancel: ans.Cancel}); err != nil || waits {
		return t.leave(o.prepared)
	}
	t.dialogs.release(st.Op)
	return nil, opOut{Status: opDeclined}, nil
}

// run confirms the operation of o with ans and shows what only the person
// may see of the outcome.
func (t *tools) run(ctx context.Context, req *mcp.CallToolRequest, st dialogState, o dialogOp, ans answer) (*mcp.CallToolResult, opOut, error) {
	c, invalid := confirmation(o.view, ans)
	if invalid != "" {
		res, out, err := t.leave(o.prepared)
		out.Text += fmt.Sprintf(" The user's answer was not a valid %s, so nothing was changed.", invalid)
		return res, out, err
	}
	a, err := t.admin()
	if err != nil {
		return t.leave(o.prepared)
	}
	res, err := a.ConfirmOp(ctx, st.Op, c)
	if err != nil && st.Kind == daemon.OpWithdraw && mayHaveGone(err) {
		t.dialogs.release(st.Op)
		return nil, opOut{}, errors.New(placeholderWithdrawMayHaveGone)
	}
	if err != nil && stillWaits(ctx, a, st.Op, err) {
		return t.leave(o.prepared)
	}
	if err != nil {
		t.dialogs.release(st.Op)
		return nil, opOut{}, opErr(err)
	}
	if res.Approving != nil {
		t.dialogs.set(st.Op, func(o *dialogOp) { o.approving = res.Approving })
		st.Step = 2
		return t.show(ctx, req, st, codeRound(o.view, *res.Approving))
	}
	out, err := outcome(o.view, c, res)
	if err != nil {
		t.dialogs.release(st.Op)
		return nil, opOut{}, err
	}
	r, ok := outcomeRound(o.view, res, out.Link)
	if !ok {
		t.dialogs.release(st.Op)
		return nil, out, nil
	}
	out.Text = unseenHint(o.view.Kind, out.Link)
	t.dialogs.set(st.Op, func(o *dialogOp) { o.done, o.last = &out, r })
	st.Step, st.Exp = 2, t.dialogs.box.now().Add(shownFor).Unix()
	return t.show(ctx, req, st, r)
}

// stillWaits reports whether op may still wait for its code after a
// confirmation failed with err. A daemon that was replaced meanwhile can
// refuse this process or not answer, and says the same of an operation that
// is gone; the code settles which it is.
func stillWaits(ctx context.Context, a opsAdmin, op string, err error) bool {
	var e *daemonclient.Error
	if !errors.As(err, &e) || e.Status == http.StatusForbidden || e.Status == http.StatusNotFound {
		return true
	}
	_, err = a.OpView(ctx, op)
	return err == nil
}
