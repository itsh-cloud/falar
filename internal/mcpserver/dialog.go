package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
	Choices                  []choice
}

// A choice is one answer of a field that has to be answered. None is
// chosen at first, so the client does not send a form nobody touched.
type choice struct{ Value, Title string }

const (
	answerNo   = "no"
	answerYes  = "yes"
	answerStop = "stop"

	// answerYesFor starts a yes that also says which folder it is for.
	answerYesFor = "yes_"
)

// A round is one form of an operation. Confirm names the choice that has to
// be a yes for the step to run; without it the round only shows something,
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
		switch {
		case f.Choices != nil:
			of := make([]map[string]string, len(f.Choices))
			for i, c := range f.Choices {
				of[i] = map[string]string{"const": c.Value, "title": textsafe.Escape(c.Title)}
			}
			p["oneOf"] = of
		case f.Bool:
			p["type"], p["default"] = "boolean", false
		case f.Default != "":
			p["default"] = textsafe.Escape(f.Default)
		}
		b, _ := json.Marshal(p) // nothing that can fail to encode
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
		if f.Choices != nil && !slices.ContainsFunc(f.Choices, func(c choice) bool { return c.Value == v }) {
			return answer{}, errAnswer
		}
		a.Values[f.Name] = v
	}
	if _, ok := a.Values[r.Confirm]; !ok {
		return answer{}, errAnswer
	}
	d := a.text(r.Confirm)
	a.Run, a.Stop = d == answerYes || strings.HasPrefix(d, answerYesFor), d == answerStop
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
			out.Text = textReadOut
		}
		return nil, out, nil
	}
	r, ok := askRound(o.view)
	if !ok {
		return t.unanswered(ctx, o.prepared)
	}
	// Of an expired answer only a stop still means something.
	ans, err := readAnswer(answers, r)
	if err != nil || expired && !ans.Stop {
		return t.unanswered(ctx, o.prepared)
	}
	if ans.Run && t.harnessSurface().HooksFound {
		return t.uncounted(ctx, o.prepared, textHookSince)
	}
	if ans.Run {
		return t.run(ctx, req, st, o, ans)
	}
	d := daemon.OpDecline{Stop: ans.Stop, Cancel: ans.Cancel}
	if d.Stop {
		d.Session = t.session().ID
	}
	if err := t.c.DeclineOp(ctx, st.Op, d); err != nil {
		var e *daemonclient.Error
		if ans.Stop && errors.As(err, &e) && e.Text == daemon.TextNoOp { // the stop itself was taken
			t.dialogs.release(st.Op)
			return nil, opOut{Status: opOver, Text: textOverCause + " " + t.textDeclined(true)}, nil
		}
		return t.notTaken(ctx, o, err)
	}
	if ans.Cancel && daemon.OpWaitsAfterCancel(st.Kind) {
		return t.unanswered(ctx, o.prepared)
	}
	t.dialogs.release(st.Op)
	return nil, opOut{Status: opDeclined, Text: t.textDeclined(ans.Stop)}, nil
}

// run confirms the operation of o with ans and shows what only the person
// may see of the outcome.
func (t *tools) run(ctx context.Context, req *mcp.CallToolRequest, st dialogState, o dialogOp, ans answer) (*mcp.CallToolResult, opOut, error) {
	c, invalid := confirmation(o.view, ans)
	if invalid != "" {
		return t.uncounted(ctx, o.prepared, fmt.Sprintf("The user's answer was not a valid %s, so nothing was changed.", invalid))
	}
	a, err := t.admin()
	if err != nil {
		return t.unanswered(ctx, o.prepared)
	}
	res, err := a.ConfirmOp(ctx, st.Op, c)
	if err != nil {
		return t.notTaken(ctx, o, err)
	}
	if res.Approving != nil {
		t.dialogs.set(st.Op, func(o *dialogOp) { o.approving = res.Approving })
		st.Step = 2
		return t.show(ctx, req, st, codeRound(*res.Approving))
	}
	out, err := outcome(o.view, c, res)
	r, ok := outcomeRound(o.view, res)
	if err != nil || !ok {
		t.dialogs.release(st.Op)
		return nil, out, err
	}
	t.dialogs.set(st.Op, func(o *dialogOp) { o.done, o.last = &out, r })
	st.Step, st.Exp = 2, t.dialogs.box.now().Add(shownFor).Unix()
	return t.show(ctx, req, st, r)
}

// unanswered ends the dialog of p without an answer the daemon took. p goes
// on waiting for its code, unless the daemon says that it is over.
func (t *tools) unanswered(ctx context.Context, p daemon.OpPrepared) (*mcp.CallToolResult, opOut, error) {
	if waits, err := t.c.OpWaits(ctx, t.session().ID, p.ID); err != nil || waits {
		return t.leave(p)
	}
	return t.over(p)
}

// textHookSince says why a yes did not count although the dialog was shown.
const textHookSince = "The user's yes did not count: a hook that can answer dialogs was added while this one was open."

// uncounted is unanswered for an answer that did not count, and says why.
func (t *tools) uncounted(ctx context.Context, p daemon.OpPrepared, why string) (*mcp.CallToolResult, opOut, error) {
	res, out, err := t.unanswered(ctx, p)
	if out.Status == opPending {
		out.Text += " " + why
	}
	return res, out, err
}

// over ends the dialog of p, which had ended before the answer to it came.
func (t *tools) over(p daemon.OpPrepared) (*mcp.CallToolResult, opOut, error) {
	o, _ := t.dialogs.get(p.ID)
	t.dialogs.release(p.ID)
	return nil, opOut{Status: opOver, Text: textOver(o.view.Kind)}, nil
}

// notTaken ends the dialog of o after the daemon failed an answer to it
// with err. On the admin socket 403 and 404 can also come from a daemon
// that was replaced meanwhile, so the socket this process prepared the
// operation on says whether it still waits.
func (t *tools) notTaken(ctx context.Context, o dialogOp, err error) (*mcp.CallToolResult, opOut, error) {
	var e *daemonclient.Error
	if errors.As(err, &e) && e.Text == daemon.TextOpChanged {
		return t.over(o.prepared)
	}
	if waits, werr := t.c.OpWaits(ctx, t.session().ID, o.prepared.ID); werr != nil || waits {
		return t.leave(o.prepared)
	}
	switch {
	case e != nil && (e.Status == http.StatusForbidden || e.Status == http.StatusNotFound), errors.Is(err, daemonclient.ErrOldDaemon):
		return t.over(o.prepared)
	case e != nil:
		err = opErr(err)
	default: // the answer may have been taken before the connection broke
		_, err = outcome(o.view, daemon.OpConfirm{}, daemon.OpResult{})
	}
	t.dialogs.release(o.prepared.ID)
	return nil, opOut{}, err
}
