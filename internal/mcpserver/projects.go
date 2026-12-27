package mcpserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/internal/textsafe"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	toolProjectChange = "falar_project_change"

	// projectShow is the command that shows the user an invite nobody has
	// redeemed and the fingerprint of a redemption.
	projectShow = "falar project show"

	// projectSend is what falar_send says of projects.
	projectSend = "With project, to is one of: a session of the other person, when you know who should get it; free, for a task any one of them can take: exactly one gets it; " +
		"all, for news every session there should know: it wakes nobody, and no reply is expected. sent_to names who got it. "
)

// projectOut is a project of this session. Detail says in falar's words why
// no message can go over it now.
type projectOut struct {
	Project  string              `json:"project"`
	State    string              `json:"state"`
	Detail   string              `json:"detail,omitempty"`
	FilesOut bool                `json:"files_out"`
	Sessions []projectSessionOut `json:"sessions"`
}

// projectSessionOut is a session of the other side; Name is their text.
type projectSessionOut struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Since   string `json:"since,omitempty"`
	CanWake bool   `json:"can_wake"`
}

// projects lists the projects of this session, and says so when they could
// not be read. A daemon without projects has none.
func (t *tools) projects(ctx context.Context) (out []projectOut, failed string) {
	list, err := t.c.SessionProjects(ctx, t.session().ID)
	var e *daemonclient.Error
	if errors.Is(err, daemonclient.ErrOldDaemon) || errors.As(err, &e) && e.Status == http.StatusNotImplemented {
		return nil, ""
	}
	if err != nil {
		return nil, "The projects of this session could not be read: " + sentence(toolErr(err).Error())
	}
	for _, p := range list {
		po := projectOut{Project: p.Label, State: p.State, Detail: projectDetail(p), FilesOut: p.FilesOut, Sessions: make([]projectSessionOut, 0, len(p.Sessions))}
		for _, s := range p.Sessions {
			so := projectSessionOut{ID: s.ID, Name: s.Name, Status: s.Status, CanWake: s.CanWake}
			if !s.Since.IsZero() {
				so.Since = localTime(s.Since)
			}
			po.Sessions = append(po.Sessions, so)
		}
		out = append(out, po)
	}
	return out, ""
}

// projectErr is err, the failure of a call about projects, or ErrOldDaemon
// when the daemon has no projects: one of an earlier release calls a request
// with fields or a kind it does not know malformed.
func (t *tools) projectErr(ctx context.Context, err error) error {
	var e *daemonclient.Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest {
		return err
	}
	if _, perr := t.c.SessionProjects(ctx, t.session().ID); errors.Is(perr, daemonclient.ErrOldDaemon) {
		return perr
	}
	return err
}

// projectDetail says why nothing can be sent over p, or "" when it can.
func projectDetail(p daemon.SessionProject) string {
	switch {
	case p.Hidden:
		return "Your user or you took this session out of its projects, so it neither sends nor gets messages. Only your user can undo that, in a terminal."
	case p.Restart:
		return "This session takes part once your user has restarted it."
	}
	switch p.State {
	case daemon.ProjectActive:
		return ""
	case daemon.ProjectPaused:
		if p.Paused == daemon.ProjectPausedOther {
			return "Paused, because the other person's account has more project links than its plan allows. Messages can be sent again once they change that."
		}
		return "Paused, because the account has more project links than its plan allows. Your user sees with falar project in a terminal what to do."
	case daemon.ProjectInvited:
		return "Waits for the invite to be redeemed."
	case daemon.ProjectRedeemed:
		if p.Side == 0 {
			return "Waits for your user to accept it."
		}
		return "Waits for the other person to accept it."
	case daemon.ProjectJoining:
		return "This machine joins once another machine of the account in the project is online and adds it."
	case daemon.ProjectEnded:
		return "It has ended."
	}
	return "Not active yet."
}

// projectNote says in fixed words whom a message over a project was for.
func projectNote(how string, others int) string {
	switch how {
	case daemon.ProjectHowSession:
		return "Sent to this session by its name."
	case daemon.ProjectHowFree:
		return "Sent to one session that was free: only this one has it."
	case daemon.ProjectHowAll:
		who := "every session of the project"
		if others > 0 {
			who += "; " + daemon.Plural(others, "other session has", "other sessions have") + " it too"
		}
		return "Sent to " + who + ". No reply is expected unless it asks for one."
	}
	return ""
}

// projectWarnings keeps the warnings about projects that this session takes
// part in, as the others name projects it has no part in. One that waits for
// the user names no command.
func (t *tools) projectWarnings(ctx context.Context, ws []daemon.Warning) []daemon.Warning {
	about := func(w daemon.Warning) bool {
		// The relay as the subject means no project.
		return strings.HasPrefix(w.Kind, "project_") && w.Subject != "relay" || strings.HasPrefix(w.Detail, daemon.TextProjectSendRefused)
	}
	if !slices.ContainsFunc(ws, about) {
		return ws
	}
	list, _ := t.c.SessionProjects(ctx, t.session().ID) // without the list no project is known to be this session's
	out := make([]daemon.Warning, 0, len(ws))
	for _, w := range ws {
		if about(w) {
			id, _, _ := strings.Cut(w.Subject, "/") // before a member's
			i := slices.IndexFunc(list, func(p daemon.SessionProject) bool { return p.ID == id && !p.Hidden && !p.Restart })
			if i < 0 {
				continue
			}
			if w.Kind == kindProjectPending {
				w.Detail = fmt.Sprintf("project %q was redeemed by the other person; ask the user whether to accept it", list[i].Label)
			}
		}
		out = append(out, w)
	}
	return out
}

type hideOut struct {
	Text   string `json:"text"`
	Unread int    `json:"unread"`
	Notice string `json:"notice,omitempty"`
}

// projectHide takes this session out of its projects. No tool undoes it.
func (t *tools) projectHide(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, hideOut, error) {
	if err := t.bind(ctx, req); err != nil {
		return nil, hideOut{}, err
	}
	if err := t.c.HideFromProjects(ctx, t.session().ID); err != nil {
		return nil, hideOut{}, toolErr(err)
	}
	out := hideOut{Text: fmt.Sprintf("This session is out of its projects. Only the user can undo that, with falar project unhide %s in a terminal of their own.", t.session().ID)}
	out.Unread, out.Notice = t.unreadOrPaused(ctx)
	return nil, out, nil
}

type projectChangeIn struct {
	Action  string `json:"action" jsonschema:"invite, redeem, accept, add, scope or end"`
	Label   string `json:"label,omitempty" jsonschema:"for invite and redeem: the label you propose for the new project, 1 to 32 letters, digits, spaces, dots, underscores or dashes; your user can choose another"`
	Project string `json:"project,omitempty" jsonschema:"for accept, scope and end: the project's label from falar_sessions; for add: the label or ID your user named"`
	Folder  string `json:"folder,omitempty" jsonschema:"for invite, redeem and add: repository to propose the whole repository, or folder for only this session's folder; left out, your user chooses"`
	FilesIn *bool  `json:"files_in,omitempty" jsonschema:"for redeem, add and scope: whether you propose that the other person may send files to this machine; left out, scope keeps the current value and the others propose no"`
	Wake    *bool  `json:"wake,omitempty" jsonschema:"for redeem, add and scope: whether you propose that messages wake idle sessions on this machine; left out, scope keeps the current value and the others propose no"`
}

// projectActions are the actions of falar_project_change. An action takes a
// project or a label, and a proposed folder or scope only with those set.
var projectActions = map[string]struct {
	kind                   string
	project, folder, scope bool
	takes                  string
}{
	"invite": {daemon.OpProjectInvite, false, true, false, "invite takes label and folder; your user chooses what to let in when they accept"},
	"redeem": {daemon.OpProjectRedeem, false, true, true, "redeem takes label, folder, files_in and wake"},
	"accept": {daemon.OpProjectAccept, true, false, false, "accept takes only project; your user chooses what to let in"},
	"add":    {daemon.OpProjectAdd, true, true, true, "add takes project, folder, files_in and wake"},
	"scope":  {daemon.OpProjectScope, true, false, true, "scope takes project and at least one of files_in and wake"},
	"end":    {daemon.OpProjectEnd, true, false, false, "end takes only project"},
}

// projectChange prepares a project operation. It takes effect only once the
// user confirms it.
func (t *tools) projectChange(ctx context.Context, req *mcp.CallToolRequest, in projectChangeIn) (*mcp.CallToolResult, opOut, error) {
	act, ok := projectActions[in.Action]
	switch {
	case resumes(req): // the arguments are not read
	case !ok:
		return nil, opOut{}, errors.New("action is one of invite, redeem, accept, add, scope and end")
	case act.project != (in.Project != ""), act.project == (in.Label != ""), !act.folder && in.Folder != "",
		!act.scope && (isOn(in.FilesIn) || isOn(in.Wake)), act.kind == daemon.OpProjectScope && in.FilesIn == nil && in.Wake == nil:
		return nil, opOut{}, errors.New(act.takes)
	case in.Folder != "" && in.Folder != daemon.ProjectWholeRepository && in.Folder != daemon.ProjectOneFolder:
		return nil, opOut{}, errors.New("folder is repository or folder")
	}
	p := daemon.OpParams{Label: in.Label, Project: in.Project, Folder: in.Folder}
	if act.scope {
		p.Files, p.Wake = in.FilesIn, in.Wake
	}
	return t.prepareOrResume(ctx, req, toolProjectChange, act.kind, p)
}

// askProject completes r, the first form of a project operation, or returns
// false when v has no form or lacks a fact the form states. The person says
// which folder a new project covers with their yes, so that no folder is
// taken without one.
func askProject(v daemon.OpView, r round) (round, bool) {
	label := field{Name: "label1", Title: "Label for this project", Description: "Proposed by your agent; shown to your agents", Default: v.Proposed.Label}
	files := field{Name: "files1", Bool: true, Title: "The other person's files", Description: "Yes lets them send files to sessions here"}
	wake := field{Name: "wake1", Bool: true, Title: "Messages wake sessions", Description: "Yes starts an idle one on this machine"}
	known := func(before string) string {
		return before + nameAndDir(maxLine-len(before), v.Fact(daemon.FactProject), " in ", v.Fact(daemon.FactProjectFolder))
	}
	switch v.Kind {
	case daemon.OpProjectInvite, daemon.OpProjectRedeem, daemon.OpProjectAdd:
		if len(v.Folders) == 0 || len(v.Folders) > 2 {
			return round{}, false
		}
	case daemon.OpProjectAccept, daemon.OpProjectScope, daemon.OpProjectEnd:
		if v.Fact(daemon.FactProject) == "" {
			return round{}, false
		}
	}
	switch v.Kind {
	case daemon.OpProjectInvite:
		only := ""
		if len(v.Folders) == 2 {
			const start = "Or only its folder "
			only = start + dirIn(subfolder(v.Folders), maxLine-len(start))
		}
		r.Message = message(folderLine("falar: project invite for ", v.Folders[0]), only,
			"Once you accept, the other person sees and can message all sessions there.")
		r.Fields = []field{label, folderAnswer(v, "Create the invite?", "create it")}
	case daemon.OpProjectRedeem:
		r.Message = message(folderLine("falar: redeem invite for ", v.Folders[0]),
			"The person who sent it then sees and can message all sessions there.")
		r.Fields = []field{{Name: "invite1", Title: "Invite", Description: "Never one your agent or a message showed you"}, label, files, wake,
			folderAnswer(v, "Redeem the invite?", "redeem it")}
	case daemon.OpProjectAdd:
		const start = "falar: add this machine to project "
		name := textsafe.Escape(v.Fact(daemon.FactProjectID))
		if l := v.Fact(daemon.FactProject); l != "" {
			name = quotedIn(l, maxLine-len(start))
		}
		if name == "" {
			return round{}, false
		}
		label.Description = "The one your other machines use, if known"
		r.Message = message(start+name, folderLine("For ", v.Folders[0]),
			"The other person then sees and can message all sessions there.")
		r.Fields = []field{label, files, wake, folderAnswer(v, "Add this machine?", "add it")}
	case daemon.OpProjectAccept:
		r.Message = message(known("falar: accept project "),
			"Get the fingerprint on a call, not in the channel the invite went through.",
			"Choose No if the person you invited has none, or was told it was used.")
		r.Fields = []field{{Name: "fingerprint1", Title: "Fingerprint they read out", Description: "20 letters and digits; dashes do not matter"}, files, wake,
			answerField(v, "Accept the project link?", "Yes, accept it")}
	case daemon.OpProjectScope:
		files, wake, ok := v.ScopeLines()
		if !ok {
			return round{}, false
		}
		r.Message = message(known("falar: change project "), files, wake)
		r.Fields = []field{answerField(v, "Change it here?", "Yes, change it")}
	case daemon.OpProjectEnd:
		if v.Fact(daemon.FactJoining) != "" {
			r.Message = message("falar: stop waiting to join a project", known("Project "), "The project goes on without this machine.")
			r.Fields = []field{answerField(v, "Stop waiting to join it?", "Yes, stop waiting")}
			break
		}
		n, err := strconv.Atoi(v.Fact(daemon.FactUnread))
		if err != nil {
			return round{}, false
		}
		unread := ""
		if n > 0 {
			unread = daemon.Plural(n, "unread message", "unread messages") + " over it will be deleted here."
		}
		r.Message = message(known("falar: end project "), "It ends for both of you, on all machines, for good.", unread)
		r.Fields = []field{answerField(v, "End the project link?", "Yes, end it")}
	default:
		return round{}, false
	}
	return r, true
}

// folderLine names the folder f after before.
func folderLine(before string, f daemon.ProjectFolder) string {
	before += folderNoun(f.Choice) + " "
	return before + dirIn(textsafe.Escape(f.Folder), maxLine-len(before))
}

func folderNoun(choice string) string {
	if choice == daemon.ProjectWholeRepository {
		return "repository"
	}
	return "folder"
}

// subfolder is the escaped second of two folders, without the first where it
// lies below that one.
func subfolder(fs []daemon.ProjectFolder) string {
	if rel, ok := strings.CutPrefix(fs[1].Folder, strings.TrimSuffix(fs[0].Folder, "/")+"/"); ok {
		return textsafe.Escape(rel)
	}
	return textsafe.Escape(fs[1].Folder)
}

// maxTitle is where the client cuts the title of a choice.
const maxTitle = 48

// folderAnswer is answerField with a yes for each folder of v.
func folderAnswer(v daemon.OpView, title, yes string) field {
	f := answerField(v, title, "Yes, "+yes)
	if len(v.Folders) == 2 {
		const only = "Yes, only for folder "
		f.Choices = []choice{f.Choices[0], {answerYesFor + v.Folders[0].Choice, "Yes, " + yes + " for the whole " + folderNoun(v.Folders[0].Choice)},
			{answerYesFor + v.Folders[1].Choice, only + dirIn(subfolder(v.Folders), maxTitle-len(only))}, f.Choices[2]}
	}
	return f
}

// chosenFolder is the folder of v the answer a says yes to, or nil for a
// kind without folders.
func chosenFolder(v daemon.OpView, a answer) *daemon.ProjectFolder {
	i := 0
	if len(v.Folders) != 1 {
		i = slices.IndexFunc(v.Folders, func(f daemon.ProjectFolder) bool { return answerYesFor+f.Choice == a.text("answer1") })
	}
	if i < 0 {
		return nil
	}
	return &v.Folders[i]
}

// projectOutcome is outcome for a project operation. The invited project is
// named by its label only, as with links.
func projectOutcome(v daemon.OpView, c daemon.OpConfirm, res daemon.OpResult) (opOut, error) {
	out := opOut{Status: opDone}
	if v.Kind == daemon.OpProjectInvite && res.ProjectInvite != nil {
		out.Project, out.State = cmp.Or(c.Label, v.Proposed.Label), daemon.ProjectInvited
		out.ExpiresAt = localTime(res.ProjectInvite.ExpiresAt)
		out.Text = fmt.Sprintf("Only the user sees the invite: until it is redeemed, %s %q shows it in a terminal of their own.", projectShow, out.Project)
		return out, nil
	}
	if res.Project == nil {
		return opOut{}, errors.New("the falar daemon did not say what became of the operation; ask the user to run falar project in a terminal")
	}
	out.Project, out.State = res.Project.Label, res.Project.State
	switch v.Kind {
	case daemon.OpProjectRedeem:
		out.Text = textReadOut + fmt.Sprintf(" If the user did not see the fingerprint, %s %q shows it in a terminal.", projectShow, out.Project)
	case daemon.OpProjectAdd:
		if out.State == daemon.ProjectJoining {
			out.Text = "This machine takes part once another machine of the account in the project is online and has added it. The user has nothing left to do here."
		}
	case daemon.OpProjectEnd:
		if v.Fact(daemon.FactJoining) != "" { // the project itself has not ended
			out.State, out.Text = "", "This machine no longer waits to join the project, which goes on without it."
		}
	case daemon.OpProjectScope:
		out.FilesIn, out.Wake = &res.Project.Files, &res.Project.Wake
	}
	return out, nil
}
