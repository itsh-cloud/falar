package daemon

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
)

// projectOps is what prepared operations read of projects, and the handlers
// they run, which are those of the terminal commands.
type projectOps interface {
	adminProjects(context.Context) ([]ProjectInfo, error)
	projectFolders(context.Context, ProjectFolderReq) (ProjectFolders, error)
	inviteProject(context.Context, ProjectInviteReq) (ProjectInvite, error)
	redeemProject(context.Context, ProjectRedeemReq) (ProjectInfo, error)
	acceptProject(context.Context, string, ProjectAcceptReq) (ProjectInfo, error)
	addProject(context.Context, ProjectAddReq) (ProjectInfo, error)
	scopeProject(context.Context, string, ProjectScope) (ProjectInfo, error)
	endOrStopWaiting(context.Context, string, ProjectEndReq) (ProjectInfo, error)
}

func (d *daemon) projectOps() projectOps {
	if d.cfg.opProjects != nil {
		return d.cfg.opProjects
	}
	return d
}

// checkProjectOp is checkOp for the project kinds. What a session prepares
// for a new project covers its own directory, and a change of an existing one
// is open only to a session that takes part in it.
func (d *daemon) checkProjectOp(ctx context.Context, s store.Session, kind string, p OpParams, now time.Time) (OpParams, error) {
	if OpTitle(kind) == "" {
		return OpParams{}, errOpKind(kind)
	}
	if kind != OpProjectEnd {
		if err := d.blocked(); err != nil {
			return OpParams{}, err
		}
	}
	if setsUpProject(kind) {
		if err := checkProposedLabel(p.Label); err != nil {
			return OpParams{}, err
		}
	}
	list, err := d.projectOps().adminProjects(ctx)
	if err != nil {
		return OpParams{}, err
	}
	var out OpParams
	switch kind {
	case OpProjectInvite, OpProjectRedeem:
		if err := freeProjectLabel(list, p.Label); err != nil {
			return OpParams{}, err
		}
		out.Label = p.Label
	case OpProjectAdd:
		i, err := joinableProject(list, p.Project)
		if err != nil {
			return OpParams{}, err
		}
		out.Project = i.ID
		if i.Label != "" && freeProjectLabel(list, i.Label) == nil {
			out.Label = i.Label // else the user has to choose one
		}
	default:
		i, err := sessionProject(list, s.ID, p.Project)
		if err != nil {
			return OpParams{}, err
		}
		return checkProjectChange(i, kind, p, now)
	}
	if kind != OpProjectInvite {
		out.Files, out.Wake = new(valueOr(p.Files, false)), new(valueOr(p.Wake, false))
	}
	folders, err := d.opFolders(ctx, s)
	if err != nil {
		return OpParams{}, err
	}
	out.Folder, err = proposedFolder(folders, p.Folder)
	return out, err
}

// checkProjectChange is checkProjectOp for the kinds that change i, a
// project the session takes part in.
func checkProjectChange(i ProjectInfo, kind string, p OpParams, now time.Time) (OpParams, error) {
	out := OpParams{Project: i.Label}
	switch kind {
	case OpProjectAccept:
		return out, awaitsAcceptance(i, now)
	case OpProjectScope:
		files := valueOr(p.Files, i.Files)
		out.Files, out.Wake = &files, new(valueOr(p.Wake, i.Wake))
		if files != i.Files && i.State != ProjectActive && i.State != ProjectPaused {
			return out, userErr(http.StatusConflict, "project %q is not active yet; its files scope can change once it is", i.Label)
		}
	}
	return out, nil
}

func errOpKind(kind string) error {
	return userErr(http.StatusBadRequest, "unknown kind of operation %q", kind)
}

// freeProjectLabel refuses a label a project of this machine cannot have or
// one of them has.
func freeProjectLabel(list []ProjectInfo, label string) error {
	if strings.HasPrefix(label, "-") || isLinkID(label) {
		return userErr(http.StatusBadRequest, "invalid label: a label does not start with - and is not 32 hex digits")
	}
	if slices.ContainsFunc(list, func(i ProjectInfo) bool {
		return i.Label == label && i.State != ProjectEnded && i.State != ProjectAvailable && i.State != ProjectElsewhere
	}) {
		return userErr(http.StatusConflict, "a project labelled %q exists already", label)
	}
	return nil
}

// sessionProject returns the project labelled label that session takes part
// in. It does not say whether there is one the session has no part in.
func sessionProject(list []ProjectInfo, session, label string) (ProjectInfo, error) {
	i := slices.IndexFunc(list, func(i ProjectInfo) bool {
		return label != "" && i.Label == label && i.State != ProjectEnded && i.State != ProjectAvailable &&
			slices.ContainsFunc(i.OwnSessions, func(o ProjectOwnSession) bool { return o.ID == session && !o.Hidden })
	})
	if i < 0 {
		return ProjectInfo{}, userErr(http.StatusNotFound, "no project %q that this session takes part in", label)
	}
	return list[i], nil
}

// joinableProject returns the project of the account that ref names by its
// ID or label and that this machine can join.
func joinableProject(list []ProjectInfo, ref string) (ProjectInfo, error) {
	list = slices.DeleteFunc(slices.Clone(list), func(i ProjectInfo) bool {
		return ref == "" || i.State != ProjectAvailable || i.ID != ref && i.Label != ref
	})
	switch len(list) {
	case 0:
		return ProjectInfo{}, userErr(http.StatusNotFound, "no project %q that this machine can join; the user sees with falar project which there are", ref)
	case 1:
		return list[0], nil
	}
	return ProjectInfo{}, userErr(http.StatusConflict, "%d projects are labelled %q; ask the user for the ID of the one they mean", len(list), ref)
}

// awaitsAcceptance refuses to prepare the acceptance of a project that does
// not wait for one of this side.
func awaitsAcceptance(i ProjectInfo, now time.Time) error {
	if i.Side != 0 || i.State != ProjectRedeemed {
		return userErr(http.StatusConflict, "project %q is not waiting for an acceptance", i.Label)
	}
	if !i.ExpiresAt.IsZero() && !now.Before(i.ExpiresAt) {
		return userErr(http.StatusConflict, "project %q: %s", i.Label, projectEndTexts[endExpired])
	}
	return nil
}

// opFolders lists the folders a project set up in the directory of s can
// have.
func (d *daemon) opFolders(ctx context.Context, s store.Session) ([]ProjectFolder, error) {
	if s.Dir == "" {
		return nil, userErr(http.StatusConflict, "session %s has not reported its directory yet; try again after its next turn", s.Name)
	}
	f, err := d.projectOps().projectFolders(ctx, ProjectFolderReq{Dir: s.Dir})
	if err == nil && len(f.Folders) == 0 {
		err = userErr(http.StatusConflict, "the directory of session %s cannot be a project", s.Name)
	}
	return f.Folders, err
}

// proposedFolder is the choice among folders to propose: the agent's, else
// the only one there is, else none, so that the user has to say.
func proposedFolder(folders []ProjectFolder, choice string) (string, error) {
	if choice == "" {
		if len(folders) == 1 {
			return folders[0].Choice, nil
		}
		return "", nil
	}
	if !slices.ContainsFunc(folders, func(f ProjectFolder) bool { return f.Choice == choice }) {
		return "", userErr(http.StatusBadRequest, "folder %q is not one this session's directory can have; leave it out and the user chooses", choice)
	}
	return choice, nil
}

// projectFacts reads the project or the folders the operation o is about.
func (d *daemon) projectFacts(ctx context.Context, o store.Op, f *opFacts) error {
	if !setsUpProject(o.Kind) {
		list, err := d.projectOps().adminProjects(ctx)
		if err != nil {
			return unreadFacts{err}
		}
		var i ProjectInfo
		if o.Kind == OpProjectAdd {
			i, err = joinableProject(list, f.params.Project)
		} else {
			i, err = sessionProject(list, o.SessionID, f.params.Project)
		}
		if err != nil {
			return err
		}
		f.project = i
	}
	if projectKindTakesFolder(o.Kind) {
		var err error
		f.folders, err = d.opFolders(ctx, f.session)
		return err
	}
	return nil
}

// setsUpProject reports whether kind makes a project that is new to the
// account.
func setsUpProject(kind string) bool { return kind == OpProjectInvite || kind == OpProjectRedeem }

func projectKindTakesFolder(kind string) bool { return setsUpProject(kind) || kind == OpProjectAdd }

// projectDigest is what a digest binds of a project operation.
type projectDigest struct {
	ID         string          `json:"id"`
	Label      string          `json:"label"`
	Side       int             `json:"side"`
	State      string          `json:"state"`
	Folder     string          `json:"folder"`
	Choice     string          `json:"choice"`
	CardFolder string          `json:"card_folder"`
	Files      bool            `json:"files"`
	Wake       bool            `json:"wake"`
	Folders    []ProjectFolder `json:"folders"`
}

func (f opFacts) projectDigest(kind string) *projectDigest {
	if !IsProjectOp(kind) {
		return nil
	}
	i := f.project
	return &projectDigest{i.ID, i.Label, i.Side, i.State, i.Folder, i.Choice, i.CardFolder, i.Files, i.Wake, f.folders}
}

// projectView adds to v what the user decides on for a project operation.
func (v *OpView) projectView(f opFacts, fact func(label, value string)) {
	v.Folders = f.folders
	i := f.project
	switch v.Kind {
	case OpProjectInvite, OpProjectRedeem:
		v.Chosen = append(v.Chosen, OpFact{"Label your agent proposed", f.params.Label})
	case OpProjectAdd:
		if i.Label != "" {
			fact(FactProject, i.Label)
		}
		fact(FactProjectID, i.ID)
		if i.CardFolder != "" {
			fact("Its folder on another machine of yours", i.CardFolder)
		}
		fact(FactOwnMachines, strconv.Itoa(len(i.Machines)))
	default:
		fact(FactProject, i.Label)
		fact(FactProjectID, i.ID)
		fact(FactProjectFolder, i.Folder)
		fact("Covers", folderWords(i.Choice))
	}
	switch v.Kind {
	case OpProjectScope:
		fact(FactFilesNow, yesNo(i.Files))
		fact(FactWakeNow, onOff(i.Wake))
	case OpProjectEnd:
		if i.State == ProjectJoining {
			fact(FactJoining, "waits to join it, and the project goes on without it")
			break
		}
		fact(FactOwnMachines, strconv.Itoa(len(i.Machines)))
		fact("Machines of the other person", strconv.Itoa(i.OtherMachines))
		fact(FactUnread, strconv.Itoa(i.Unread))
	}
	if f.params.Folder != "" && len(f.folders) > 1 {
		fact("Folder your agent proposed", folderWords(f.params.Folder))
	}
}

// folderWords says what a project with choice covers.
func folderWords(choice string) string {
	if choice == ProjectWholeRepository {
		return "the whole repository, in all its worktrees"
	}
	return "only this folder and what is below it"
}

// checkProjectConfirm refuses, before the operation is used up, an answer
// that lacks what only the user can say.
func checkProjectConfirm(kind string, f opFacts, r OpConfirm) error {
	if projectKindTakesFolder(kind) && (r.Folder == nil || !slices.Contains(f.folders, *r.Folder)) {
		return errOpNotShown
	}
	if kind == OpProjectAdd && r.Label == "" && f.params.Label == "" {
		return userErr(http.StatusBadRequest, "this project needs a label on this machine")
	}
	return nil
}

// runProjectOp is runOp for the project kinds.
func (d *daemon) runProjectOp(ctx context.Context, kind string, f opFacts, r OpConfirm) (OpResult, error) {
	ops, label := d.projectOps(), cmp.Or(r.Label, f.params.Label)
	place := ProjectPlace{Dir: f.session.Dir}
	if r.Folder != nil {
		place.ProjectFolder = *r.Folder
	}
	switch kind {
	case OpProjectInvite:
		inv, err := ops.inviteProject(ctx, ProjectInviteReq{Place: place, Label: label})
		if err != nil {
			return OpResult{}, err
		}
		if r.Dialog { // as for a link invite
			inv.Invite = ""
		}
		return OpResult{ProjectInvite: &inv}, nil
	case OpProjectRedeem:
		return projectOpResult(ops.redeemProject(ctx, ProjectRedeemReq{Place: place, Invite: r.Invite, Label: label, Files: r.Files, Wake: r.Wake}))
	case OpProjectAdd:
		return projectOpResult(ops.addProject(ctx, ProjectAddReq{Project: f.project.ID, Place: place, Label: label, Files: r.Files, Wake: r.Wake}))
	case OpProjectAccept:
		return projectOpResult(ops.acceptProject(ctx, f.project.ID, ProjectAcceptReq{Fingerprint: r.Fingerprint, Files: r.Files, Wake: r.Wake}))
	case OpProjectScope:
		return projectOpResult(ops.scopeProject(ctx, f.project.ID, ProjectScope{Files: r.Files, Wake: r.Wake}))
	case OpProjectEnd:
		return projectOpResult(ops.endOrStopWaiting(ctx, f.project.ID, ProjectEndReq{Waiting: f.project.State == ProjectJoining}))
	}
	return OpResult{}, errOpKind(kind)
}

func projectOpResult(i ProjectInfo, err error) (OpResult, error) {
	if err != nil {
		return OpResult{}, err
	}
	return OpResult{Project: &i}, nil
}
