package daemon

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"falar.dev/falar/protocol/devicekey"
)

// Project routes. PathProjects lists projects on both sockets, each with an
// answer of its own, and PathProjectHide hides a session on both. The others
// are admin.sock routes, ProjectPath naming one project by its ID or label.
const (
	PathProjects      = "/projects"
	PathProjectFolder = "/projects/folder"
	PathProjectInvite = "/projects/invite"
	PathProjectRedeem = "/projects/redeem"
	PathProjectAdd    = "/projects/add"
	PathProjectHide   = "/projects/hide"
	PathProjectShow   = "/projects/show"

	ProjectStepAccept = "accept"
	ProjectStepScope  = "scope"
	ProjectStepRemove = "remove"
	ProjectStepKeep   = "keep"
	ProjectStepEnd    = "end"
	// ProjectStepFingerprint shows a redeemed project's fingerprint again,
	// and ProjectStepInvite an invite nobody redeemed yet.
	ProjectStepFingerprint = "fingerprint"
	ProjectStepInvite      = "invite"
)

// ProjectPath is the admin route of step for the project with ID or label
// project.
func ProjectPath(project, step string) string {
	return PathProjects + "/" + url.PathEscape(project) + "/" + step
}

// QueryProjects asks /sessions/register, /read, /wait, /unread and /sent for
// what concerns projects. A falar mcp of an earlier release refuses fields it
// does not know, so without it none of them says anything of a project.
const QueryProjects = "projects=1"

// Project states of ProjectInfo. A project this machine is no member of is
// ProjectAvailable, ProjectJoining while it waits for a member to add it, or
// ProjectElsewhere while another own machine sets it up.
const (
	ProjectInvited   = "invited"
	ProjectRedeeming = "redeeming"
	ProjectRedeemed  = "redeemed"
	ProjectAvailable = "available"
	ProjectElsewhere = "elsewhere"
	ProjectJoining   = "joining"
	ProjectActive    = "active"
	ProjectPaused    = "paused"
	ProjectEnded     = "ended"
)

// Values of Paused: whose limit of project links holds the project back.
const (
	ProjectPausedOwn   = "own"
	ProjectPausedOther = "other"
)

// Recipients of a send over a project that are no session name. A session
// with such a name is addressed by its ID.
const (
	ProjectToFree = "free"
	ProjectToAll  = "all"
)

// Values of How: whom a message over a project was for.
const (
	ProjectHowSession = "session"
	ProjectHowFree    = "free"
	ProjectHowAll     = "all"
)

// Values of Choice: what a project set up in a folder covers.
const (
	ProjectWholeRepository = "repository" // every checkout of the repository
	ProjectOneFolder       = "folder"     // the folder, in every checkout of its repository
)

// ProjectFolder is a folder a project can have. Folder is the one to show:
// that of the main checkout, also from inside a worktree.
type ProjectFolder struct {
	Choice string `json:"choice"`
	Folder string `json:"folder"`
}

// ProjectFolderReq is admin POST /projects/folder: the folder the command
// runs in.
type ProjectFolderReq struct {
	Dir string `json:"dir"`
}

// ProjectFolders answers it, the widest folder first.
type ProjectFolders struct {
	Folders []ProjectFolder `json:"folders"`
}

// ProjectPlace is the folder the person chose in Dir: one of the answers of
// /projects/folder, which the daemon works out again and compares.
type ProjectPlace struct {
	Dir string `json:"dir"`
	ProjectFolder
}

// ProjectInviteReq is admin POST /projects/invite.
type ProjectInviteReq struct {
	Place ProjectPlace `json:"place"`
	Label string       `json:"label"`
}

// ProjectInvite answers an invite. Invite is the invite string, shown only
// on the terminal.
type ProjectInvite struct {
	ID        string    `json:"id"`
	Invite    string    `json:"invite"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ProjectRedeemReq is admin POST /projects/redeem. Files and Wake are what
// this machine lets in.
type ProjectRedeemReq struct {
	Place  ProjectPlace `json:"place"`
	Invite string       `json:"invite"`
	Label  string       `json:"label"`
	Files  bool         `json:"files"`
	Wake   bool         `json:"wake"`
}

// ProjectAddReq is admin POST /projects/add: this machine joins Project, the
// ID or label of a project listed as ProjectAvailable. It answers as soon as
// the relay has the join, with ProjectJoining until a member that is on adds
// the machine. Label, when empty, is the one the account's other machines
// use.
type ProjectAddReq struct {
	Project string       `json:"project"`
	Place   ProjectPlace `json:"place"`
	Label   string       `json:"label,omitempty"`
	Files   bool         `json:"files"`
	Wake    bool         `json:"wake"`
}

// ProjectAcceptReq is admin POST /projects/{project}/accept. Fingerprint is
// what the person typed; the daemon refuses another project's.
type ProjectAcceptReq struct {
	Fingerprint string `json:"fingerprint"`
	Files       bool   `json:"files"`
	Wake        bool   `json:"wake"`
}

// ProjectScope is admin POST /projects/{project}/scope: what this machine
// lets in.
type ProjectScope struct {
	Files bool `json:"files"`
	Wake  bool `json:"wake"`
}

// ProjectRemoveReq is admin POST /projects/{project}/remove: Machine is the
// name, the device ID or the member ID of an own machine in the project.
// Ends is whether the person confirmed that this ends the project, as the
// remove of the side's only machine does. A remove that would do the other
// thing is refused with TextProjectRemoveChanged.
type ProjectRemoveReq struct {
	Machine string `json:"machine"`
	Ends    bool   `json:"ends,omitempty"`
}

// ProjectEndReq is admin POST /projects/{project}/end. Waiting is whether the
// person confirmed that this machine stops waiting to join, which leaves the
// project as it is; without it the project ends for both sides. A request that
// would do the other thing is refused with TextProjectJoined or
// TextProjectWaiting.
type ProjectEndReq struct {
	Waiting bool `json:"waiting,omitempty"`
}

// ProjectSessionReq hides a session from all its projects, or shows it
// again. Session is an ID and on admin.sock also a name.
type ProjectSessionReq struct {
	Session string `json:"session"`
}

// ProjectFingerprint answers admin POST /projects/{project}/fingerprint.
type ProjectFingerprint struct {
	Fingerprint string `json:"fingerprint"`
}

// ProjectInfo is a project of the account as admin POST /projects lists it.
// For one that is ProjectAvailable only ID, Label, CardFolder, Side, State,
// Paused and Machines are set, and Label and CardFolder only once a member
// posted a card for this machine.
type ProjectInfo struct {
	ID    string `json:"id"`
	Label string `json:"label,omitempty"`
	// Side is 0 for the side that sent the invite and 1 for the other.
	Side  int    `json:"side"`
	State string `json:"state"`
	// Paused is set in ProjectPaused, one of the ProjectPaused values.
	Paused string `json:"paused,omitempty"`
	// Folder and Choice are this machine's; CardFolder is the last element
	// of the folder on the machine that posted the card.
	Folder     string `json:"folder,omitempty"`
	Choice     string `json:"choice,omitempty"`
	CardFolder string `json:"card_folder,omitempty"`
	// Problem says why no session of this machine can be in the project,
	// such as a folder that is gone.
	Problem     string    `json:"problem,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Ended       string    `json:"ended,omitempty"`
	// Files and Wake are what this machine lets in, and FilesOut whether a
	// machine of the other side takes files.
	Files    bool `json:"files"`
	Wake     bool `json:"wake"`
	FilesOut bool `json:"files_out"`
	// Machines are the own side's, and OtherMachines counts the other's.
	Machines      []ProjectMachine `json:"machines"`
	OtherMachines int              `json:"other_machines"`
	OtherOnline   int              `json:"other_online"`
	// OwnSessions are this machine's in the project's folder, also those
	// that take no part. Sessions are the other side's.
	OwnSessions []ProjectOwnSession `json:"own_sessions"`
	Sessions    []ProjectSession    `json:"sessions"`
	// RemovePending is set in the answer to a remove alone: the relay may still
	// count the machine in, and this one goes on trying.
	RemovePending bool `json:"remove_pending,omitempty"`
	// Unread counts the project's unread messages on this machine.
	Unread int `json:"unread,omitempty"`
}

// ProjectMachine is an own machine in a project. One that is Revoked has no
// name and is in it until another own machine signs its removal.
type ProjectMachine struct {
	Member string       `json:"member"`
	Device devicekey.ID `json:"device,omitzero"`
	Name   string       `json:"name,omitempty"`
	Self   bool         `json:"self"`
	Online bool         `json:"online"`

	Revoked bool `json:"revoked,omitempty"`
	// Unproven says, in a project this machine is in, that only the relay
	// names Device: the machine has not shown a signature of it. Such a one
	// is addressed by Member alone.
	Unproven bool `json:"unproven,omitempty"`
}

// TextUnprovenMachine refuses ref, a name or a device ID that only the relay
// gives to members.
func TextUnprovenMachine(ref string, members []string) string {
	return fmt.Sprintf("falar has no proof yet that this is %q; name it by its ID: %s", ref, strings.Join(members, " or "))
}

// TextProjectSendRefused begins the warning about a refused message of a
// project, whose kind is that of any message.
const TextProjectSendRefused = "a queued message over a project was refused: "

// ProjectOwnSession is a session of this machine in a project's folder. One
// that is Hidden, or whose falar mcp is of an earlier release and has to be
// restarted (Restart), takes no part.
type ProjectOwnSession struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Hidden  bool   `json:"hidden,omitempty"`
	Restart bool   `json:"restart,omitempty"`
}

// ProjectSession is a session of the other side. ID is made for the project
// and Name the other side's text, numbered when several sessions have it.
// Status is active, idle or offline. CanWake says for an active one whether it
// could be woken if its turn ended now.
type ProjectSession struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Status  string    `json:"status"`
	Since   time.Time `json:"since"`
	CanWake bool      `json:"can_wake"`
}

// SessionProjectsReq is daemon POST /projects.
type SessionProjectsReq struct {
	Session string `json:"session"`
}

// SessionProject is a project the asking session is in, as daemon.sock
// shows it. Hidden and Restart are those of ProjectOwnSession for the asking
// session, which then neither sends nor gets.
type SessionProject struct {
	ID       string           `json:"id"`
	Label    string           `json:"label"`
	Side     int              `json:"side"`
	State    string           `json:"state"`
	Paused   string           `json:"paused,omitempty"`
	Hidden   bool             `json:"hidden,omitempty"`
	Restart  bool             `json:"restart,omitempty"`
	FilesOut bool             `json:"files_out"`
	Sessions []ProjectSession `json:"sessions"`
}

// projectsKey marks the context of a request that asked with QueryProjects.
type projectsKey struct{}

func mayAskProjects(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("projects") == "1" {
			r = r.WithContext(context.WithValue(r.Context(), projectsKey{}, true))
		}
		h(w, r)
	}
}

// asksProjects reports whether the request of ctx asked with QueryProjects.
func asksProjects(ctx context.Context) bool {
	asked, _ := ctx.Value(projectsKey{}).(bool)
	return asked
}

// projectAdminRoutes are the routes of admin.sock for projects.
func (sv *server) projectAdminRoutes() []adminRoute {
	step := func(s string) string { return PathProjects + "/{id}/" + s }
	return []adminRoute{
		{"POST " + PathProjects, "lists projects, with fingerprints of active ones only", route(sv, func(d *daemon, ctx context.Context, _ struct{}) ([]ProjectInfo, error) {
			return d.adminProjects(ctx)
		})},
		{"POST " + PathProjectFolder, "reads which folders a project can have", route(sv, (*daemon).projectFolders)},
		{"POST " + PathProjectInvite, "", route(sv, (*daemon).inviteProject)},
		{"POST " + PathProjectRedeem, "", route(sv, (*daemon).redeemProject)},
		{"POST " + PathProjectAdd, "", route(sv, (*daemon).addProject)},
		{"POST " + PathProjectHide, "", route(sv, (*daemon).adminHideSession)},
		{"POST " + PathProjectShow, "", route(sv, (*daemon).showSession)},
		{"POST " + step(ProjectStepAccept), "", routeLink(sv, (*daemon).acceptProject)},
		{"POST " + step(ProjectStepScope), "", routeLink(sv, (*daemon).scopeProject)},
		{"POST " + step(ProjectStepRemove), "", routeLink(sv, (*daemon).removeFromProject)},
		{"POST " + step(ProjectStepKeep), "", routeID(sv, (*daemon).keepProject)},
		{"POST " + step(ProjectStepEnd), "", optionalBody(routeLink(sv, (*daemon).endOrStopWaiting))},
		{"POST " + step(ProjectStepFingerprint), "", routeID(sv, (*daemon).projectFingerprint)},
		{"GET " + step(ProjectStepInvite), "", routeID(sv, (*daemon).projectInvite)},
	}
}
