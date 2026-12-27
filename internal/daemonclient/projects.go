package daemonclient

import (
	"context"
	"net/http"

	"falar.dev/falar/internal/daemon"
)

// projects asks path for what concerns projects too; a daemon of an earlier
// release ignores it.
func projects(path string) string { return path + "?" + daemon.QueryProjects }

// SessionProjects lists the projects a session is in with the other side's
// sessions, on the daemon socket.
func (c *Client) SessionProjects(ctx context.Context, session string) ([]daemon.SessionProject, error) {
	return call[[]daemon.SessionProject](ctx, c, http.MethodPost, daemon.PathProjects, daemon.SessionProjectsReq{Session: session})
}

// HideFromProjects takes a session out of its projects, on either socket.
func (c *Client) HideFromProjects(ctx context.Context, session string) error {
	return c.do(ctx, http.MethodPost, daemon.PathProjectHide, daemon.ProjectSessionReq{Session: session}, nil)
}

// ShowInProjects undoes HideFromProjects, on the admin socket.
func (c *Client) ShowInProjects(ctx context.Context, session string) error {
	return c.do(ctx, http.MethodPost, daemon.PathProjectShow, daemon.ProjectSessionReq{Session: session}, nil)
}

// Projects lists the account's projects on the admin socket, also those
// this machine is no member of.
func (c *Client) Projects(ctx context.Context) ([]daemon.ProjectInfo, error) {
	return call[[]daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.PathProjects, struct{}{})
}

// ProjectFolders lists the folders a project set up in dir can have, on
// the admin socket.
func (c *Client) ProjectFolders(ctx context.Context, dir string) ([]daemon.ProjectFolder, error) {
	out, err := call[daemon.ProjectFolders](ctx, c, http.MethodPost, daemon.PathProjectFolder, daemon.ProjectFolderReq{Dir: dir})
	return out.Folders, err
}

// ProjectInvite creates an invite to a project on the admin socket.
func (c *Client) ProjectInvite(ctx context.Context, r daemon.ProjectInviteReq) (daemon.ProjectInvite, error) {
	return call[daemon.ProjectInvite](ctx, c, http.MethodPost, daemon.PathProjectInvite, r)
}

// ProjectInviteAgain reads the invite of project again while nobody has
// redeemed it, on the admin socket.
func (c *Client) ProjectInviteAgain(ctx context.Context, project string) (daemon.ProjectInvite, error) {
	return call[daemon.ProjectInvite](ctx, c, http.MethodGet, daemon.ProjectPath(project, daemon.ProjectStepInvite), nil)
}

// ProjectRedeem redeems an invite to a project on the admin socket.
func (c *Client) ProjectRedeem(ctx context.Context, r daemon.ProjectRedeemReq) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.PathProjectRedeem, r)
}

// ProjectFingerprint reads the fingerprint of project, one this machine
// redeemed, on the admin socket.
func (c *Client) ProjectFingerprint(ctx context.Context, project string) (daemon.ProjectFingerprint, error) {
	return call[daemon.ProjectFingerprint](ctx, c, http.MethodPost, daemon.ProjectPath(project, daemon.ProjectStepFingerprint), nil)
}

// ProjectAccept accepts the redemption of project, an ID or a label.
func (c *Client) ProjectAccept(ctx context.Context, project string, r daemon.ProjectAcceptReq) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.ProjectPath(project, daemon.ProjectStepAccept), r)
}

// ProjectAdd has this machine join a project of its account.
func (c *Client) ProjectAdd(ctx context.Context, r daemon.ProjectAddReq) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.PathProjectAdd, r)
}

// ProjectScope sets what this machine lets in over project.
func (c *Client) ProjectScope(ctx context.Context, project string, s daemon.ProjectScope) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.ProjectPath(project, daemon.ProjectStepScope), s)
}

// ProjectRemove removes an own machine from project. ends says that the user
// was told that the project ends with it.
func (c *Client) ProjectRemove(ctx context.Context, project, machine string, ends bool) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.ProjectPath(project, daemon.ProjectStepRemove),
		daemon.ProjectRemoveReq{Machine: machine, Ends: ends})
}

// ProjectKeep makes project the one the account keeps when its plan allows
// fewer.
func (c *Client) ProjectKeep(ctx context.Context, project string) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.ProjectPath(project, daemon.ProjectStepKeep), nil)
}

// ProjectEnd ends project for both people or, with waiting, stops waiting to
// join it. The daemon refuses the one the user was not asked about.
func (c *Client) ProjectEnd(ctx context.Context, project string, waiting bool) (daemon.ProjectInfo, error) {
	return call[daemon.ProjectInfo](ctx, c, http.MethodPost, daemon.ProjectPath(project, daemon.ProjectStepEnd), daemon.ProjectEndReq{Waiting: waiting})
}
