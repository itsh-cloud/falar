package relay

import (
	"context"
	"io"
	"net/http"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/project"
)

func validProject(id string) error {
	if _, err := project.ParseID(id); err != nil {
		return ErrBadID
	}
	return nil
}

// CreateProject registers an offer. An answer naming another project is an
// error wrapping ErrBadID.
func (c *Client) CreateProject(ctx context.Context, in api.ProjectCreate) (api.ProjectCreated, error) {
	var out api.ProjectCreated
	if err := c.post(ctx, api.PathProjects, in, api.MaxSmallBody, &out); err != nil {
		return out, err
	}
	if validProject(out.ID) != nil {
		return api.ProjectCreated{}, ErrBadID
	}
	return out, nil
}

// Projects lists the projects of this device's account.
func (c *Client) Projects(ctx context.Context) ([]api.ProjectEntry, error) {
	var out api.ProjectList
	err := c.get(ctx, api.PathProjects, nil, api.MaxProjectList, &out)
	return out.Projects, err
}

// Project reads the state of project id.
func (c *Client) Project(ctx context.Context, id string) (api.ProjectState, error) {
	var out api.ProjectState
	if err := validProject(id); err != nil {
		return out, err
	}
	err := c.get(ctx, api.ProjectPath(id), nil, api.MaxProjectState, &out)
	return out, err
}

// ProjectOffer fetches the offer of project id, for its redeemer.
func (c *Client) ProjectOffer(ctx context.Context, id string) (api.ProjectOffer, error) {
	var out api.ProjectOffer
	if err := validProject(id); err != nil {
		return out, err
	}
	err := c.get(ctx, api.ProjectStepPath(id, api.ProjectStepOffer), nil, api.MaxProjectBody, &out)
	return out, err
}

func (c *Client) projectStep(ctx context.Context, id, step string, in any) error {
	if err := validProject(id); err != nil {
		return err
	}
	return c.post(ctx, api.ProjectStepPath(id, step), in, 0, nil)
}

func (c *Client) RedeemProject(ctx context.Context, id string, in api.ProjectRedeem) error {
	return c.projectStep(ctx, id, api.ProjectStepRedeem, in)
}

func (c *Client) AcceptProject(ctx context.Context, id string, in api.ProjectAccept) error {
	return c.projectStep(ctx, id, api.ProjectStepAccept, in)
}

func (c *Client) JoinProject(ctx context.Context, id string, in api.ProjectJoin) error {
	return c.projectStep(ctx, id, api.ProjectStepJoin, in)
}

// LeaveProjectJoin takes this device's open join of project id back.
func (c *Client) LeaveProjectJoin(ctx context.Context, id string) error {
	if err := validProject(id); err != nil {
		return err
	}
	return c.call(ctx, c.hc, http.MethodDelete, api.ProjectStepPath(id, api.ProjectStepJoin), nil, true, nil, 0, nil)
}

func (c *Client) AnnounceProject(ctx context.Context, id string, in api.ProjectAnnounce) error {
	return c.projectStep(ctx, id, api.ProjectStepAnnounce, in)
}

func (c *Client) EndProject(ctx context.Context, id string, in api.ProjectEnd) error {
	return c.projectStep(ctx, id, api.ProjectStepEnd, in)
}

func (c *Client) KeepProject(ctx context.Context, id string) error {
	return c.projectStep(ctx, id, api.ProjectStepKeep, api.ProjectKeep{})
}

func (c *Client) PostProjectCards(ctx context.Context, id string, in api.ProjectCards) error {
	return c.projectStep(ctx, id, api.ProjectStepCards, in)
}

// PostProjectStatement posts a statement and returns the one the relay
// keeps.
func (c *Client) PostProjectStatement(ctx context.Context, id string, r project.Record) (project.Record, error) {
	var out api.ProjectStatement
	if err := validProject(id); err != nil {
		return out.Statement, err
	}
	err := c.post(ctx, api.ProjectStepPath(id, api.ProjectStepStatements), api.ProjectStatement{Statement: r}, api.MaxProjectStatement, &out)
	return out.Statement, err
}

// PutProjectSessions replaces this machine's session list for the member to.
func (c *Client) PutProjectSessions(ctx context.Context, id string, to project.MemberID, e project.Envelope) error {
	if err := validProject(id); err != nil {
		return err
	}
	return c.call(ctx, c.hc, http.MethodPut, api.ProjectSessionsPath(id, to), nil, true, api.ProjectSessions{Envelope: e}, 0, nil)
}

// ProjectSessions reads the newest session list the member from sealed for
// this machine.
func (c *Client) ProjectSessions(ctx context.Context, id string, from project.MemberID) (project.Envelope, error) {
	var out api.ProjectSessions
	if err := validProject(id); err != nil {
		return out.Envelope, err
	}
	err := c.get(ctx, api.ProjectSessionsPath(id, from), nil, api.MaxProjectSessions, &out)
	return out.Envelope, err
}

// SendProject posts a text or control envelope on project id.
func (c *Client) SendProject(ctx context.Context, id string, e project.Envelope) (api.Sent, error) {
	var out api.Sent
	if err := validProject(id); err != nil {
		return out, err
	}
	err := c.post(ctx, api.ProjectStepPath(id, api.ProjectStepMessages), api.ProjectSend{Envelope: e}, api.MaxSmallBody, &out)
	return out, err
}

// PutProjectBlob uploads size bytes of file ciphertext for the member to.
func (c *Client) PutProjectBlob(ctx context.Context, id string, to project.MemberID, r io.Reader, size int64) (api.BlobCreated, error) {
	if err := validProject(id); err != nil {
		return api.BlobCreated{}, err
	}
	return c.putBlob(ctx, api.ProjectUploadPath(id, to), r, size)
}

// GetProjectBlob downloads blob of project id, as GetBlob does.
func (c *Client) GetProjectBlob(ctx context.Context, id, blob string, max int64) ([]byte, error) {
	if validProject(id) != nil || !api.ValidID(blob) {
		return nil, ErrBadID
	}
	return c.getBlob(ctx, api.ProjectBlobPath(id, blob), max)
}

// DeleteProjectBlob deletes blob of project id.
func (c *Client) DeleteProjectBlob(ctx context.Context, id, blob string) error {
	if validProject(id) != nil || !api.ValidID(blob) {
		return ErrBadID
	}
	return c.deleteBlob(ctx, api.ProjectBlobPath(id, blob))
}
