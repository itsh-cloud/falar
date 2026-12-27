package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

// HeaderFeatures lists, separated by commas, the optional parts of the
// protocol a client understands. The relay sends the fields, events and
// error codes of such a part only to a caller whose request named it:
// bodies are decoded strictly, so an unasked field breaks an older client.
const (
	HeaderFeatures  = "Falar-Features"
	FeatureProjects = "projects"
)

// HasFeature reports whether a request's header names feature.
func HasFeature(h http.Header, feature string) bool {
	return slices.ContainsFunc(h.Values(HeaderFeatures), func(v string) bool {
		for f := range strings.SplitSeq(v, ",") {
			if strings.TrimSpace(f) == feature {
				return true
			}
		}
		return false
	})
}

// PathProjects is the base path of project links. A project ID follows it,
// built by ProjectPath, and then a step, built by ProjectStepPath.
const PathProjects = Prefix + "/projects"

// Project steps, the segment after a project ID.
const (
	ProjectStepOffer      = "offer"
	ProjectStepRedeem     = "redeem"
	ProjectStepAccept     = "accept"
	ProjectStepEnd        = "end"
	ProjectStepCards      = "cards"
	ProjectStepJoin       = "join"
	ProjectStepStatements = "statements"
	ProjectStepAnnounce   = "announce"
	ProjectStepSessions   = "sessions"
	ProjectStepMessages   = "messages"
	ProjectStepBlobs      = "blobs"
	ProjectStepKeep       = "keep"
)

func ProjectPath(id string) string { return PathProjects + "/" + id }

func ProjectStepPath(id, step string) string { return ProjectPath(id) + "/" + step }

// ProjectSessionsPath is where a session list is put for the member it is
// sealed to, and where the newest one of a sending member is read.
func ProjectSessionsPath(id string, member project.MemberID) string {
	return ProjectStepPath(id, ProjectStepSessions) + "/" + member.String()
}

// ProjectUploadPath is where a file for the member to is uploaded.
func ProjectUploadPath(id string, to project.MemberID) string {
	return ProjectStepPath(id, ProjectStepBlobs) + "/" + to.String()
}

// ProjectBlobPath is where an uploaded file is read and deleted.
func ProjectBlobPath(id, blob string) string {
	return ProjectStepPath(id, ProjectStepBlobs) + "/" + blob
}

// Project states, as the relay serves them. End reasons are those of links.
const (
	ProjectInvited  = "invited"
	ProjectRedeemed = "redeemed"
	ProjectActive   = "active"
	ProjectEnded    = "ended"
)

// Values of Paused: whose limit of project links holds the project back.
// Own wins when both do.
const (
	PausedOwn   = "own"
	PausedOther = "other"
)

// Caps of the project bodies, in bytes.
const (
	// MaxProjectBody caps ProjectCreate, ProjectOffer, ProjectRedeem,
	// ProjectAccept, ProjectJoin, ProjectAnnounce, ProjectEnd and
	// ProjectKeep.
	MaxProjectBody = 8 << 10
	// MaxProjectStatement caps ProjectStatement, which holds a statement of
	// project.MaxStatement.
	MaxProjectStatement = 16 << 10
	// MaxProjectCards holds a card for each of 100 devices.
	MaxProjectCards = 384 << 10
	// MaxProjectSessions caps ProjectSessions, which holds an envelope of
	// project.MaxControl.
	MaxProjectSessions = project.MaxControl*4/3 + 4<<10
	// MaxProjectState holds all that project.Admit lets both sides store,
	// 8,514 statements a side in about 7.1 MB, and about 0.75 MB of joins,
	// members and other records. A remove is never refused for a count, so a
	// lower cap would let one member make the state unreadable.
	MaxProjectState = 8 << 20
	// MaxProjectList holds MaxProjectEntries entries.
	MaxProjectList = 256 << 10
	// MaxProjectEntries is how many projects a list holds.
	MaxProjectEntries = 64
)

// ProjectCreate is POST /v1/projects: the signed offer and the full key its
// enc_hash names.
type ProjectCreate struct {
	Offer project.Record      `json:"offer"`
	Enc   devicekey.EncPublic `json:"enc"`
}

type ProjectCreated struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ProjectOffer answers GET /v1/projects/{id}/offer.
type ProjectOffer struct {
	Offer project.Record      `json:"offer"`
	Enc   devicekey.EncPublic `json:"enc"`
}

// ProjectRedeem is POST /v1/projects/{id}/redeem: the sealed redemption and
// the full key its enc_hash names, which the relay cannot check.
type ProjectRedeem struct {
	Sealed []byte              `json:"sealed"`
	Enc    devicekey.EncPublic `json:"enc"`
}

type ProjectAccept struct {
	Accept project.Record `json:"accept"`
}

type ProjectEnd struct {
	End project.Record `json:"end"`
}

// ProjectCards is POST /v1/projects/{id}/cards: a card for each device of
// the caller's own account it names.
type ProjectCards struct {
	Cards []ProjectCard `json:"cards"`
}

// ProjectCard is a card sealed to Device with project.SealCard.
type ProjectCard struct {
	Device devicekey.ID `json:"device"`
	Sealed []byte       `json:"sealed"`
}

// ProjectJoin is POST /v1/projects/{id}/join: the join, the full key its
// enc_hash names and the device's signature (project.SignJoinDevice). The
// first machine of a side, which no add names, posts one for the key it is a
// member with, as the proof of its device. DELETE on the same path takes the
// caller's open join back.
type ProjectJoin struct {
	Join      project.Record      `json:"join"`
	Enc       devicekey.EncPublic `json:"enc"`
	DeviceSig []byte              `json:"device_sig"`
}

// ProjectStatement is POST /v1/projects/{id}/statements and its answer: the
// statement the relay keeps, which is an earlier one when the key was
// already added or the signer already removed or blocked the member.
type ProjectStatement struct {
	Statement project.Record `json:"statement"`
}

type ProjectAnnounce struct {
	Announce project.Record      `json:"announce"`
	Enc      devicekey.EncPublic `json:"enc"`
}

// ProjectSessions is PUT /v1/projects/{id}/sessions/{member} and the answer
// to its GET: an envelope of kind project.KindSessions.
type ProjectSessions struct {
	Envelope project.Envelope `json:"envelope"`
}

// ProjectSend is POST /v1/projects/{id}/messages, answered by Sent.
type ProjectSend struct {
	Envelope project.Envelope `json:"envelope"`
}

// ProjectKeep is the body of POST /v1/projects/{id}/keep, the empty object.
type ProjectKeep struct{}

// ProjectState answers GET /v1/projects/{id}. Side is the caller's.
//
// A member gets everything but Card, and both sides. Any other device of the
// side's account gets ID, State, Side, its Card with the device CardFrom
// that posted it, and in Sides the own side alone, with the ID, device and
// online state of its members.
type ProjectState struct {
	ID        string          `json:"id"`
	State     string          `json:"state"`
	Side      project.Side    `json:"side"`
	ExpiresAt time.Time       `json:"expires_at,omitzero"`
	Offer     *project.Record `json:"offer,omitempty"`
	Redeem    []byte          `json:"redeem,omitempty"`
	Accept    *project.Record `json:"accept,omitempty"`
	Sides     []ProjectSide   `json:"sides,omitempty"`
	Paused    string          `json:"paused,omitempty"`
	End       *project.Record `json:"end,omitempty"`
	EndReason string          `json:"end_reason,omitempty"`
	Card      []byte          `json:"card,omitempty"`
	CardFrom  devicekey.ID    `json:"card_from,omitzero"`
}

// ProjectSide is one side of a project. Joins are the open ones, shown to
// members of that side.
type ProjectSide struct {
	Side       project.Side      `json:"side"`
	Statements []project.Record  `json:"statements,omitempty"`
	Members    []ProjectMember   `json:"members,omitempty"`
	Joins      []ProjectOpenJoin `json:"joins,omitempty"`
}

// ProjectMember is a member with its newest announcement and the full key
// that names; before the first one, Enc is the key of its offer, redemption
// or join. Device, Join and DeviceSig are set for the caller's own side only:
// the relay's word for the member's device, and the join with that device's
// signature that proves it (project.VerifyJoinDevice).
type ProjectMember struct {
	ID        project.MemberID    `json:"id"`
	Device    devicekey.ID        `json:"device,omitzero"`
	Enc       devicekey.EncPublic `json:"enc,omitempty"`
	Announce  *project.Record     `json:"announce,omitempty"`
	Online    bool                `json:"online,omitempty"`
	Join      *project.Record     `json:"join,omitempty"`
	DeviceSig []byte              `json:"device_sig,omitempty"`
}

// ProjectOpenJoin is a join that waits for a member to sign its add, with
// the device that posted it, whose signature project.VerifyJoinDevice checks.
type ProjectOpenJoin struct {
	Device    devicekey.ID        `json:"device"`
	Join      project.Record      `json:"join"`
	Enc       devicekey.EncPublic `json:"enc"`
	DeviceSig []byte              `json:"device_sig"`
}

// ProjectEntry is a project in a ProjectList. Card is the caller's.
type ProjectEntry struct {
	ID        string       `json:"id"`
	State     string       `json:"state"`
	Side      project.Side `json:"side"`
	ExpiresAt time.Time    `json:"expires_at"`
	Paused    string       `json:"paused,omitempty"`
	EndReason string       `json:"end_reason,omitempty"`
	Card      []byte       `json:"card,omitempty"`
	CardFrom  devicekey.ID `json:"card_from,omitzero"`
}

// ProjectList answers GET /v1/projects with the projects of the caller's
// account, whether or not the caller is a member.
type ProjectList struct {
	Projects []ProjectEntry `json:"projects"`
}
