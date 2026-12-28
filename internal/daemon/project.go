package daemon

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/projdir"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

const (
	warnProjectPending          = "project_pending"
	warnProjectEnded            = "project_ended"
	warnProjectSecondRedemption = "project_second_redemption"
	warnProjectEndedRelay       = "project_ended_relay"
	warnProjectBadRedemption    = "project_bad_redemption"
	warnProjectRemoved          = "project_removed"
)

// Local end reasons of projects that links do not have.
const (
	endLeft         = "left"
	endRemoved      = "removed"
	endTooMany      = "too_many"
	endProjectLimit = "project_limit"
	endNoMachine    = "no_machine"
	endSharedKey    = "shared_key"
)

var projectEndTexts = map[string]string{
	endRevoked:          "your account ended it",
	endMisbehaved:       "your account ended it because the other person has no machine left in it that keeps to its rules",
	endNotAccepted:      "the other person accepted someone else's redemption of the invite",
	endPeer:             "the other person ended it",
	endPeerMisbehaved:   "the other person's falar ended it, reporting that a machine of your account broke its rules",
	endRelay:            "the relay ended it",
	endMissing:          "the relay no longer has it",
	endExpired:          "the invite expired before it was accepted",
	endWithdrawn:        "the relay did not answer, so the invite was withdrawn",
	endUsed:             "this invite was already used",
	endSecondRedemption: "the invite was redeemed twice",
	endBadRedemption:    "a redemption arrived that did not come from someone holding the invite",
	endRefused:          "the relay refused a change of your account, so it was ended",
	endOwnInvite:        "the invite comes from this account",
	endUnknownInvite:    "the relay does not know this invite",
	endExpiredHere:      "the invite expired before it was accepted",
	endLeft:             "this machine left it",
	endRemoved:          "this machine was removed from it",
	endTooMany:          "one of the two accounts added or removed more machines than a project can have",
	endProjectLimit:     "this account already had as many project links as its plan allows",
	endNoMachine:        "one of the two people has no machine left in it",
	endSharedKey:        "a machine of the other person has a key that was also added to your side, so falar cannot tell the sides apart",
}

// signedProjectEnds is signedEnds for projects.
var signedProjectEnds = map[string]string{
	endRevoked: project.ReasonRevoked, endWithdrawn: project.ReasonRevoked, endSecondRedemption: project.ReasonRevoked,
	endRefused: project.ReasonRevoked, endMisbehaved: project.ReasonMisbehaved, endSharedKey: project.ReasonRevoked, endTooMany: project.ReasonMisbehaved,
	endNotAccepted: project.ReasonNotAccepted, endBadRedemption: project.ReasonNotAccepted, endExpiredHere: project.ReasonRevoked,
}

const (
	textNoProjectRelay  = "the relay does not support project links yet"
	textProjectLimit    = "this account already has as many project links as its plan allows; end one with falar project end, or see falar plan"
	textElsewhere       = "this project is being set up on another machine of your account; finish it there"
	textLinkInviteGiven = "this is an invite to a session link; redeem it with falar link redeem"
)

// TextNoProjectCard tells why this machine cannot join a project yet.
const TextNoProjectCard = "no machine of this account has told this one about the project yet; one that is in it has to be online, so try again in a moment"

// TextProjectJoined and TextProjectWaiting refuse an end that would do
// something else than the person confirmed.
const (
	TextProjectJoined  = "this machine has joined the project meanwhile; nothing was ended, run the command again"
	TextProjectWaiting = "this machine still waits to join the project; nothing was ended, run the command again"
)

// TextProjectRemoveChanged refuses a remove that would end the project
// although the person was not told so, or the other way round.
const TextProjectRemoveChanged = "the account's machines in this project changed since they were shown, and with them whether this ends the project; nothing was changed, run the command again"

// projectRedeemRefusals is redeemRefusals for projects.
var projectRedeemRefusals = map[string]struct{ reason, text string }{
	api.CodeExpired:      {endExpired, textInviteExpired},
	api.CodeForbidden:    {endOwnInvite, textInviteOwn},
	api.CodeNotFound:     {endUnknownInvite, textInviteUnknown},
	api.CodeProjectLimit: {endProjectLimit, textProjectLimit},
	api.CodeLimitReached: {endProjectLimit, textProjectLimit},
}

// stepLeave is the step of a stored request that takes an open join back. Its
// keys stay until the relay answers: the machine may have become a member
// meanwhile, and then signs its own remove.
const stepLeave = "leave"

// projectRequest is linkRequest for a project.
type projectRequest struct {
	Step     string               `json:"step"`
	Redeem   *api.ProjectRedeem   `json:"redeem,omitempty"`
	Accept   *api.ProjectAccept   `json:"accept,omitempty"`
	Join     *api.ProjectJoin     `json:"join,omitempty"`
	Announce *api.ProjectAnnounce `json:"announce,omitempty"`
	End      *api.ProjectEnd      `json:"end,omitempty"`
}

func (r projectRequest) encode() []byte {
	b, _ := json.Marshal(r) // byte strings and records only
	return b
}

func decodeProjectRequest(b []byte) (projectRequest, error) {
	var r projectRequest
	if err := json.Unmarshal(b, &r); err != nil {
		return projectRequest{}, fmt.Errorf("daemon: stored project request: %w", err)
	}
	return r, nil
}

var errProjectElsewhere = userErr(http.StatusConflict, "%s", textElsewhere)

var errProjectKeysMissing = errors.New("daemon: the keys of a project are missing")

func (d *daemon) currentProjectKeys() keystore.LinkKeys {
	d.projKeyMu.Lock()
	defer d.projKeyMu.Unlock()
	return d.projKeys
}

// updateProjectKeys saves fn's change of the project keys; nothing changes
// when the save fails.
func (d *daemon) updateProjectKeys(fn func(keystore.LinkKeys) keystore.LinkKeys) error {
	d.projKeyMu.Lock()
	defer d.projKeyMu.Unlock()
	next := fn(d.projKeys)
	if err := d.cfg.projectKeySaver.Save(next); err != nil {
		return fmt.Errorf("daemon: save the project keys: %w", err)
	}
	d.projKeys = next
	return nil
}

func (d *daemon) dropProjectKeys(id string) {
	if _, ok := d.currentProjectKeys().Get(id); !ok {
		return
	}
	if err := d.updateProjectKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.Without(id) }); err != nil {
		d.log.Error("cannot delete the keys of a project", "project", id, "err", err)
	}
}

// projectSigner returns this machine's signing key in project id.
func (d *daemon) projectSigner(id string) (*devicekey.Signer, error) {
	sl, ok := d.currentProjectKeys().Get(id)
	if !ok {
		return nil, errProjectKeysMissing
	}
	return devicekey.NewSigner(sl.Seed), nil
}

// newProjectKeys makes this machine's keys for project id and saves them.
func (d *daemon) newProjectKeys(id string, secret []byte, now time.Time) (*devicekey.Signer, *devicekey.EncKey, error) {
	seed, err := devicekey.NewSeed()
	if err != nil {
		return nil, nil, err
	}
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		return nil, nil, err
	}
	b, err := enc.Bytes()
	if err != nil {
		return nil, nil, err
	}
	sl := keystore.StoredLink{Link: id, Seed: seed, Enc: []keystore.StoredEnc{{Key: b, Created: now}}, Secret: secret, Created: now}
	if err := d.updateProjectKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(sl) }); err != nil {
		return nil, nil, err
	}
	return devicekey.NewSigner(seed), enc, nil
}

// cleanProjectKeys is cleanLinkKeys for projects.
func (d *daemon) cleanProjectKeys() {
	for _, sl := range d.currentProjectKeys().Links {
		if err := d.cleanProjectKey(sl); err != nil {
			d.log.Error("cannot tell whether the keys of a project are needed", "project", sl.Link, "err", err)
			return
		}
	}
}

// cleanProjectKey drops sl unless its project needs it. Under projMu, no new
// keys wait for the row of a machine that joins again.
func (d *daemon) cleanProjectKey(sl keystore.StoredLink) error {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, ok, err := d.store.Project(sl.Link)
	if err != nil {
		return err
	}
	needed := d.now().Sub(sl.Created) < orphanKeyAge
	if ok {
		if needed, err = d.projectKeysNeeded(p); err != nil {
			return err
		}
	}
	if !needed {
		d.dropProjectKeys(sl.Link)
	}
	return nil
}

// leavePending reports whether the relay has not answered yet to p's join
// being taken back.
func leavePending(p store.Project) bool {
	if p.Pending == nil {
		return false
	}
	req, err := decodeProjectRequest(p.Pending)
	return err == nil && req.Step == stepLeave
}

// checkProjectLabel refuses a label that is not valid or that a project
// which has not ended uses.
func (d *daemon) checkProjectLabel(label string) error {
	if names.ValidName(label) != nil || strings.HasPrefix(label, "-") || isLinkID(label) {
		return userErr(http.StatusBadRequest, "invalid label: a label is 1 to %d bytes without control characters, quotes, backslashes, <, > or &; it does not start with - and is not 32 hex digits", names.MaxLen)
	}
	_, taken, err := d.store.ProjectByLabel(label)
	if err != nil {
		return err
	}
	if taken {
		return userErr(http.StatusConflict, "a project labelled %q exists already", label)
	}
	return nil
}

func folderChoice(c projdir.Choice) ProjectFolder {
	return ProjectFolder{Choice: choiceOf(c.Root), Folder: c.Folder}
}

func choiceOf(r projdir.Root) string {
	if r.Repo != "" && r.Rel == "" {
		return ProjectWholeRepository
	}
	return ProjectOneFolder
}

// projectFolders lists the folders a project set up in r.Dir can have.
func (d *daemon) projectFolders(_ context.Context, r ProjectFolderReq) (ProjectFolders, error) {
	cs, err := projectChoices(r.Dir)
	if err != nil {
		return ProjectFolders{}, err
	}
	var out ProjectFolders
	for _, c := range cs {
		out.Folders = append(out.Folders, folderChoice(c))
	}
	return out, nil
}

func projectChoices(dir string) ([]projdir.Choice, error) {
	cs, err := projdir.Choices(dir)
	if err != nil {
		return nil, userErr(http.StatusBadRequest, "this folder cannot be a project: %s", trimProjdir(err))
	}
	return cs, nil
}

func trimProjdir(err error) string { return strings.TrimPrefix(err.Error(), "projdir: ") }

// projectRoot works out the root the person chose. What they saw came
// through a terminal and may have changed since, so it only has to match.
func projectRoot(p ProjectPlace) (projdir.Choice, error) {
	cs, err := projectChoices(p.Dir)
	if err != nil {
		return projdir.Choice{}, err
	}
	for _, c := range cs {
		if folderChoice(c) != p.ProjectFolder {
			continue
		}
		if err := c.Root.Refused(); err != nil {
			return projdir.Choice{}, userErr(http.StatusBadRequest, "this folder cannot be a project: %s", trimProjdir(err))
		}
		return c, nil
	}
	return projdir.Choice{}, userErr(http.StatusConflict, "the project's folder changed since it was shown; run the command again")
}

// noProjectRelay reports whether err is the answer of a relay that knows no
// project routes.
func noProjectRelay(err error) bool {
	var ae *relay.APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// noProjectsThere reports whether the relay knows no projects at all, as one
// that went back to an earlier release: it answers not_found for everything
// about them. It also does when the relay does not say.
func (d *daemon) noProjectsThere(ctx context.Context) bool {
	_, err := limited(ctx, d.relay.Projects)
	return err != nil
}

// errStillThere is the outcome of a request about a project the relay has,
// although it answered not_found. It is made again.
var errStillThere = errors.New("daemon: the relay did not find a project it has")

// stillThere reports whether the relay may have project id with this machine in
// it although a request about it was answered with not_found, as one that was
// being replaced does. A machine that is out gets not_found too.
func (d *daemon) stillThere(ctx context.Context, id string) bool {
	list, err := d.listForStep(ctx)
	if err != nil {
		return true
	}
	if !slices.ContainsFunc(list, func(e api.ProjectEntry) bool { return e.ID == id && e.State != api.ProjectEnded }) {
		return false
	}
	ps, err := d.stateForStep(ctx, id)
	return err != nil || ps.Offer != nil
}

// projectJoinRefusals end a join. After anything else it may be open at the
// relay, so it is sent again.
var projectJoinRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeConflict: true, api.CodeForbidden: true, api.CodeNotFound: true, api.CodeLimitReached: true,
	api.CodeRateLimited: true, api.CodeDeviceNotActive: true,
}

// projectCreateRefusals is createRefusals for projects.
var projectCreateRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeConflict: true, api.CodeLimitReached: true, api.CodeRateLimited: true, api.CodeDeviceNotActive: true,
	api.CodeProjectLimit: true, api.CodeDevicePaused: true,
}

// inviteProject creates a project for a folder and returns its invite, in
// the order inviteLink keeps.
func (d *daemon) inviteProject(ctx context.Context, r ProjectInviteReq) (ProjectInvite, error) {
	if err := d.blocked(); err != nil {
		return ProjectInvite{}, err
	}
	place, err := projectRoot(r.Place)
	if err != nil {
		return ProjectInvite{}, err
	}
	id, err := project.NewID()
	if err != nil {
		return ProjectInvite{}, err
	}
	secret, err := project.NewSecret()
	if err != nil {
		return ProjectInvite{}, err
	}
	release, err := d.holdRequests(ctx, id.String())
	if err != nil {
		return ProjectInvite{}, err
	}
	defer release()
	p, create, err := d.storeProjectInvite(r, place, id, secret)
	if err != nil {
		return ProjectInvite{}, err
	}
	created, err := d.relay.CreateProject(ctx, create)
	switch code := relay.ErrorCode(err); {
	case err == nil && created.ID == p.ID:
	case projectCreateRefusals[code] || noProjectRelay(err):
		if err := d.answered(p, func(p store.Project) error { return d.deleteProject(p.ID) }); err != nil && !errors.Is(err, errProjectMoved) {
			return ProjectInvite{}, err
		}
		switch {
		case noProjectRelay(err):
			return ProjectInvite{}, userErr(http.StatusConflict, "%s", textNoProjectRelay)
		case code == api.CodeProjectLimit:
			return ProjectInvite{}, userErr(http.StatusConflict, "%s", textProjectLimit)
		}
		return ProjectInvite{}, d.relayFailure(http.StatusBadGateway, "the relay refused the invite", err)
	default:
		err := d.answered(p, func(p store.Project) error {
			d.endProject(p, endWithdrawn, "the relay did not answer an invite")
			return nil
		})
		if err != nil && !errors.Is(err, errProjectMoved) {
			return ProjectInvite{}, err
		}
		return ProjectInvite{}, userErr(http.StatusBadGateway, "%s", textWithdrawn)
	}
	inv := project.Invite{Project: id, Sign: p.OwnSign, Secret: secret}
	return ProjectInvite{ID: p.ID, Invite: inv.String(), ExpiresAt: p.ExpiresAt}, nil
}

// deleteProject drops the project id and its keys. The caller holds projMu.
func (d *daemon) deleteProject(id string) error {
	if err := d.store.DeleteProject(id); err != nil {
		return err
	}
	d.dropProjectKeys(id)
	d.forgetProject(id)
	return nil
}

// storeProjectInvite makes and stores the project of an invite, before the
// relay hears of it.
func (d *daemon) storeProjectInvite(r ProjectInviteReq, place projdir.Choice, id project.ID, secret project.Secret) (store.Project, api.ProjectCreate, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if err := d.checkProjectLabel(r.Label); err != nil {
		return store.Project{}, api.ProjectCreate{}, err
	}
	now := d.nowSecond()
	signer, enc, err := d.newProjectKeys(id.String(), secret[:], now)
	if err != nil {
		return store.Project{}, api.ProjectCreate{}, err
	}
	pub := enc.Public()
	offer, err := project.SignOffer(signer, project.Offer{Project: id, EncHash: pub.Hash(), CreatedAt: now, ExpiresAt: now.Add(project.MaxInviteLife)})
	if err != nil {
		d.dropProjectKeys(id.String())
		return store.Project{}, api.ProjectCreate{}, err
	}
	p := store.Project{ID: id.String(), Side: project.SideInviter, State: store.ProjectInvited, Label: r.Label, Repo: place.Root.Repo,
		Rel: place.Root.Rel, Dir: place.Root.Dir, Folder: place.Folder, OwnSign: signer.PublicKey(), OwnKeySince: now, CreatedAt: now,
		ExpiresAt: now.Add(project.MaxInviteLife)}
	p.Roots[project.SideInviter] = signer.PublicKey()
	if err := d.store.PutProject(p, pub.KeyID()); err != nil {
		d.dropProjectKeys(p.ID)
		return store.Project{}, api.ProjectCreate{}, err
	}
	return p, api.ProjectCreate{Offer: offer, Enc: pub}, nil
}

// resolveProject finds the project ref names, as resolveLink does.
func (d *daemon) resolveProject(ref string) (store.Project, error) {
	var p store.Project
	var ok bool
	var err error
	if isLinkID(ref) {
		p, ok, err = d.store.Project(ref)
	} else {
		p, ok, err = d.store.ProjectByLabel(ref)
	}
	if err == nil && !ok {
		err = userErr(http.StatusNotFound, "this machine is in no project %q", ref)
		if known, kerr := d.knownProjects(); kerr == nil && slices.ContainsFunc(known, func(k knownProject) bool {
			return k.State != api.ProjectActive && (k.ID == ref || k.Label != "" && k.Label == ref)
		}) {
			err = errProjectElsewhere
		}
	}
	return p, err
}

// projectInvite rebuilds the invite of a project while nobody has redeemed
// it.
func (d *daemon) projectInvite(_ context.Context, ref string) (ProjectInvite, error) {
	p, err := d.resolveProject(ref)
	if err != nil {
		return ProjectInvite{}, err
	}
	sl, ok := d.currentProjectKeys().Get(p.ID)
	if p.Side != project.SideInviter || p.State != store.ProjectInvited || !d.now().Before(p.ExpiresAt) || !ok || len(sl.Secret) != len(project.Secret{}) {
		return ProjectInvite{}, userErr(http.StatusConflict, "project %q has no invite to show", p.Label)
	}
	inv := project.Invite{Project: p.PID(), Sign: p.OwnSign, Secret: project.Secret(sl.Secret)}
	return ProjectInvite{ID: p.ID, Invite: inv.String(), ExpiresAt: p.ExpiresAt}, nil
}

// projectFingerprint answers the fingerprint of a project this machine
// redeemed, which its user reads out to the inviter.
func (d *daemon) projectFingerprint(_ context.Context, ref string) (ProjectFingerprint, error) {
	p, err := d.resolveProject(ref)
	if err != nil {
		return ProjectFingerprint{}, err
	}
	if p.Side != project.SideRedeemer || p.State == store.ProjectEnded || p.Fingerprint == "" {
		return ProjectFingerprint{}, userErr(http.StatusConflict, "project %q has no fingerprint to show", p.Label)
	}
	return ProjectFingerprint{Fingerprint: p.Fingerprint}, nil
}

// redeemProject redeems an invite for a folder, as redeemLink does for a
// session.
func (d *daemon) redeemProject(ctx context.Context, r ProjectRedeemReq) (ProjectInfo, error) {
	if err := d.blocked(); err != nil {
		return ProjectInfo{}, err
	}
	inv, err := project.ParseInvite(r.Invite)
	switch {
	case errors.Is(err, project.ErrLinkInvite):
		return ProjectInfo{}, userErr(http.StatusBadRequest, "%s", textLinkInviteGiven)
	case err != nil:
		return ProjectInfo{}, userErr(http.StatusBadRequest, "%s", textInviteTypo)
	}
	id := inv.Project.String()
	release, err := d.holdRequests(ctx, id)
	if err != nil {
		return ProjectInfo{}, err
	}
	defer release()
	held, ok, err := d.store.Project(id)
	if err != nil {
		return ProjectInfo{}, err
	}
	place, err := projectRoot(r.Place)
	if err != nil {
		return ProjectInfo{}, err
	}
	if ok {
		return d.redeemProjectAgain(ctx, held, place.Root, r)
	}
	if err := d.checkProjectLabel(r.Label); err != nil {
		return ProjectInfo{}, err
	}
	o, err := d.projectOffer(ctx, inv)
	if err != nil {
		return ProjectInfo{}, err
	}
	p, err := d.storeProjectRedeem(r, place, inv, o)
	if err != nil {
		return ProjectInfo{}, err
	}
	return d.finishProjectRedeem(ctx, p)
}

// storeProjectRedeem makes and stores the redemption of inv, whose offer is o.
func (d *daemon) storeProjectRedeem(r ProjectRedeemReq, place projdir.Choice, inv project.Invite, o project.Offer) (store.Project, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	id := inv.Project.String()
	if err := d.checkProjectLabel(r.Label); err != nil {
		return store.Project{}, err // another one took it during the request
	}
	now := d.nowSecond()
	if !now.Before(o.ExpiresAt) {
		return store.Project{}, userErr(http.StatusConflict, "%s", textInviteExpired)
	}
	signer, enc, err := d.newProjectKeys(id, nil, now)
	if err != nil {
		return store.Project{}, err
	}
	pub := enc.Public()
	sealed, err := project.SealRedeem(inv.Secret, signer, project.Redeem{Project: inv.Project, EncHash: pub.Hash(), Files: r.Files, CreatedAt: now})
	if err != nil {
		d.dropProjectKeys(id)
		return store.Project{}, err
	}
	p := store.Project{ID: id, Side: project.SideRedeemer, State: store.ProjectRedeeming, Label: r.Label, Repo: place.Root.Repo, Rel: place.Root.Rel,
		Dir: place.Root.Dir, Folder: place.Folder, Fingerprint: project.Fingerprint(inv.Project, inv.Sign, signer.PublicKey(), inv.Secret),
		FilesIn: r.Files, Wake: r.Wake, OwnSign: signer.PublicKey(), OwnKeySince: now, CreatedAt: now, ExpiresAt: o.ExpiresAt,
		Pending: projectRequest{Step: api.ProjectStepRedeem, Redeem: &api.ProjectRedeem{Sealed: sealed, Enc: pub}}.encode()}
	p.Roots[project.SideInviter], p.Roots[project.SideRedeemer] = inv.Sign, signer.PublicKey()
	if err := d.store.PutProject(p, pub.KeyID()); err != nil {
		d.dropProjectKeys(id)
		return store.Project{}, err
	}
	return p, nil
}

// redeemProjectAgain is redeemAgain for a project.
func (d *daemon) redeemProjectAgain(ctx context.Context, held store.Project, root projdir.Root, r ProjectRedeemReq) (ProjectInfo, error) {
	switch {
	case held.Side == project.SideInviter:
		return ProjectInfo{}, userErr(http.StatusConflict, "%s", textInviteOwn)
	case held.State != store.ProjectRedeeming:
		return ProjectInfo{}, userErr(http.StatusConflict, "%s", textRedeemedHere)
	case rootOf(held) != root || r.Label != held.Label || r.Files != held.FilesIn || r.Wake != held.Wake:
		return ProjectInfo{}, userErr(http.StatusConflict, "a redemption of this invite as %q is still being sent; see falar project", held.Label)
	}
	return d.finishProjectRedeem(ctx, held)
}

// projectOffer fetches the offer inv is for and checks it against inv.
func (d *daemon) projectOffer(ctx context.Context, inv project.Invite) (project.Offer, error) {
	po, err := d.relay.ProjectOffer(ctx, inv.Project.String())
	if err != nil {
		if noProjectRelay(err) && d.noProjectsThere(ctx) {
			return project.Offer{}, userErr(http.StatusConflict, "%s", textNoProjectRelay)
		}
		if text, ok := projectRedeemText(relay.ErrorCode(err)); ok {
			return project.Offer{}, userErr(http.StatusConflict, "%s", text)
		}
		return project.Offer{}, d.relayFailure(http.StatusBadGateway, "the invite's offer is unavailable", err)
	}
	o, err := project.VerifyOffer(po.Offer, inv.Sign)
	if err != nil || o.Project != inv.Project || !keyMatches(po.Enc, o.EncHash) {
		return project.Offer{}, userErr(http.StatusBadGateway, "the relay served an offer that does not match the invite; nothing was stored")
	}
	return o, nil
}

func rootOf(p store.Project) projdir.Root { return projdir.Root{Repo: p.Repo, Rel: p.Rel, Dir: p.Dir} }

func projectRedeemText(code string) (string, bool) {
	if code == api.CodeConflict {
		return textInviteUsed, true
	}
	rr, ok := projectRedeemRefusals[code]
	return rr.text, ok
}

// finishProjectRedeem posts the stored redemption of p and reports the
// outcome.
func (d *daemon) finishProjectRedeem(ctx context.Context, p store.Project) (ProjectInfo, error) {
	err := d.resendProject(ctx, p)
	cur, ok, rerr := d.store.Project(p.ID)
	switch {
	case rerr != nil:
		return ProjectInfo{}, rerr
	case !ok:
		return ProjectInfo{}, userErr(http.StatusConflict, "the relay refused the redemption")
	case cur.State == store.ProjectEnded && cur.EndReason == endUsed:
		return ProjectInfo{}, userErr(http.StatusConflict, "%s", textInviteUsed)
	case cur.State == store.ProjectEnded:
		for _, rr := range projectRedeemRefusals {
			if rr.reason == cur.EndReason {
				return ProjectInfo{}, userErr(http.StatusConflict, "%s", rr.text)
			}
		}
	case cur.State == store.ProjectRedeeming:
		if errors.Is(err, errPaused) || refusedPaused(err) {
			return ProjectInfo{}, errPaused
		}
		return ProjectInfo{}, userErr(http.StatusBadGateway, "the relay did not take the redemption yet; it is sent again, or run the command again")
	}
	info := d.projectInfo(cur, d.projectSnapshot())
	info.Fingerprint = cur.Fingerprint
	return info, nil
}

// acceptProject accepts the pinned redemption of a project, as acceptLink
// does.
func (d *daemon) acceptProject(ctx context.Context, ref string, r ProjectAcceptReq) (ProjectInfo, error) {
	if err := d.blocked(); err != nil {
		return ProjectInfo{}, err
	}
	named, err := d.resolveProject(ref)
	if err != nil {
		return ProjectInfo{}, err
	}
	release, err := d.holdRequests(ctx, named.ID)
	if err != nil {
		return ProjectInfo{}, err
	}
	defer release()
	p, err := d.storeProjectAccept(named.ID, r)
	if errors.Is(err, errInviteExpired) {
		// Nothing is signed past expires_at; the state read decides the end.
		_ = d.syncProjectHeld(ctx, named.ID)
		return ProjectInfo{}, userErr(http.StatusConflict, "project %q: %s", named.Label, projectEndTexts[endExpired])
	}
	if err != nil {
		return ProjectInfo{}, err
	}
	err = d.resendProject(ctx, p)
	if err != nil && relay.ErrorCode(err) == "" && !errors.Is(err, errProjectMoved) {
		return ProjectInfo{}, userErr(http.StatusBadGateway, "the relay did not take the acceptance yet; it is sent again")
	}
	// The state read posts this machine's first key and its cards.
	if serr := d.syncProjectHeld(ctx, p.ID); serr != nil {
		d.log.Warn("project sync failed", "project", p.ID, "err", cutForLog(serr.Error()))
	}
	return d.projectInfoByID(p.ID)
}

var errInviteExpired = errors.New("daemon: the invite expired before it was accepted")

// storeProjectAccept checks the fingerprint in r against the redemption pinned
// for project id, and stores the acceptance of that one.
func (d *daemon) storeProjectAccept(id string, r ProjectAcceptReq) (store.Project, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, err := d.resolveProject(id)
	if err != nil {
		return p, err
	}
	if err := acceptableProject(p); err != nil {
		return p, err
	}
	typed, err := xlink.ParseFingerprint(r.Fingerprint)
	if err != nil {
		return p, userErr(http.StatusBadRequest, "invalid fingerprint")
	}
	pinned := p.Fingerprint
	if !xlink.IsFingerprintHash(pinned) {
		pinned = xlink.FingerprintHash(pinned) // an acceptance waits for the relay
	}
	if subtle.ConstantTimeCompare([]byte(xlink.FingerprintHash(typed)), []byte(pinned)) != 1 {
		return p, userErr(http.StatusConflict, "%s", TextFingerprintMismatch)
	}
	if p.Pending != nil && (r.Files != p.FilesIn || r.Wake != p.Wake) {
		return p, userErr(http.StatusConflict, "an acceptance of project %q with other answers about files and waking is still being sent; see falar project", p.Label)
	}
	if p.Pending != nil {
		return p, nil
	}
	if !d.now().Before(p.ExpiresAt) {
		return p, errInviteExpired
	}
	signer, err := d.projectSigner(p.ID)
	if err != nil {
		return p, err
	}
	rec, err := project.SignAccept(signer, project.Accept{Project: p.PID(), Redeemer: p.Roots[project.SideRedeemer], Files: r.Files, Time: d.nowSecond()})
	if err != nil {
		return p, err
	}
	p.Pending = projectRequest{Step: api.ProjectStepAccept, Accept: &api.ProjectAccept{Accept: rec}}.encode()
	p.FilesIn, p.Wake, p.Fingerprint = r.Files, r.Wake, typed
	return p, d.store.UpdateProject(p, devicekey.KeyID{})
}

// acceptableProject refuses a project that does not wait for this machine's
// acceptance.
func acceptableProject(p store.Project) error {
	if p.Side != project.SideInviter || p.State != store.ProjectRedeemed || p.Roots[project.SideRedeemer] == nil {
		return userErr(http.StatusConflict, "project %q is not waiting for an acceptance on this machine", p.Label)
	}
	return nil
}

// scopableProject refuses a change of what p lets in that takes files as
// files says.
func scopableProject(p store.Project, files bool) error {
	switch {
	case p.State == store.ProjectEnded:
		return userErr(http.StatusConflict, "project %q has ended", p.Label)
	case files == p.FilesIn:
		return nil
	case p.State != store.ProjectActive:
		return userErr(http.StatusConflict, "project %q is not active yet; whether it takes files can change once it is", p.Label)
	case p.Pending != nil:
		return userErr(http.StatusConflict, "project %q: an earlier change has not reached the relay yet; try again once it has", p.Label)
	}
	return nil
}

// scopeProject changes what this machine lets in over a project. Wake
// reaches the other side with the next session list; a change of files is
// announced, stored before the post.
func (d *daemon) scopeProject(ctx context.Context, ref string, r ProjectScope) (ProjectInfo, error) {
	if err := d.blocked(); err != nil {
		return ProjectInfo{}, err
	}
	named, err := d.resolveProject(ref)
	if err != nil {
		return ProjectInfo{}, err
	}
	release, err := d.holdRequests(ctx, named.ID)
	if err != nil {
		return ProjectInfo{}, err
	}
	defer release()
	p, err := d.storeProjectScope(named.ID, r)
	if err != nil {
		return ProjectInfo{}, err
	}
	wakeUp(d.projListWake)
	if p.Pending != nil {
		d.syncRefused(p.ID, d.resendProject(ctx, p))
	}
	return d.projectInfoByID(p.ID)
}

func (d *daemon) storeProjectScope(id string, r ProjectScope) (store.Project, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, err := d.resolveProject(id)
	if err != nil {
		return p, err
	}
	if err := scopableProject(p, r.Files); err != nil {
		return p, err
	}
	if r.Files != p.FilesIn {
		if p.Pending, err = d.projectAnnouncement(p, r.Files, nil); err != nil {
			return p, err
		}
	}
	p.FilesIn, p.Wake = r.Files, r.Wake
	return p, d.store.UpdateProject(p, devicekey.KeyID{})
}

// endOrStopWaiting ends a project for both sides, in a stop too, or gives up
// joining one, which goes on without this machine. That is stored at once,
// whatever a sync waits for, and a sync tells the relay.
func (d *daemon) endOrStopWaiting(_ context.Context, ref string, r ProjectEndReq) (ProjectInfo, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	p, err := d.resolveProject(ref)
	if err != nil {
		return ProjectInfo{}, err
	}
	switch joining := p.State == store.ProjectJoining; {
	case p.State == store.ProjectEnded:
		return ProjectInfo{}, userErr(http.StatusConflict, "project %q has ended already", p.Label)
	case r.Waiting && !joining:
		return ProjectInfo{}, userErr(http.StatusConflict, "%s", TextProjectJoined)
	case joining && !r.Waiting:
		return ProjectInfo{}, userErr(http.StatusConflict, "%s", TextProjectWaiting)
	case joining:
		p.Pending = projectRequest{Step: stepLeave}.encode()
		if d.closeProject(p, endLeft, "the user gave up joining", d.nowSecond()) {
			d.projSyncs.add(p.ID)
		}
	default:
		d.endProject(p, endRevoked, "ended by the user")
	}
	return d.projectInfoByID(p.ID)
}

// endProject ends p here for reason, as endLink does for a link, and leaves it
// to a sync to tell the relay. The caller holds projMu.
func (d *daemon) endProject(p store.Project, reason, detail string) {
	now := d.nowSecond()
	p.Pending = nil
	if signed, ok := signedProjectEnds[reason]; ok {
		var err error
		if p.Pending, err = d.projectEndRequest(p, signed, now); err != nil {
			d.log.Error("cannot sign the end of a project", "project", p.ID, "err", err)
		}
	}
	if d.closeProject(p, reason, detail, now) {
		d.projSyncs.add(p.ID)
	}
}

func (d *daemon) projectEndRequest(p store.Project, reason string, now time.Time) ([]byte, error) {
	signer, err := d.projectSigner(p.ID)
	if err != nil {
		return nil, err
	}
	rec, err := project.SignEnd(signer, project.End{Project: p.PID(), Side: p.Side, Reason: reason, Time: now})
	if err != nil {
		return nil, err
	}
	return projectRequest{Step: api.ProjectStepEnd, End: &api.ProjectEnd{End: rec}}.encode(), nil
}

// closeProject stores p, with the request it has pending, as ended for
// reason, drops what only an open project needs, and reports whether it
// could.
func (d *daemon) closeProject(p store.Project, reason, detail string, at time.Time) bool {
	err := d.store.UpdateProject(p, devicekey.KeyID{})
	var cerr error
	if err == nil {
		err, cerr = d.store.EndProject(p.ID, reason, at)
	}
	if err != nil {
		d.log.Error("cannot store the end of a project", "project", p.ID, "err", err)
		return false
	}
	d.fileCheckpointFailed(cerr)
	p.State, p.EndReason = store.ProjectEnded, reason
	if needed, err := d.projectKeysNeeded(p); err != nil {
		d.log.Error("cannot read a project's statements", "err", err) // the next start drops the keys
	} else if !needed {
		d.dropProjectKeys(p.ID)
	}
	d.forgetProject(p.ID)
	d.sweepSpool()
	d.clearLinkWarning(warnProjectPending, p.ID)
	d.log.Info("project ended", "project", p.ID, "reason", reason, "detail", detail)
	return true
}

// keepProject makes a project the one its account keeps when the plan allows
// fewer.
func (d *daemon) keepProject(ctx context.Context, ref string) (ProjectInfo, error) {
	id, err := d.accountProject(ref)
	if err != nil {
		return ProjectInfo{}, err
	}
	err = d.relay.KeepProject(ctx, id)
	d.syncRefused(id, err)
	switch relay.ErrorCode(err) {
	case "":
		if err != nil {
			return ProjectInfo{}, d.relayFailure(http.StatusBadGateway, "the choice of the project did not reach the relay", err)
		}
	case api.CodeRateLimited:
		return ProjectInfo{}, userErr(http.StatusTooManyRequests, "the project to keep was changed too often in the last 24 hours; try again later")
	case api.CodeConflict:
		return ProjectInfo{}, userErr(http.StatusConflict, "this project has ended")
	default:
		return ProjectInfo{}, d.relayFailure(http.StatusBadGateway, "the relay refused the choice of the project", err)
	}
	if err := d.syncProjects(ctx); err != nil {
		d.log.Warn("project sync failed", "err", cutForLog(err.Error()))
	}
	return d.projectInfoByID(id)
}

// accountProject is the ID of the account's project ref names, one this
// machine takes part in or not.
func (d *daemon) accountProject(ref string) (string, error) {
	p, err := d.resolveProject(ref)
	if err == nil {
		return p.ID, nil
	}
	known, kerr := d.knownProjects()
	if kerr != nil {
		return "", kerr
	}
	found := ""
	for _, k := range known {
		if k.ID == ref || k.Label != "" && k.Label == ref {
			if found != "" {
				return "", userErr(http.StatusConflict, "several projects are labelled %q; name the project by its ID", ref)
			}
			found = k.ID
		}
	}
	if found == "" {
		return "", userErr(http.StatusNotFound, "this account has no project %q", ref)
	}
	return found, nil
}

// addProject has this machine join a project of its account. Everything it
// rests on comes from a card that an active device of the verified chain
// signed, never from the relay.
func (d *daemon) addProject(ctx context.Context, r ProjectAddReq) (ProjectInfo, error) {
	if err := d.blocked(); err != nil {
		return ProjectInfo{}, err
	}
	if p, err := d.resolveProject(r.Project); err == nil && p.State != store.ProjectEnded {
		return ProjectInfo{}, userErr(http.StatusConflict, "this machine is in project %q already", p.Label)
	}
	place, err := projectRoot(r.Place)
	if err != nil {
		return ProjectInfo{}, err
	}
	entries, err := d.relay.Projects(ctx)
	if noProjectRelay(err) {
		return ProjectInfo{}, userErr(http.StatusConflict, "%s", textNoProjectRelay)
	}
	if err != nil {
		return ProjectInfo{}, d.relayFailure(http.StatusBadGateway, "the account's projects are unavailable", err)
	}
	entry, card, err := d.pickCard(entries, r.Project)
	if err != nil {
		return ProjectInfo{}, err
	}
	release, err := d.holdRequests(ctx, entry.ID)
	if err != nil {
		return ProjectInfo{}, err
	}
	defer release()
	label := cmp.Or(r.Label, card.Label)
	if err := d.checkProjectLabel(label); err != nil {
		return ProjectInfo{}, err
	}
	// The rows and keys of an earlier membership go with this one, so what it
	// still had to say has to be out.
	if old, ok, err := d.store.Project(entry.ID); err != nil || ok && old.State == store.ProjectEnded &&
		errors.Join(d.resendProject(ctx, old), d.postStatements(ctx, old.ID)) != nil {
		return ProjectInfo{}, cmp.Or(err, errStillLeaving(label))
	}
	p, err := d.storeProjectJoin(r, place, entry, card, label)
	if err != nil {
		return ProjectInfo{}, err
	}
	if err := d.resendProject(ctx, p); projectJoinRefusals[relay.ErrorCode(err)] {
		derr := d.answered(p, func(p store.Project) error { return d.deleteProject(p.ID) })
		if derr != nil && !errors.Is(derr, errProjectMoved) {
			return ProjectInfo{}, derr
		}
		return ProjectInfo{}, d.joinRefusal(label, err)
	}
	d.projSyncs.add(p.ID)
	return d.projectInfoByID(p.ID)
}

func errStillLeaving(label string) error {
	return userErr(http.StatusBadGateway, "the relay does not know yet that this machine left project %q; try again", label)
}

// storeProjectJoin makes new keys and a join for the project of entry and puts
// them in the place of an earlier membership that owes the relay nothing.
func (d *daemon) storeProjectJoin(r ProjectAddReq, place projdir.Choice, entry api.ProjectEntry, card project.Card, label string) (store.Project, error) {
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if err := d.checkProjectLabel(label); err != nil {
		return store.Project{}, err // another one took it during the requests
	}
	old, ok, err := d.store.Project(entry.ID)
	switch {
	case err != nil:
		return store.Project{}, err
	case ok && old.State != store.ProjectEnded:
		return store.Project{}, userErr(http.StatusConflict, "this machine is in project %q already", old.Label)
	case ok:
		// Replacing the row deletes the statements with it.
		if owed, err := d.owedStatements(old.ID); err != nil || len(owed) > 0 || old.Pending != nil {
			return store.Project{}, cmp.Or(err, errStillLeaving(label))
		}
	}
	now := d.nowSecond()
	signer, enc, err := d.newProjectKeys(entry.ID, nil, now)
	if err != nil {
		return store.Project{}, err
	}
	pub := enc.Public()
	join, err := d.signProjectJoin(signer, pub, project.Join{Project: card.Project, Side: card.Side, Files: r.Files, Time: now})
	if err != nil {
		d.dropProjectKeys(entry.ID)
		return store.Project{}, err
	}
	p := store.Project{ID: entry.ID, Side: card.Side, State: store.ProjectJoining, Label: label, Repo: place.Root.Repo, Rel: place.Root.Rel,
		Dir: place.Root.Dir, Folder: place.Folder, FilesIn: r.Files, Wake: r.Wake, OwnSign: signer.PublicKey(), OwnKeySince: now,
		CreatedAt: now, ExpiresAt: entry.ExpiresAt,
		Pending: projectRequest{Step: api.ProjectStepJoin, Join: &join}.encode()}
	p.Roots[0], p.Roots[1] = card.Roots[0], card.Roots[1]
	if err := d.store.PutProject(p, pub.KeyID()); err != nil {
		d.dropProjectKeys(p.ID)
		return store.Project{}, err
	}
	d.forgetProject(p.ID)
	return p, nil
}

// signProjectJoin signs j for the encryption key enc with this machine's
// project key and its device key.
func (d *daemon) signProjectJoin(signer *devicekey.Signer, enc devicekey.EncPublic, j project.Join) (api.ProjectJoin, error) {
	j.EncHash = enc.Hash()
	rec, err := project.SignJoin(signer, j)
	if err != nil {
		return api.ProjectJoin{}, err
	}
	sig, err := project.SignJoinDevice(d.signer, rec)
	return api.ProjectJoin{Join: rec, Enc: enc, DeviceSig: sig}, err
}

// joinRefusal is the user's error for a join of the project label the relay
// refused with err.
func (d *daemon) joinRefusal(label string, err error) error {
	switch relay.ErrorCode(err) {
	case api.CodeLimitReached:
		return userErr(http.StatusConflict, "your account has as many machines in project %q as it can, %d at a time and %d over its life", label, project.MaxMembers, project.MaxAdded+1)
	case api.CodeConflict:
		return userErr(http.StatusConflict, "the relay still counts this machine in project %q, or the project is not active; remove this machine from it on another one with falar project remove, then try again", label)
	}
	return d.relayFailure(http.StatusBadGateway, "the relay refused the join", err)
}

// pickCard returns the active entry ref names by ID or by the label on its
// card, with the opened card.
func (d *daemon) pickCard(entries []api.ProjectEntry, ref string) (api.ProjectEntry, project.Card, error) {
	var entry api.ProjectEntry
	var card project.Card
	found, waiting := 0, false
	for _, e := range entries {
		if e.State != api.ProjectActive {
			if e.ID == ref && e.State != api.ProjectEnded {
				return entry, card, errProjectElsewhere
			}
			continue
		}
		c, ok := d.openCard(e)
		if !ok {
			waiting = waiting || e.ID == ref
			continue
		}
		if e.ID == ref {
			return e, c, nil
		}
		if c.Label == ref {
			entry, card = e, c
			found++
		}
	}
	switch {
	case found == 1:
		return entry, card, nil
	case found > 1:
		return entry, card, userErr(http.StatusConflict, "several projects are labelled %q; name the project by its ID", ref)
	case waiting:
		return entry, card, userErr(http.StatusConflict, "%s", TextNoProjectCard)
	}
	return entry, card, userErr(http.StatusNotFound, "this account has no active project %q that a machine of it has told this one about", ref)
}

// openCard opens the card of e when an active device of the verified chain
// signed it for this one and it is for e's project.
func (d *daemon) openCard(e api.ProjectEntry) (project.Card, bool) {
	from, ok := d.chain.State().Device(e.CardFrom)
	if !ok || from.Kind != chain.KindDevice || len(e.Card) == 0 {
		return project.Card{}, false
	}
	c, err := project.OpenCard(e.Card, from.Sign, d.lookupKey)
	if err != nil || c.Project.String() != e.ID || c.Side != e.Side {
		return project.Card{}, false
	}
	return c, true
}

// knownProject is a project of the account this machine is not in, as the
// relay last listed it. Label and Folder come from its card.
type knownProject struct {
	ID       string           `json:"id"`
	Side     int              `json:"side"`
	State    string           `json:"state"`
	Paused   string           `json:"paused"`
	Label    string           `json:"label"`
	Folder   string           `json:"folder"`
	Machines []ProjectMachine `json:"machines"`
}

func (d *daemon) knownProjects() ([]knownProject, error) {
	raw, err := d.store.KnownProjects()
	if err != nil {
		return nil, err
	}
	out := make([]knownProject, len(raw))
	for i, b := range raw {
		if err := json.Unmarshal(b, &out[i]); err != nil {
			return nil, fmt.Errorf("daemon: stored project entry: %w", err)
		}
	}
	return out, nil
}

// syncKnownProjects stores the account's projects this machine is not in.
func (d *daemon) syncKnownProjects(ctx context.Context) error {
	entries, err := limited(ctx, d.relay.Projects)
	d.heedRelay(accountProjects+requestRead, err)
	if noProjectRelay(err) {
		return nil
	}
	if err != nil {
		return err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		p, held, err := d.store.Project(e.ID)
		if err != nil {
			return err
		}
		if e.State == api.ProjectEnded || held && p.State != store.ProjectEnded {
			continue
		}
		k := knownProject{ID: e.ID, Side: int(e.Side), State: e.State, Paused: e.Paused}
		if c, ok := d.openCard(e); ok {
			k.Label, k.Folder = c.Label, c.Folder
		}
		if e.State == api.ProjectActive {
			st, err := d.stateForStep(ctx, e.ID)
			if err != nil {
				return err
			}
			for _, m := range membersOf(st, e.Side) {
				k.Machines = append(k.Machines, ProjectMachine{Member: m.ID.String(), Device: m.Device, Online: m.Online})
			}
		}
		if out[e.ID], err = json.Marshal(k); err != nil {
			return err
		}
	}
	return d.store.SetKnownProjects(out)
}

// adminProjects lists the account's projects from local state.
func (d *daemon) adminProjects(context.Context) ([]ProjectInfo, error) {
	ps, err := d.store.Projects()
	if err != nil {
		return nil, err
	}
	known, err := d.knownProjects()
	if err != nil {
		return nil, err
	}
	snap := d.projectSnapshot()
	out := []ProjectInfo{}
	held := map[string]bool{}
	for _, p := range ps {
		held[p.ID] = p.State != store.ProjectEnded
		if _, again := findKnown(known, p.ID); again && p.State == store.ProjectEnded {
			continue // it goes on without this machine
		}
		out = append(out, d.projectInfo(p, snap))
	}
	for _, k := range known {
		if !held[k.ID] {
			out = append(out, d.knownInfo(k))
		}
	}
	return out, nil
}

func findKnown(ks []knownProject, id string) (knownProject, bool) {
	for _, k := range ks {
		if k.ID == id {
			return k, true
		}
	}
	return knownProject{}, false
}

func (d *daemon) knownInfo(k knownProject) ProjectInfo {
	info := ProjectInfo{ID: k.ID, Label: k.Label, Side: k.Side, Paused: k.Paused, CardFolder: k.Folder,
		Machines: []ProjectMachine{}, OwnSessions: []ProjectOwnSession{}, Sessions: []ProjectSession{}}
	info.State = ProjectElsewhere
	if k.State == api.ProjectActive {
		info.State = ProjectAvailable
	}
	for _, m := range k.Machines {
		d.nameMachine(&m)
		info.Machines = append(info.Machines, m)
	}
	return info
}

// machineName is the name of an active device in the verified chain, else
// "".
func (d *daemon) machineName(id devicekey.ID) string {
	if e, ok := d.chain.State().Device(id); ok {
		return e.Name
	}
	return ""
}

// nameMachine sets the name of m, or that its device was revoked. One the
// chain does not know yet was added a moment ago and has neither.
func (d *daemon) nameMachine(m *ProjectMachine) {
	if m.Name = d.machineName(m.Device); m.Name != "" || m.Device == (devicekey.ID{}) {
		return
	}
	links, err := d.store.Links()
	if err != nil {
		d.log.Error("cannot read the device chain", "err", err)
		return
	}
	m.Revoked = idReserved(links, m.Device)
}

// projectInfoByID describes project id as it is stored now, also one this
// machine is not in.
func (d *daemon) projectInfoByID(id string) (ProjectInfo, error) {
	p, ok, err := d.store.Project(id)
	if err != nil {
		return ProjectInfo{}, err
	}
	if ok {
		return d.projectInfo(p, d.projectSnapshot()), nil
	}
	known, err := d.knownProjects()
	if err != nil {
		return ProjectInfo{}, err
	}
	if k, ok := findKnown(known, id); ok {
		return d.knownInfo(k), nil
	}
	return ProjectInfo{}, userErr(http.StatusNotFound, "this account has no project %q", id)
}

// projectInfo describes p from local state.
func (d *daemon) projectInfo(p store.Project, snap projectSnapshot) ProjectInfo {
	info := ProjectInfo{ID: p.ID, Label: p.Label, Side: int(p.Side), State: p.State, Folder: p.Folder, Files: p.FilesIn, Wake: p.Wake,
		Choice:   choiceOf(rootOf(p)),
		Machines: []ProjectMachine{}, OwnSessions: []ProjectOwnSession{}, Sessions: []ProjectSession{}}
	if n, err := d.store.ProjectUnread(p.ID); err == nil {
		info.Unread = n
	}
	switch p.State {
	case store.ProjectEnded:
		info.Ended = projectEndTexts[p.EndReason]
		return info
	case store.ProjectActive:
		if !xlink.IsFingerprintHash(p.Fingerprint) {
			info.Fingerprint = p.Fingerprint
		}
		if p.Paused != "" {
			info.State, info.Paused = ProjectPaused, p.Paused
		}
	case store.ProjectJoining:
	default:
		info.ExpiresAt = p.ExpiresAt
	}
	if info.Problem = folderProblem(rootOf(p)); info.Problem == "" {
		info.Problem = d.leftProblem(p, snap)
	}
	for _, s := range snap.live {
		if snap.holds(p, s) {
			info.OwnSessions = append(info.OwnSessions, ProjectOwnSession{ID: s.ID, Name: s.Name, Status: s.Status,
				Hidden: snap.hidden[s.ID], Restart: !knowsProjects(s)})
		}
	}
	if p.State == store.ProjectActive {
		d.addPeople(&info, p)
	}
	return info
}

// addPeople adds the machines of the active project p and the sessions of
// its other side to info.
func (d *daemon) addPeople(info *ProjectInfo, p store.Project) {
	st, err := d.projectState(p)
	if err != nil {
		d.log.Error("cannot read a project's statements", "err", err)
		return
	}
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		d.log.Error("cannot read a project's members", "err", err)
		return
	}
	for _, id := range st.order[p.Side] {
		if st.sets[p.Side].Live[id] == nil {
			continue
		}
		m := ProjectMachine{Member: id.String(), Device: rows[id].Device, Online: rows[id].Online, Unproven: id != p.Self() && !rows[id].Proven}
		if id == p.Self() {
			m.Device, m.Self = d.self, true
			m.Online = d.connected()
		}
		d.nameMachine(&m)
		info.Machines = append(info.Machines, m)
	}
	for _, id := range st.order[p.Side.Other()] {
		if !st.accepts(p.Side, id) {
			continue
		}
		info.OtherMachines++
		if rows[id].Online {
			info.OtherOnline++
		}
		info.FilesOut = info.FilesOut || rows[id].Files
	}
	for _, s := range d.listedSessions(p, st, rows) {
		info.Sessions = append(info.Sessions, s.shown())
	}
}

// removeFromProject removes an own machine from a project for good.
func (d *daemon) removeFromProject(ctx context.Context, ref string, r ProjectRemoveReq) (ProjectInfo, error) {
	if err := d.blocked(); err != nil {
		return ProjectInfo{}, err
	}
	p, err := d.resolveProject(ref)
	if err != nil {
		return ProjectInfo{}, err
	}
	release, err := d.holdRequests(ctx, p.ID)
	if err != nil {
		return ProjectInfo{}, err
	}
	defer release()
	notActive := userErr(http.StatusConflict, "project %q is not active", p.Label)
	if p.State != store.ProjectActive {
		return ProjectInfo{}, notActive
	}
	// What a remove keeps is what this machine knows, so it asks first, and
	// signs on that answer.
	var ue *userError
	signed := false
	var target project.MemberID
	for range 3 {
		_, err = d.readProject(ctx, p.ID, func(p store.Project) (err error) {
			if p.State != store.ProjectActive {
				return notActive
			}
			signed = true
			target, err = d.signRemove(p, r)
			return err
		})
		if !errors.Is(err, errProjectMoved) {
			break
		}
	}
	switch {
	case errors.As(err, &ue):
		return ProjectInfo{}, err
	case err != nil:
		return ProjectInfo{}, d.relayFailure(http.StatusBadGateway, "the project's state is unavailable, and a machine is only removed on the newest one", err)
	case !signed:
		return ProjectInfo{}, notActive // the read ended it
	}
	perr := d.postStatements(ctx, p.ID)
	d.projSyncs.add(p.ID) // the relay may have refused one
	if perr != nil {
		d.log.Warn("a remove waits for the relay", "project", p.ID, "err", cutForLog(perr.Error()))
	}
	info, err := d.projectInfoByID(p.ID)
	info.RemovePending = err == nil && !r.Ends && (perr != nil || d.countedThere(ctx, p, target))
	return info, err
}

// countedThere reports whether the relay may still count the own member id in.
// It asks, since a statement can be settled here without the relay taking it.
func (d *daemon) countedThere(ctx context.Context, p store.Project, id project.MemberID) bool {
	ps, err := d.stateForStep(ctx, p.ID)
	switch {
	case relay.ErrorCode(err) == api.CodeNotFound:
		return id != p.Self()
	case err != nil:
		return true
	case ps.State == api.ProjectEnded || ps.End != nil:
		return false
	case ps.Offer == nil: // this machine is out and is shown no statements
		return id != p.Self()
	}
	var recs []project.Record
	for _, s := range ps.Sides {
		if s.Side == p.Side {
			recs = append(recs, s.Statements...)
		}
	}
	return project.Members(p.Roots[p.Side], p.PID(), p.Side, recs).Live[id] != nil
}

// signRemove signs and stores what removes the machine r names from p. It ends
// p for both sides when that is the side's only machine, which the person has
// confirmed, and here alone when it is this one. The caller holds projMu and
// has just taken in the relay's state of p.
func (d *daemon) signRemove(p store.Project, r ProjectRemoveReq) (target project.MemberID, err error) {
	st, err := d.projectState(p)
	if err != nil {
		return target, err
	}
	if target, err = d.projectMachine(p, st, r.Machine); err != nil {
		return target, err
	}
	last := len(st.sets[p.Side].Live) == 1
	if last != r.Ends {
		return target, userErr(http.StatusConflict, "%s", TextProjectRemoveChanged)
	}
	if last {
		d.endProject(p, endRevoked, "the user removed the only machine")
		return target, nil
	}
	if err := d.signRemovals(p, target); err != nil {
		return target, err
	}
	if target == p.Self() {
		d.endProject(p, endLeft, "the user removed this machine")
	}
	return target, nil
}

// projectMachine finds the live own member ref names by member ID, device ID
// or device name. One without a proof has only the first: the relay could name
// a device for it to have another machine removed.
func (d *daemon) projectMachine(p store.Project, st *projectStatements, ref string) (project.MemberID, error) {
	rows, err := d.store.ProjectMembers(p.ID)
	if err != nil {
		return project.MemberID{}, err
	}
	var found []project.MemberID
	var unproven []string
	for id := range st.sets[p.Side].Live {
		dev := rows[id].Device
		if id == p.Self() {
			dev = d.self
		}
		if id.String() == ref {
			return id, nil
		}
		if ref != "" && (dev.String() == ref && dev != (devicekey.ID{}) || d.machineName(dev) == ref) {
			if id != p.Self() && !rows[id].Proven {
				unproven = append(unproven, id.String())
				continue
			}
			found = append(found, id)
		}
	}
	switch len(found) {
	case 0:
		if len(unproven) > 0 {
			slices.Sort(unproven)
			return project.MemberID{}, userErr(http.StatusConflict, "%s", TextUnprovenMachine(ref, unproven))
		}
		return project.MemberID{}, userErr(http.StatusNotFound, "no machine %q of your account is in project %q", ref, p.Label)
	case 1:
		return found[0], nil
	}
	return project.MemberID{}, userErr(http.StatusConflict, "several machines are named %q; name one by its ID", ref)
}
