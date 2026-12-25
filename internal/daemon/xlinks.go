package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/names"
	"falar.dev/falar/protocol/xlink"
)

const (
	warnLinkPending          = "link_pending"
	warnLinkEnded            = "link_ended"
	warnLinkSecondRedemption = "link_second_redemption"
	warnLinkEndedRelay       = "link_ended_relay"
	warnLinkKeyMismatch      = "link_key_mismatch"
	warnLinkBadRedemption    = "link_bad_redemption"

	// orphanKeyAge is how old link keys without a stored link must be
	// before they are deleted: an invite or a redemption saves its keys
	// just before it stores the link.
	orphanKeyAge = 10 * time.Minute
)

// Local end reasons of a link, kept in xlinks.end_reason; endTexts gives
// what a user sees for each.
const (
	endRevoked          = "revoked"
	endMisbehaved       = "misbehaved"
	endNotAccepted      = "not_accepted"
	endPeer             = "peer"
	endPeerMisbehaved   = "peer_misbehaved"
	endRelay            = "relay"
	endMissing          = "missing"
	endExpired          = "expired"
	endWithdrawn        = "withdrawn"
	endUsed             = "used"
	endSecondRedemption = "second_redemption"
	endBadRedemption    = "bad_redemption"
	endRefused          = "refused"
	endOwnInvite        = "own_invite"
	endUnknownInvite    = "unknown_invite"
	endLinkLimit        = "link_limit"
	// endExpiredHere is an expiry the relay did not report yet: its end is
	// posted, so the relay and the peer end the link too.
	endExpiredHere = "expired_here"
)

var endTexts = map[string]string{
	endRevoked:          "this side ended it",
	endMisbehaved:       "this side ended it because the other side broke the link's rules",
	endNotAccepted:      "the other side accepted someone else's redemption of the invite",
	endPeer:             "the other side ended it",
	endPeerMisbehaved:   "the other side ended it, reporting that this side broke the link's rules",
	endRelay:            "the relay ended the link",
	endMissing:          "the relay no longer has this link",
	endExpired:          "the invite expired before it was accepted",
	endWithdrawn:        "the relay did not answer, so the invite was withdrawn",
	endUsed:             "this invite was already used",
	endSecondRedemption: "the invite was redeemed twice",
	endBadRedemption:    "a redemption arrived that did not come from someone holding the invite",
	endRefused:          "the relay refused a change of this side, so the link was ended",
	endOwnInvite:        "the invite comes from this account",
	endUnknownInvite:    "the relay does not know this invite",
	endLinkLimit:        "this account already held its 20 links",
	endExpiredHere:      "the invite expired before it was accepted",
}

// signedEnds maps the local end reasons this side posts an end record for
// to the record's reason; the others end a link the relay ended already,
// or one it never took.
var signedEnds = map[string]string{
	endRevoked: xlink.ReasonRevoked, endWithdrawn: xlink.ReasonRevoked, endSecondRedemption: xlink.ReasonRevoked,
	endRefused: xlink.ReasonRevoked, endMisbehaved: xlink.ReasonMisbehaved,
	endNotAccepted: xlink.ReasonNotAccepted, endBadRedemption: xlink.ReasonNotAccepted, endExpiredHere: xlink.ReasonRevoked,
}

// Texts of failed redemptions, by the relay's code.
const (
	textInviteUsed    = "this invite was already used; if you did not redeem it, tell the person who sent it not to accept the link"
	textInviteExpired = "this invite has expired"
	textInviteOwn     = "this invite comes from your own account, whose sessions already talk to each other"
	textInviteUnknown = "the relay does not know this invite"
	textInviteTypo    = "the invite is mistyped: check it and paste it again"
	textWithdrawn     = "the relay did not answer, so the invite was withdrawn; run the command again"
	textLinkLimit     = "this account already holds its 20 links; end one with falar link revoke, then ask the person who sent the invite for a new invite"
	textRedeemedHere  = "this invite was already redeemed on this device"
)

// TextFingerprintMismatch refuses an acceptance: the redemption this side
// pinned is not the one the person on the other side made.
const TextFingerprintMismatch = "the fingerprint you typed is not this link's: someone other than the person you sent the invite to may hold the invite; do not accept the link"

// redeemRefusals are the definitive refusals of a redemption, other than
// conflict: each ends the link with its local reason, and a rerun of the
// invite finds that end, so no device seals a second redemption.
var redeemRefusals = map[string]struct{ reason, text string }{
	api.CodeExpired:      {endExpired, textInviteExpired},
	api.CodeForbidden:    {endOwnInvite, textInviteOwn},
	api.CodeNotFound:     {endUnknownInvite, textInviteUnknown},
	api.CodeLimitReached: {endLinkLimit, textLinkLimit},
}

// createRefusals are the answers to an invite after which the relay holds
// no link, so the row and keys are deleted; any other answer withdraws it.
var createRefusals = map[string]bool{
	api.CodeBadRequest: true, api.CodeConflict: true, api.CodeLimitReached: true, api.CodeRateLimited: true, api.CodeDeviceNotActive: true,
}

var errLinkKeysMissing = errors.New("daemon: the keys of a link are missing")

// linkKeySaver writes the link key file. The daemon is its only writer,
// under linkKeyMu.
type linkKeySaver interface {
	Save(keystore.LinkKeys) error
}

// linkRequest is a request for the relay a link keeps in pending until
// the relay takes it: exactly one body, resent byte for byte.
type linkRequest struct {
	Step     string            `json:"step"`
	Redeem   *api.LinkRedeem   `json:"redeem,omitempty"`
	Accept   *api.LinkAccept   `json:"accept,omitempty"`
	Announce *api.LinkAnnounce `json:"announce,omitempty"`
	End      *api.LinkEnd      `json:"end,omitempty"`
}

func decodeRequest(b []byte) (linkRequest, error) {
	var r linkRequest
	if err := json.Unmarshal(b, &r); err != nil {
		return linkRequest{}, fmt.Errorf("daemon: stored link request: %w", err)
	}
	return r, nil
}

func encodeRequest(r linkRequest) []byte {
	b, _ := json.Marshal(r) // byte strings and records only
	return b
}

// isLinkID reports whether s has the form of a link ID, which a label
// never has.
func isLinkID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

func peerRole(role string) xlink.Role {
	if role == store.LinkInviter {
		return xlink.RoleRedeemer
	}
	return xlink.RoleInviter
}

// checkLabel refuses a label that is not valid or that a link which has
// not ended uses.
func (d *daemon) checkLabel(label string) error {
	if names.ValidName(label) != nil || strings.HasPrefix(label, "-") || isLinkID(label) {
		return userErr(http.StatusBadRequest, "invalid label: a label is 1 to %d bytes without control characters, quotes, backslashes, <, > or &; it does not start with - and is not 32 hex digits", names.MaxLen)
	}
	_, taken, err := d.store.LinkByLabel(label)
	if err != nil {
		return err
	}
	if taken {
		return userErr(http.StatusConflict, "a link labelled %q exists already", label)
	}
	return nil
}

// linkSession finds the live session of this device that ref names, by ID
// or by name, and checks it can take a link.
func (d *daemon) linkSession(ref string) (store.Session, error) {
	live, err := d.store.ListSessions()
	if err != nil {
		return store.Session{}, err
	}
	var found []store.Session
	for _, s := range live {
		if s.ID == ref {
			found = []store.Session{s}
			break
		}
		if s.Name == ref {
			found = append(found, s)
		}
	}
	if len(found) == 0 {
		return store.Session{}, userErr(http.StatusNotFound, "no live session %q on this device", ref)
	}
	return found[0], linkable(found[0], live)
}

// shownSession is linkSession for the session the terminal showed in
// dir, refused when its directory changed since, or was learned since.
func (d *daemon) shownSession(ref, dir string) (store.Session, error) {
	s, err := d.linkSession(ref)
	if err == nil && s.Dir != dir {
		err = userErr(http.StatusConflict, "the directory of session %s changed since it was shown; run the command again", s.Name)
	}
	return s, err
}

// linkSessions lists the live sessions with their directories, for the
// terminal to show before a link binds one.
func (d *daemon) linkSessions() ([]LinkSession, error) {
	live, err := d.store.ListSessions()
	if err != nil {
		return nil, err
	}
	out := make([]LinkSession, 0, len(live))
	for _, s := range live {
		out = append(out, LinkSession{ID: s.ID, Name: s.Name, Dir: s.Dir})
	}
	return out, nil
}

// linkable reports why s cannot take a link: its directory is not known
// yet, or another live session shares its name.
func linkable(s store.Session, live []store.Session) error {
	if s.Dir == "" {
		return userErr(http.StatusConflict, "session %s has not reported its directory yet; try again after its next turn", s.Name)
	}
	for _, o := range live {
		if o.ID != s.ID && o.Name == s.Name {
			return userErr(http.StatusConflict, "another live session is also named %s, and a link goes by the session name; rename one of them first", s.Name)
		}
	}
	return nil
}

// putLinkRow stores l for the session sessionID under sessMu, once that
// session is still live, still carries l's name and directory and still
// alone with that name.
func (d *daemon) putLinkRow(l store.Link, sessionID string, key devicekey.KeyID) error {
	d.sessMu.Lock()
	defer d.sessMu.Unlock()
	live, err := d.store.ListSessions()
	if err != nil {
		return err
	}
	for _, s := range live {
		if s.ID != sessionID {
			continue
		}
		if s.Name != l.SessionName || s.Dir != l.Workdir {
			return userErr(http.StatusConflict, "session %s changed while the link was set up; run the command again", s.Name)
		}
		if err := linkable(s, live); err != nil {
			return err
		}
		return d.store.PutLink(l, key)
	}
	return userErr(http.StatusConflict, "the session ended while the link was set up")
}

// resolveLink finds the link ref names: by ID when it has that form, else
// by the label of a link that has not ended.
func (d *daemon) resolveLink(ref string) (store.Link, error) {
	var l store.Link
	var ok bool
	var err error
	if isLinkID(ref) {
		l, ok, err = d.store.Link(ref)
	} else {
		l, ok, err = d.store.LinkByLabel(ref)
	}
	if err == nil && !ok {
		err = userErr(http.StatusNotFound, "no link %q", ref)
	}
	return l, err
}

func (d *daemon) currentLinkKeys() keystore.LinkKeys {
	d.linkKeyMu.Lock()
	defer d.linkKeyMu.Unlock()
	return d.linkKeys
}

// updateLinkKeys saves fn's change of the link keys; nothing changes when
// the save fails.
func (d *daemon) updateLinkKeys(fn func(keystore.LinkKeys) keystore.LinkKeys) error {
	d.linkKeyMu.Lock()
	defer d.linkKeyMu.Unlock()
	next := fn(d.linkKeys)
	if err := d.cfg.linkKeySaver.Save(next); err != nil {
		return fmt.Errorf("daemon: save the link keys: %w", err)
	}
	d.linkKeys = next
	return nil
}

func (d *daemon) dropLinkKeys(id string) {
	if _, ok := d.currentLinkKeys().Get(id); !ok {
		return
	}
	if err := d.updateLinkKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.Without(id) }); err != nil {
		d.log.Error("cannot delete the keys of a link", "link", id, "err", err)
	}
}

// linkSigner returns this side's link signing key of link id.
func (d *daemon) linkSigner(id string) (*devicekey.Signer, bool) {
	sl, ok := d.currentLinkKeys().Get(id)
	if !ok {
		return nil, false
	}
	return devicekey.NewSigner(sl.Seed), true
}

// newLinkKeys makes the keys of a new link and saves them.
func (d *daemon) newLinkKeys(id xlink.ID, secret []byte, now time.Time) (*devicekey.Signer, *devicekey.EncKey, error) {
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
	sl := keystore.StoredLink{Link: id.String(), Seed: seed, Enc: []keystore.StoredEnc{{Key: b, Created: now}}, Secret: secret, Created: now}
	if err := d.updateLinkKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(sl) }); err != nil {
		return nil, nil, err
	}
	return devicekey.NewSigner(seed), enc, nil
}

// cleanLinkKeys deletes the link keys of ended links and, once they are
// orphanKeyAge old, those of links that were never stored.
func (d *daemon) cleanLinkKeys() {
	for _, sl := range d.currentLinkKeys().Links {
		l, ok, err := d.store.Link(sl.Link)
		if err != nil {
			d.log.Error("cannot read a link", "err", err)
			return
		}
		if ok && l.State != store.LinkEnded || !ok && d.now().Sub(sl.Created) < orphanKeyAge {
			continue
		}
		d.dropLinkKeys(sl.Link)
	}
}

// inviteLink creates a link for a live session and returns its invite. The
// keys are saved and the link stored, with its key, before the offer
// reaches the relay; a refusal deletes both, and an answer that never came
// ends the link.
func (d *daemon) inviteLink(ctx context.Context, r LinkInviteReq) (LinkInvite, error) {
	if err := d.blocked(); err != nil {
		return LinkInvite{}, err
	}
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	if err := d.checkLabel(r.Label); err != nil {
		return LinkInvite{}, err
	}
	s, err := d.shownSession(r.Session, r.Dir)
	if err != nil {
		return LinkInvite{}, err
	}
	id, err := xlink.NewID()
	if err != nil {
		return LinkInvite{}, err
	}
	secret, err := xlink.NewSecret()
	if err != nil {
		return LinkInvite{}, err
	}
	now := d.nowSecond()
	signer, enc, err := d.newLinkKeys(id, secret[:], now)
	if err != nil {
		return LinkInvite{}, err
	}
	pub := enc.Public()
	offer, err := xlink.SignOffer(signer, xlink.Offer{Link: id, EncHash: pub.Hash(), CreatedAt: now, ExpiresAt: now.Add(xlink.MaxInviteLife)})
	if err != nil {
		d.dropLinkKeys(id.String())
		return LinkInvite{}, err
	}
	l := store.Link{ID: id.String(), Role: store.LinkInviter, State: store.LinkInvited, Label: r.Label, SessionName: s.Name,
		Workdir: s.Dir, OwnKeySince: now, CreatedAt: now, ExpiresAt: now.Add(xlink.MaxInviteLife)}
	if err := d.putLinkRow(l, s.ID, pub.KeyID()); err != nil {
		d.dropLinkKeys(l.ID)
		return LinkInvite{}, err
	}
	created, err := d.relay.CreateLink(ctx, api.LinkCreate{Offer: offer, Enc: pub})
	switch {
	case err == nil && created.ID == l.ID:
	case createRefusals[relay.ErrorCode(err)]:
		if derr := d.store.DeleteLink(l.ID); derr != nil {
			return LinkInvite{}, derr
		}
		d.dropLinkKeys(l.ID)
		return LinkInvite{}, d.relayFailure(http.StatusBadGateway, "the relay refused the invite", err)
	default:
		d.endLink(ctx, l, endWithdrawn, "the relay did not answer an invite")
		return LinkInvite{}, userErr(http.StatusBadGateway, "%s", textWithdrawn)
	}
	inv := xlink.Invite{Link: id, Sign: signer.PublicKey(), Secret: secret}
	return LinkInvite{ID: l.ID, Invite: inv.String(), ExpiresAt: l.ExpiresAt}, nil
}

// linkInvite rebuilds the invite of a link this side invited while nobody
// has redeemed it.
func (d *daemon) linkInvite(ref string) (LinkInvite, error) {
	l, err := d.resolveLink(ref)
	if err != nil {
		return LinkInvite{}, err
	}
	sl, ok := d.currentLinkKeys().Get(l.ID)
	if l.Role != store.LinkInviter || l.State != store.LinkInvited || !d.now().Before(l.ExpiresAt) || !ok || len(sl.Secret) != len(xlink.Secret{}) {
		return LinkInvite{}, userErr(http.StatusConflict, "link %q has no invite to show", l.Label)
	}
	id, err := xlink.ParseID(l.ID)
	if err != nil {
		return LinkInvite{}, err
	}
	inv := xlink.Invite{Link: id, Sign: devicekey.NewSigner(sl.Seed).PublicKey(), Secret: xlink.Secret(sl.Secret)}
	return LinkInvite{ID: l.ID, Invite: inv.String(), ExpiresAt: l.ExpiresAt}, nil
}

// redeemLink redeems an invite for a live session. The redemption is sealed
// once and stored, with its key, before the post, and a redemption of the
// same invite still waiting for the relay is resent instead.
func (d *daemon) redeemLink(ctx context.Context, r LinkRedeemReq) (LinkInfo, error) {
	if err := d.blocked(); err != nil {
		return LinkInfo{}, err
	}
	inv, err := xlink.ParseInvite(r.Invite)
	if err != nil {
		return LinkInfo{}, userErr(http.StatusBadRequest, "%s", textInviteTypo)
	}
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	id := inv.Link.String()
	held, ok, err := d.store.Link(id)
	if err != nil {
		return LinkInfo{}, err
	}
	if ok {
		return d.redeemAgain(ctx, held, r)
	}
	if err := d.checkLabel(r.Label); err != nil {
		return LinkInfo{}, err
	}
	s, err := d.shownSession(r.Session, r.Dir)
	if err != nil {
		return LinkInfo{}, err
	}
	lo, err := d.relay.LinkOffer(ctx, id)
	if err != nil {
		if text, ok := redeemText(relay.ErrorCode(err)); ok {
			return LinkInfo{}, userErr(http.StatusConflict, "%s", text)
		}
		return LinkInfo{}, d.relayFailure(http.StatusBadGateway, "the invite's offer is unavailable", err)
	}
	o, err := xlink.VerifyOffer(lo.Offer, inv.Sign)
	if err != nil || o.Link != inv.Link || !keyMatches(lo.Enc, o.EncHash) {
		return LinkInfo{}, userErr(http.StatusBadGateway, "the relay served an offer that does not match the invite; nothing was stored")
	}
	now := d.nowSecond()
	if !now.Before(o.ExpiresAt) {
		return LinkInfo{}, userErr(http.StatusConflict, "%s", textInviteExpired)
	}
	signer, enc, err := d.newLinkKeys(inv.Link, nil, now)
	if err != nil {
		return LinkInfo{}, err
	}
	pub := enc.Public()
	sealed, err := xlink.SealRedeem(inv.Secret, signer, xlink.Redeem{Link: inv.Link, EncHash: pub.Hash(), Files: r.Files, CreatedAt: now})
	if err != nil {
		d.dropLinkKeys(id)
		return LinkInfo{}, err
	}
	l := store.Link{ID: id, Role: store.LinkRedeemer, State: store.LinkRedeeming, Label: r.Label, SessionName: s.Name, Workdir: s.Dir,
		Fingerprint: xlink.Fingerprint(inv.Link, inv.Sign, signer.PublicKey(), inv.Secret), FilesIn: r.Files, Wake: r.Wake,
		PeerSign: inv.Sign, PeerEnc: lo.Enc, PeerKeySince: o.CreatedAt, OwnKeySince: now,
		Pending:   encodeRequest(linkRequest{Step: api.LinkStepRedeem, Redeem: &api.LinkRedeem{Sealed: sealed, Enc: pub}}),
		CreatedAt: now, ExpiresAt: o.ExpiresAt}
	if err := d.putLinkRow(l, s.ID, pub.KeyID()); err != nil {
		d.dropLinkKeys(id)
		return LinkInfo{}, err
	}
	return d.finishRedeem(ctx, l)
}

// redeemAgain answers a redemption of an invite this device holds a link
// of: its own invite, a link redeemed or ended, or a redemption still
// waiting for the relay, which is resent only for the same request.
func (d *daemon) redeemAgain(ctx context.Context, held store.Link, r LinkRedeemReq) (LinkInfo, error) {
	if held.Role == store.LinkInviter {
		return LinkInfo{}, userErr(http.StatusConflict, "%s", textInviteOwn)
	}
	if held.State != store.LinkRedeeming {
		return LinkInfo{}, userErr(http.StatusConflict, "%s", textRedeemedHere)
	}
	s, err := d.shownSession(r.Session, r.Dir)
	if err != nil {
		return LinkInfo{}, err
	}
	if s.Name != held.SessionName || s.Dir != held.Workdir || r.Label != held.Label || r.Files != held.FilesIn || r.Wake != held.Wake {
		return LinkInfo{}, userErr(http.StatusConflict, "a redemption of this invite for session %s is still being sent; see falar link list", held.SessionName)
	}
	return d.finishRedeem(ctx, held)
}

// finishRedeem posts the stored redemption of l and reports the outcome.
func (d *daemon) finishRedeem(ctx context.Context, l store.Link) (LinkInfo, error) {
	err := d.resendLocked(ctx, l)
	cur, ok, rerr := d.store.Link(l.ID)
	switch {
	case rerr != nil:
		return LinkInfo{}, rerr
	case !ok:
		if text, known := redeemText(relay.ErrorCode(err)); known {
			return LinkInfo{}, userErr(http.StatusConflict, "%s", text)
		}
		return LinkInfo{}, userErr(http.StatusConflict, "the relay refused the redemption")
	case cur.State == store.LinkEnded && cur.EndReason == endUsed:
		return LinkInfo{}, userErr(http.StatusConflict, "%s", textInviteUsed)
	case cur.State == store.LinkEnded:
		for _, rr := range redeemRefusals {
			if rr.reason == cur.EndReason {
				return LinkInfo{}, userErr(http.StatusConflict, "%s", rr.text)
			}
		}
	case cur.State == store.LinkRedeeming:
		return LinkInfo{}, userErr(http.StatusBadGateway, "the relay did not take the redemption yet; it is sent again, or run the command again")
	}
	info := d.linkInfo(cur)
	info.Fingerprint = cur.Fingerprint
	return info, nil
}

// redeemText is the text of a refused redemption or offer fetch.
func redeemText(code string) (string, bool) {
	switch code {
	case api.CodeConflict:
		return textInviteUsed, true
	}
	rr, ok := redeemRefusals[code]
	return rr.text, ok
}

// acceptable refuses a link that does not wait for this side's acceptance.
func acceptable(l store.Link) error {
	if l.Role != store.LinkInviter || l.State != store.LinkRedeemed || l.PeerSign == nil {
		return userErr(http.StatusConflict, "link %q is not waiting for an acceptance", l.Label)
	}
	return nil
}

// acceptLink accepts the pinned redemption of an inviter's link, bound to
// the fingerprint the other side read out. The store holds only its hash
// until one matches, so no output on this side shows the answer. The
// acceptance is stored before the post and resent until the relay takes it;
// only then is the link active.
func (d *daemon) acceptLink(ctx context.Context, ref string, r LinkAcceptReq) (LinkInfo, error) {
	if err := d.blocked(); err != nil {
		return LinkInfo{}, err
	}
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	l, err := d.resolveLink(ref)
	if err != nil {
		return LinkInfo{}, err
	}
	if err := acceptable(l); err != nil {
		return LinkInfo{}, err
	}
	typed, err := xlink.ParseFingerprint(r.Fingerprint)
	if err != nil {
		return LinkInfo{}, userErr(http.StatusBadRequest, "invalid fingerprint")
	}
	pinned := l.Fingerprint
	if !xlink.IsFingerprintHash(pinned) {
		pinned = xlink.FingerprintHash(pinned) // an acceptance waits for the relay
	}
	if subtle.ConstantTimeCompare([]byte(xlink.FingerprintHash(typed)), []byte(pinned)) != 1 {
		return LinkInfo{}, userErr(http.StatusConflict, "%s", TextFingerprintMismatch)
	}
	if l.Pending != nil && (r.Files != l.FilesIn || r.Wake != l.Wake) {
		return LinkInfo{}, userErr(http.StatusConflict, "an acceptance of link %q with another scope is still being sent; see falar link list", l.Label)
	}
	expired := !d.now().Before(l.ExpiresAt)
	if l.Pending == nil && expired {
		// Nothing is signed past expires_at; the state read decides the end.
		_ = d.syncLinkLocked(ctx, l.ID)
		return LinkInfo{}, userErr(http.StatusConflict, "link %q: %s", l.Label, endTexts[endExpired])
	}
	if l.Pending == nil {
		signer, ok := d.linkSigner(l.ID)
		if !ok {
			return LinkInfo{}, errLinkKeysMissing
		}
		lid, err := xlink.ParseID(l.ID)
		if err != nil {
			return LinkInfo{}, err
		}
		rec, err := xlink.SignAccept(signer, xlink.Accept{Link: lid, Redeemer: l.PeerSign, Files: r.Files, Time: d.nowSecond()})
		if err != nil {
			return LinkInfo{}, err
		}
		l.Pending = encodeRequest(linkRequest{Step: api.LinkStepAccept, Accept: &api.LinkAccept{Accept: rec}})
		l.FilesIn, l.Wake, l.Fingerprint = r.Files, r.Wake, typed
		if err := d.store.UpdateLink(l); err != nil {
			return LinkInfo{}, err
		}
	}
	err = d.resendLocked(ctx, l)
	if expired && err == nil {
		_ = d.syncLinkLocked(ctx, l.ID)
	}
	if err != nil && relay.ErrorCode(err) == "" {
		return LinkInfo{}, userErr(http.StatusBadGateway, "the relay did not take the acceptance yet; it is sent again")
	}
	return d.linkInfoByID(l.ID)
}

// scopable refuses a scope change of l that takes files as files says.
func scopable(l store.Link, files bool) error {
	switch {
	case l.State == store.LinkEnded:
		return userErr(http.StatusConflict, "link %q has ended", l.Label)
	case files == l.FilesIn:
		return nil
	case l.State != store.LinkActive:
		return userErr(http.StatusConflict, "link %q is not active yet; its files scope can change once it is", l.Label)
	case l.Pending != nil:
		return userErr(http.StatusConflict, "link %q: an earlier change has not reached the relay yet; try again once it has", l.Label)
	}
	return nil
}

// scopeLink changes this side's inbound scope. Wake alone stays local; a
// change of files is announced, stored before the post.
func (d *daemon) scopeLink(ctx context.Context, ref string, r LinkScope) (LinkInfo, error) {
	if err := d.blocked(); err != nil {
		return LinkInfo{}, err
	}
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	l, err := d.resolveLink(ref)
	if err != nil {
		return LinkInfo{}, err
	}
	if err := scopable(l, r.Files); err != nil {
		return LinkInfo{}, err
	}
	if r.Files != l.FilesIn {
		req, err := d.announcement(l, r.Files, nil)
		if err != nil {
			return LinkInfo{}, err
		}
		l.Pending = encodeRequest(req)
	}
	l.FilesIn, l.Wake = r.Files, r.Wake
	if err := d.store.UpdateLink(l); err != nil {
		return LinkInfo{}, err
	}
	if l.Pending != nil {
		_ = d.resendLocked(ctx, l)
	}
	return d.linkInfoByID(l.ID)
}

// announcement signs the announcement of l with files as its scope and
// next, when not nil, as its new key; without one it names the current key
// and its key_since.
func (d *daemon) announcement(l store.Link, files bool, next *devicekey.EncKey) (linkRequest, error) {
	sl, ok := d.currentLinkKeys().Get(l.ID)
	if !ok {
		return linkRequest{}, errLinkKeysMissing
	}
	lid, err := xlink.ParseID(l.ID)
	if err != nil {
		return linkRequest{}, err
	}
	now := d.nowSecond()
	key, since := next, now
	if key == nil {
		if key, err = sl.Current(); err != nil {
			return linkRequest{}, err
		}
		since = l.OwnKeySince
	}
	pub := key.Public()
	rec, err := xlink.SignAnnounce(devicekey.NewSigner(sl.Seed), xlink.Announce{Link: lid, Role: xlink.Role(l.Role), Seq: l.OwnSeq + 1,
		EncHash: pub.Hash(), KeySince: since, Files: files, Time: now})
	if err != nil {
		return linkRequest{}, err
	}
	return linkRequest{Step: api.LinkStepAnnounce, Announce: &api.LinkAnnounce{Announce: rec, Enc: pub}}, nil
}

// revokeLink ends a link from this side, in a stop too.
func (d *daemon) revokeLink(ctx context.Context, ref string) (LinkInfo, error) {
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	l, err := d.resolveLink(ref)
	if err != nil {
		return LinkInfo{}, err
	}
	if l.State == store.LinkEnded {
		return LinkInfo{}, userErr(http.StatusConflict, "link %q has ended already", l.Label)
	}
	d.endLink(ctx, l, endRevoked, "revoked by the user")
	return d.linkInfoByID(l.ID)
}

// endLink ends l locally for the local reason reason: for the reasons in
// signedEnds it stores an end record in pending, replacing any other
// request, and posts it; it then deletes the link's keys. detail is
// logged. The caller holds linkMu.
func (d *daemon) endLink(ctx context.Context, l store.Link, reason, detail string) {
	now := d.nowSecond()
	l.Pending = nil
	if signed, ok := signedEnds[reason]; ok {
		if req, err := d.endRecord(l, signed, now); err == nil {
			l.Pending = encodeRequest(req)
		} else {
			d.log.Error("cannot sign the end of a link", "link", l.ID, "err", err)
		}
	}
	if err := d.store.UpdateLink(l); err != nil {
		d.log.Error("cannot store the end of a link", "link", l.ID, "err", err)
		return
	}
	err, cerr := d.store.EndLink(l.ID, reason, now)
	if err != nil {
		d.log.Error("cannot store the end of a link", "link", l.ID, "err", err)
		return
	}
	d.fileCheckpointFailed(cerr)
	d.dropLinkKeys(l.ID)
	d.clearLinkWarning(warnLinkPending, l.ID)
	d.log.Info("link ended", "link", l.ID, "reason", reason, "detail", detail)
	if ended, ok, err := d.store.Link(l.ID); err == nil && ok && ended.Pending != nil {
		_ = d.resendLocked(ctx, ended)
	}
}

func (d *daemon) endRecord(l store.Link, reason string, now time.Time) (linkRequest, error) {
	signer, ok := d.linkSigner(l.ID)
	if !ok {
		return linkRequest{}, errLinkKeysMissing
	}
	lid, err := xlink.ParseID(l.ID)
	if err != nil {
		return linkRequest{}, err
	}
	rec, err := xlink.SignEnd(signer, xlink.End{Link: lid, Role: xlink.Role(l.Role), Reason: reason, Time: now})
	if err != nil {
		return linkRequest{}, err
	}
	return linkRequest{Step: api.LinkStepEnd, End: &api.LinkEnd{End: rec}}, nil
}

func (d *daemon) clearLinkWarning(kind, link string) {
	d.mu.Lock()
	delete(d.raised, raisedKey(kind, link))
	d.mu.Unlock()
	if err := d.store.ClearWarning(kind, link); err != nil {
		d.log.Error("cannot clear a warning", "kind", kind, "err", err)
	}
}

// resendLocked posts l's pending request and settles what the relay
// answered. In a stop only an end is posted. The caller holds linkMu.
func (d *daemon) resendLocked(ctx context.Context, l store.Link) error {
	if l.Pending == nil {
		return nil
	}
	req, err := decodeRequest(l.Pending)
	if err != nil {
		return err
	}
	if req.Step != api.LinkStepEnd {
		if err := d.blocked(); err != nil {
			return err
		}
	}
	switch req.Step {
	case api.LinkStepRedeem:
		err = d.relay.RedeemLink(ctx, l.ID, *req.Redeem)
	case api.LinkStepAccept:
		err = d.relay.AcceptLink(ctx, l.ID, *req.Accept)
	case api.LinkStepAnnounce:
		err = d.relay.AnnounceLink(ctx, l.ID, *req.Announce)
	case api.LinkStepEnd:
		err = d.relay.EndLink(ctx, l.ID, *req.End)
	default:
		return fmt.Errorf("daemon: stored link request of step %q", req.Step)
	}
	code := relay.ErrorCode(err)
	switch {
	case err == nil:
		return d.requestTaken(l, req)
	case req.Step == api.LinkStepEnd:
		if code == api.CodeNotFound || code == api.CodeBadRequest {
			return d.store.SetLinkPending(l.ID, nil, devicekey.KeyID{})
		}
	case req.Step == api.LinkStepRedeem && redeemRefusals[code].reason != "":
		d.endLink(ctx, l, redeemRefusals[code].reason, "the relay refused the redemption")
	case code == api.CodeConflict || code == api.CodeNotFound || code == api.CodeBadRequest:
		return d.settleRefused(ctx, l, req, err)
	}
	return err
}

// settleRefused reads the link's state after the relay refused req: a
// state holding this side's own record means the relay took it before, and
// anything else ends the link.
func (d *daemon) settleRefused(ctx context.Context, l store.Link, req linkRequest, refusal error) error {
	ls, err := d.relay.Link(ctx, l.ID)
	if err != nil && relay.ErrorCode(err) != api.CodeNotFound {
		return err
	}
	if err == nil && ownRecordHeld(l, ls, req) {
		return d.requestTaken(l, req)
	}
	switch {
	case err == nil && req.Step != api.LinkStepRedeem && (ls.State == api.LinkEnded || ls.End != nil):
		d.linkEndedThere(ctx, l, ls)
	case req.Step == api.LinkStepRedeem:
		d.endLink(ctx, l, endUsed, "the relay holds another redemption")
	default:
		d.warn(warnLinkEndedRelay, l.ID, fmt.Sprintf("link %q: %s", l.Label, endTexts[endRefused]))
		d.endLink(ctx, l, endRefused, "the relay refused a stored request")
	}
	return refusal
}

func sameRecord(a *xlink.Record, b xlink.Record) bool {
	return a != nil && bytes.Equal(a.Body, b.Body) && bytes.Equal(a.Sig, b.Sig)
}

// ownEndpoint and peerEndpoint pick this side's and the other side's
// endpoint of a link state.
func ownEndpoint(l store.Link, ls api.LinkState) api.LinkEndpoint {
	if l.Role == store.LinkInviter {
		return ls.Inviter
	}
	return ls.Redeemer
}

func peerEndpoint(l store.Link, ls api.LinkState) api.LinkEndpoint {
	if l.Role == store.LinkInviter {
		return ls.Redeemer
	}
	return ls.Inviter
}

func ownRecordHeld(l store.Link, ls api.LinkState, req linkRequest) bool {
	switch req.Step {
	case api.LinkStepRedeem:
		return len(ls.Redeem) > 0 && bytes.Equal(ls.Redeem, req.Redeem.Sealed)
	case api.LinkStepAccept:
		return sameRecord(ls.Accept, req.Accept.Accept)
	case api.LinkStepAnnounce:
		return sameRecord(ownEndpoint(l, ls).Announce, req.Announce.Announce)
	}
	return false
}

// requestTaken records that the relay took req, the pending request of l.
func (d *daemon) requestTaken(l store.Link, req linkRequest) error {
	l.Pending = nil
	switch req.Step {
	case api.LinkStepRedeem:
		l.State = store.LinkRedeemed
	case api.LinkStepAccept:
		l.State = store.LinkActive
		d.clearLinkWarning(warnLinkPending, l.ID)
	case api.LinkStepAnnounce:
		signer, ok := d.linkSigner(l.ID)
		if !ok {
			return errLinkKeysMissing
		}
		a, err := xlink.VerifyAnnounce(req.Announce.Announce, signer.PublicKey())
		if err != nil {
			return err
		}
		l.OwnSeq, l.OwnKeySince = a.Seq, a.KeySince
		if err := d.keyReplaced(l, a.EncHash); err != nil {
			return err
		}
	}
	if err := d.store.UpdateLink(l); err != nil {
		return err
	}
	if req.Step == api.LinkStepAccept {
		d.dropSecret(l.ID)
	}
	return nil
}

// keyReplaced records, once the relay took an announcement naming cur, now
// as when every other own key of l was replaced.
func (d *daemon) keyReplaced(l store.Link, cur devicekey.EncHash) error {
	keys, err := d.store.LinkKeysReplaced(l.ID)
	if err != nil {
		return err
	}
	curID := devicekey.KeyID(cur[:8])
	for id, at := range keys {
		if id != curID && at.IsZero() {
			if err := d.store.SetLinkKeyReplaced(l.ID, id, d.nowSecond()); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropSecret deletes the invite secret of an accepted link.
func (d *daemon) dropSecret(id string) {
	sl, ok := d.currentLinkKeys().Get(id)
	if !ok || sl.Secret == nil {
		return
	}
	sl.Secret = nil
	if err := d.updateLinkKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(sl) }); err != nil {
		d.log.Error("cannot delete the invite secret of a link", "link", id, "err", err)
	}
}

// syncLinks resends the pending requests of every link, then applies the
// relay's state of each link that has not ended, and ends the links whose
// invite expired.
func (d *daemon) syncLinks(ctx context.Context) error {
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	links, err := d.store.XLinks()
	if err != nil {
		return err
	}
	unsettled := map[string]bool{}
	for _, l := range links {
		if l.Pending != nil {
			if err := d.resendLocked(ctx, l); err != nil {
				unsettled[l.ID] = true
				if ctx.Err() == nil && !errors.Is(err, errPaused) {
					d.log.Warn("cannot resend a link request", "link", l.ID, "err", cutForLog(err.Error()))
				}
			}
		}
	}
	states, err := d.relay.Links(ctx)
	if err != nil {
		return err
	}
	byID := make(map[string]api.LinkState, len(states))
	for _, ls := range states {
		byID[ls.ID] = ls
	}
	if links, err = d.store.XLinks(); err != nil {
		return err
	}
	for _, l := range links {
		ls, listed := byID[l.ID]
		switch {
		case l.State == store.LinkEnded:
			continue
		case listed:
			d.applyLinkState(ctx, l, ls)
		case l.State == store.LinkRedeeming:
			continue // the relay never took this redemption
		default:
			d.linkMissing(ctx, l)
		}
		if !unsettled[l.ID] {
			d.endIfExpired(ctx, l.ID)
		}
	}
	return nil
}

// syncLink is syncLinks for the link id alone.
func (d *daemon) syncLink(ctx context.Context, id string) error {
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	return d.syncLinkLocked(ctx, id)
}

func (d *daemon) syncLinkLocked(ctx context.Context, id string) error {
	l, ok, err := d.store.Link(id)
	if err != nil || !ok {
		return err
	}
	unsettled := false
	if l.Pending != nil {
		err := d.resendLocked(ctx, l)
		if err != nil && relay.ErrorCode(err) == "" && !errors.Is(err, errPaused) {
			return err
		}
		unsettled = err != nil
		if l, ok, err = d.store.Link(id); err != nil || !ok {
			return err
		}
	}
	if l.State == store.LinkEnded {
		return nil
	}
	ls, err := d.relay.Link(ctx, id)
	switch {
	case relay.ErrorCode(err) == api.CodeNotFound && l.State == store.LinkRedeeming:
		return nil // the relay never took this redemption
	case relay.ErrorCode(err) == api.CodeNotFound:
		d.linkMissing(ctx, l)
		return nil
	case err != nil:
		return err
	}
	d.applyLinkState(ctx, l, ls)
	if !unsettled {
		d.endIfExpired(ctx, id)
	}
	return nil
}

// endIfExpired ends link id when, after a state read was applied, it is
// still not active, its signed expires_at has passed and no redemption or
// acceptance of this side is unsettled. The relay still holds it open, so
// the end is posted. The caller runs it only after a successful read.
func (d *daemon) endIfExpired(ctx context.Context, id string) {
	l, ok, err := d.store.Link(id)
	if err != nil || !ok || l.State == store.LinkActive || l.State == store.LinkEnded || d.now().Before(l.ExpiresAt) {
		return
	}
	if l.Pending != nil {
		if req, err := decodeRequest(l.Pending); err != nil || req.Step == api.LinkStepRedeem || req.Step == api.LinkStepAccept {
			return
		}
	}
	d.endLink(ctx, l, endExpiredHere, "the invite expired")
}

// linkMissing ends l, which the relay no longer lists.
func (d *daemon) linkMissing(ctx context.Context, l store.Link) {
	if l.State != store.LinkActive && !d.now().Before(l.ExpiresAt) {
		d.endLink(ctx, l, endExpired, "the invite expired")
		return
	}
	d.warn(warnLinkEndedRelay, l.ID, fmt.Sprintf("link %q: %s", l.Label, endTexts[endMissing]))
	d.endLink(ctx, l, endMissing, "the relay no longer lists the link")
}

// applyLinkState takes what the relay's state ls of l shows: an end, the
// redemption, the acceptance and the announcements.
func (d *daemon) applyLinkState(ctx context.Context, l store.Link, ls api.LinkState) {
	if string(ls.Role) != l.Role {
		d.log.Warn("the relay served a link state for the other role", "link", l.ID)
		return
	}
	l = d.settlePending(l, ls)
	if ls.State == api.LinkEnded || ls.End != nil {
		d.linkEndedThere(ctx, l, ls)
		return
	}
	if l.State == store.LinkRedeeming {
		return
	}
	if l.Role == store.LinkInviter && len(ls.Redeem) > 0 {
		var ok bool
		if l, ok = d.checkRedemption(ctx, l, ls); !ok {
			return
		}
	}
	if l.Role == store.LinkRedeemer && l.State == store.LinkRedeemed && ls.Accept != nil {
		var ok bool
		if l, ok = d.checkAcceptance(ctx, l, *ls.Accept); !ok {
			return
		}
	}
	if l.State == store.LinkActive {
		d.takeAnnouncements(l, ls)
	}
}

// settlePending takes this side's pending redemption or acceptance as
// taken when ls holds it, as settleRefused does, and returns l as stored.
func (d *daemon) settlePending(l store.Link, ls api.LinkState) store.Link {
	if l.Pending == nil {
		return l
	}
	req, err := decodeRequest(l.Pending)
	if err != nil || (req.Step != api.LinkStepRedeem && req.Step != api.LinkStepAccept) || !ownRecordHeld(l, ls, req) {
		return l
	}
	if err := d.requestTaken(l, req); err != nil {
		d.log.Error("cannot record a request the relay holds", "link", l.ID, "err", err)
		return l
	}
	if cur, ok, err := d.store.Link(l.ID); err == nil && ok {
		return cur
	}
	return l
}

// linkEndedThere ends l, which the relay shows ended. An end record that
// verifies under the peer's pinned key is the other side's; anything else
// is the relay's.
func (d *daemon) linkEndedThere(ctx context.Context, l store.Link, ls api.LinkState) {
	if ls.EndReason == api.EndExpired && l.State != store.LinkActive {
		d.endLink(ctx, l, endExpired, "the invite expired")
		return
	}
	reason, kind := endRelay, warnLinkEndedRelay
	if ls.End != nil && l.PeerSign != nil {
		if e, err := xlink.VerifyEnd(*ls.End, l.PeerSign); err == nil && e.Link.String() == l.ID && e.Role == peerRole(l.Role) {
			reason, kind = endPeer, warnLinkEnded
			if e.Reason == xlink.ReasonMisbehaved {
				reason = endPeerMisbehaved
			}
		}
	}
	d.warn(kind, l.ID, fmt.Sprintf("link %q: %s", l.Label, endTexts[reason]))
	d.endLink(ctx, l, reason, "the relay shows the link ended")
}

// checkRedemption pins the first redemption of an inviter's link that opens
// with the secret and whose key the relay's full key matches, and ends the
// link on a second one that opens. It returns l as stored and whether the
// state may be applied further.
func (d *daemon) checkRedemption(ctx context.Context, l store.Link, ls api.LinkState) (store.Link, bool) {
	sl, ok := d.currentLinkKeys().Get(l.ID)
	if !ok || len(sl.Secret) != len(xlink.Secret{}) {
		return l, true // accepted: the secret is gone, and the redemption with it
	}
	lid, err := xlink.ParseID(l.ID)
	if err != nil {
		return l, false
	}
	r, err := xlink.OpenRedeem(xlink.Secret(sl.Secret), lid, ls.Redeem)
	switch {
	case err != nil && l.PeerSign == nil:
		d.warn(warnLinkBadRedemption, l.ID, fmt.Sprintf("link %q: %s; the link was ended", l.Label, endTexts[endBadRedemption]))
		d.endLink(ctx, l, endBadRedemption, "a redemption did not open")
		return l, false
	case err != nil:
		d.warn(warnLinkBadRedemption, l.ID, fmt.Sprintf("link %q: the relay served a redemption that does not open with the invite's secret; it was ignored", l.Label))
		return l, true
	case l.PeerSign != nil && !bytes.Equal(r.Sign, l.PeerSign):
		d.warn(warnLinkSecondRedemption, l.ID, fmt.Sprintf(
			"the invite of link %q was redeemed twice, so someone other than the person you sent it to holds it; the link was ended", l.Label))
		d.endLink(ctx, l, endSecondRedemption, "a second redemption opened")
		return l, false
	case l.PeerSign != nil:
		return l, true
	}
	if !keyMatches(ls.Redeemer.Enc, r.EncHash) {
		d.warnKeyMismatch(l)
		return l, false
	}
	signer := devicekey.NewSigner(sl.Seed)
	l.PeerSign, l.PeerEnc, l.PeerKeySince, l.PeerFiles = ed25519.PublicKey(bytes.Clone(r.Sign)), ls.Redeemer.Enc, r.CreatedAt, r.Files
	l.Fingerprint = xlink.FingerprintHash(xlink.Fingerprint(lid, signer.PublicKey(), r.Sign, xlink.Secret(sl.Secret)))
	l.State = store.LinkRedeemed
	if err := d.store.UpdateLink(l); err != nil {
		d.log.Error("cannot store a redemption", "link", l.ID, "err", err)
		return l, false
	}
	d.warn(warnLinkPending, l.ID, fmt.Sprintf(
		"link %q was redeemed: ask the other side for the fingerprint their terminal showed, over a second channel such as a call, then run falar link accept %q in a terminal",
		l.Label, l.Label))
	return l, true
}

// keyMatches reports whether pub, a full key the relay served, hashes to
// hash and is a valid key.
func keyMatches(pub devicekey.EncPublic, hash devicekey.EncHash) bool {
	if pub.Hash() != hash {
		return false
	}
	_, err := pub.HPKE()
	return err == nil
}

func (d *daemon) warnKeyMismatch(l store.Link) {
	d.warn(warnLinkKeyMismatch, l.ID, fmt.Sprintf("link %q: the relay served a link key that does not match its hash; it was ignored", l.Label))
}

// checkAcceptance makes a redeemer's link active once an acceptance
// verifies under the inviter's key and names this side's key, and ends it
// when the acceptance names another key.
func (d *daemon) checkAcceptance(ctx context.Context, l store.Link, rec xlink.Record) (store.Link, bool) {
	a, err := xlink.VerifyAccept(rec, l.PeerSign)
	if err != nil || a.Link.String() != l.ID {
		d.log.Warn("the relay served an acceptance that does not verify", "link", l.ID)
		return l, false
	}
	signer, ok := d.linkSigner(l.ID)
	if !ok {
		return l, false
	}
	if !bytes.Equal(a.Redeemer, signer.PublicKey()) {
		d.warn(warnLinkEnded, l.ID, fmt.Sprintf("link %q: %s; the link was ended", l.Label, endTexts[endNotAccepted]))
		d.endLink(ctx, l, endNotAccepted, "the acceptance names another redemption")
		return l, false
	}
	l.State, l.PeerFiles = store.LinkActive, a.Files
	if err := d.store.UpdateLink(l); err != nil {
		d.log.Error("cannot store an acceptance", "link", l.ID, "err", err)
		return l, false
	}
	return l, true
}

// takeAnnouncements takes the peer's newest announcement when its seq is
// higher than the last one taken, and clears this side's pending
// announcement once the relay holds it.
func (d *daemon) takeAnnouncements(l store.Link, ls api.LinkState) {
	peer := peerEndpoint(l, ls)
	if peer.Announce != nil {
		a, err := xlink.VerifyAnnounce(*peer.Announce, l.PeerSign)
		switch {
		case err != nil || a.Link.String() != l.ID || a.Role != peerRole(l.Role):
			d.log.Warn("the relay served an announcement that does not verify", "link", l.ID)
		case a.Seq <= l.PeerSeq:
		case !keyMatches(peer.Enc, a.EncHash):
			d.warnKeyMismatch(l)
		default:
			l.PeerEnc, l.PeerKeySince, l.PeerFiles, l.PeerSeq = peer.Enc, a.KeySince, a.Files, a.Seq
			if err := d.store.UpdateLink(l); err != nil {
				d.log.Error("cannot store an announcement", "link", l.ID, "err", err)
				return
			}
		}
	}
	if l.Pending == nil {
		return
	}
	req, err := decodeRequest(l.Pending)
	if err == nil && req.Step == api.LinkStepAnnounce && ownRecordHeld(l, ls, req) {
		if err := d.requestTaken(l, req); err != nil {
			d.log.Error("cannot store a taken announcement", "link", l.ID, "err", err)
		}
	}
}

// linkHolder returns the live session holding l: the one named by its
// session name and in its directory.
func (d *daemon) linkHolder(l store.Link) (store.Session, bool) {
	live, err := d.store.ListSessions()
	if err != nil {
		d.log.Error("cannot list sessions", "err", err)
		return store.Session{}, false
	}
	for _, s := range live {
		if s.Name == l.SessionName && s.Dir != "" && s.Dir == l.Workdir {
			return s, true
		}
	}
	return store.Session{}, false
}

// linkInfoByID describes link id as it is stored now.
func (d *daemon) linkInfoByID(id string) (LinkInfo, error) {
	l, err := d.resolveLink(id)
	if err != nil {
		return LinkInfo{}, err
	}
	return d.linkInfo(l), nil
}

func (d *daemon) linkInfo(l store.Link) LinkInfo {
	info := LinkInfo{ID: l.ID, Label: l.Label, Session: l.SessionName, Role: l.Role, State: l.State,
		FilesIn: l.FilesIn, Wake: l.Wake, FilesOut: l.PeerFiles}
	if l.State == store.LinkActive && !xlink.IsFingerprintHash(l.Fingerprint) {
		info.Fingerprint = l.Fingerprint
	}
	if n, err := d.store.LinkUnread(l.ID); err == nil {
		info.Unread = n
	}
	switch l.State {
	case store.LinkEnded:
		info.Ended = endTexts[l.EndReason]
		if info.Ended == "" {
			info.Ended = "it ended"
		}
	case store.LinkActive:
	default:
		info.ExpiresAt = l.ExpiresAt
	}
	if l.State != store.LinkEnded {
		if s, ok := d.linkHolder(l); ok {
			info.Holder = s.ID
		}
	}
	return info
}

// links is adminLinks without fingerprints, for daemon.sock.
func (d *daemon) links(ctx context.Context, r LinksReq) ([]LinkInfo, error) {
	list, err := d.adminLinks(ctx, r)
	for i := range list {
		list[i].Fingerprint = ""
	}
	return list, err
}

// linkFingerprint answers the fingerprint of a link this side redeemed,
// which its user reads out to the inviter.
func (d *daemon) linkFingerprint(_ context.Context, ref string) (LinkFingerprint, error) {
	l, err := d.resolveLink(ref)
	if err != nil {
		return LinkFingerprint{}, err
	}
	if l.Role != store.LinkRedeemer || l.State == store.LinkEnded || l.Fingerprint == "" {
		return LinkFingerprint{}, userErr(http.StatusConflict, "link %q has no fingerprint to show", l.Label)
	}
	return LinkFingerprint{Fingerprint: l.Fingerprint}, nil
}

// hashPendingFingerprints replaces the fingerprints an earlier release
// stored for redeemed links that wait for this side's acceptance.
func (d *daemon) hashPendingFingerprints() error {
	links, err := d.store.XLinks()
	if err != nil {
		return err
	}
	for _, l := range links {
		if l.Role != store.LinkInviter || l.State != store.LinkRedeemed || l.Pending != nil || l.Fingerprint == "" ||
			xlink.IsFingerprintHash(l.Fingerprint) {
			continue
		}
		l.Fingerprint = xlink.FingerprintHash(l.Fingerprint)
		if err := d.store.UpdateLink(l); err != nil {
			return err
		}
	}
	return nil
}

// adminLinks lists every link of the device, or with a session the links
// that session holds. Only an active link has its fingerprint.
func (d *daemon) adminLinks(_ context.Context, r LinksReq) ([]LinkInfo, error) {
	if r.Session != "" {
		if _, err := d.liveSession(r.Session); err != nil {
			return nil, err
		}
	}
	ls, err := d.store.XLinks()
	if err != nil {
		return nil, err
	}
	out := []LinkInfo{}
	for _, l := range ls {
		info := d.linkInfo(l)
		if r.Session != "" && info.Holder != r.Session {
			continue
		}
		out = append(out, info)
	}
	return out, nil
}

const (
	// linkRotateEvery is how long after its key_since a link key is
	// replaced.
	linkRotateEvery = 7 * 24 * time.Hour
	// linkMaxKeyAge is the oldest peer link key text or files are sealed
	// to; acknowledgements go to the current key at any age.
	linkMaxKeyAge = 8 * 24 * time.Hour
)

// linkKeyAge is how old the peer's current link key of l is.
func (d *daemon) linkKeyAge(l store.Link) time.Duration {
	return d.now().Sub(l.PeerKeySince)
}

// rotateLinks replaces the key of each active link linkRotateEvery after
// its key_since, outside a stop or a pause and while no request of the link waits:
// the new key is saved, then the announcement naming it is stored with
// its key record, and only then posted. The caller holds rotateMu.
func (d *daemon) rotateLinks(ctx context.Context) {
	if d.blocked() != nil {
		return
	}
	d.linkMu.Lock()
	defer d.linkMu.Unlock()
	links, err := d.store.XLinks()
	if err != nil {
		d.log.Error("cannot read links", "err", err)
		return
	}
	now := d.nowSecond()
	for _, l := range links {
		if l.State != store.LinkActive || l.Pending != nil || now.Before(l.OwnKeySince.Add(linkRotateEvery)) {
			continue
		}
		if err := d.rotateLink(ctx, l, now); err != nil && ctx.Err() == nil {
			d.log.Warn("link key rotation failed", "link", l.ID, "err", cutForLog(err.Error()))
		}
	}
}

func (d *daemon) rotateLink(ctx context.Context, l store.Link, now time.Time) error {
	sl, ok := d.currentLinkKeys().Get(l.ID)
	if !ok {
		return errLinkKeysMissing
	}
	next, key, err := sl.Rotate(now)
	if err != nil {
		return err
	}
	if err := d.updateLinkKeys(func(k keystore.LinkKeys) keystore.LinkKeys { return k.With(next) }); err != nil {
		return err
	}
	req, err := d.announcement(l, l.FilesIn, key)
	if err != nil {
		return err
	}
	l.Pending = encodeRequest(req)
	if err := d.store.SetLinkPending(l.ID, l.Pending, key.Public().KeyID()); err != nil {
		return err
	}
	return d.resendLocked(ctx, l)
}

// pruneLinkKeys deletes the retired link keys that may no longer open an
// envelope: a key is kept until keyRetention past the later of its
// key_since plus linkMaxKeyAge and replaced, when the relay took its
// successor's announcement; without a replaced time it is kept. Only
// private keys go: the xlink_keys rows stay with the link.
func (d *daemon) pruneLinkKeys() {
	now := d.now()
	for _, sl := range d.currentLinkKeys().Links {
		replaced, err := d.store.LinkKeysReplaced(sl.Link)
		if err != nil {
			d.log.Error("cannot read the link key record", "err", err)
			return
		}
		drop := map[devicekey.KeyID]bool{}
		for _, e := range sl.Enc {
			if e.Retired.IsZero() {
				continue
			}
			k, err := devicekey.ParseEncKey(e.Key)
			if err != nil {
				continue
			}
			id := k.Public().KeyID()
			at := replaced[id]
			if at.IsZero() {
				continue
			}
			end := e.Created.Add(linkMaxKeyAge)
			if at.After(end) {
				end = at
			}
			if !now.Before(end.Add(keyRetention)) {
				drop[id] = true
			}
		}
		if len(drop) == 0 {
			continue
		}
		err = d.updateLinkKeys(func(k keystore.LinkKeys) keystore.LinkKeys {
			return k.Prune(sl.Link, func(id devicekey.KeyID) bool { return drop[id] })
		})
		if err != nil {
			d.log.Error("cannot delete retired link keys", "link", sl.Link, "err", err)
		}
	}
}
