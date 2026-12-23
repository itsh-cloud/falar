package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/xlink"
)

// linkPair is two accounts of one device each whose relays share links: a
// invites, b redeems.
type linkPair struct {
	t      *testing.T
	a, b   *testNet
	na, nb *node
	sa, sb LocalSession
	xl     *fakeLinks
}

func newLinkPair(t *testing.T, tweak func(*config)) *linkPair {
	t.Helper()
	a := newNetWith(t, tweak, "alpha")
	b := newNetWith(t, tweak, "beta")
	shareLinks(a, b)
	p := &linkPair{t: t, a: a, b: b, na: a.nodes[0], nb: b.nodes[0], xl: a.relay.linkSet()}
	p.sa = linkSession(t, p.na, t.TempDir())
	p.sb = linkSession(t, p.nb, t.TempDir())
	return p
}

// linkSession registers a session in dir and makes sure its directory is
// known.
func linkSession(t *testing.T, n *node, dir string) LocalSession {
	t.Helper()
	ls := n.register(dir)
	s, _, err := n.d.store.Session(ls.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Dir == "" {
		s.Dir = dir
		if err := n.d.store.UpsertSession(s); err != nil {
			t.Fatal(err)
		}
	}
	return ls
}

func (p *linkPair) invite(label string) LinkInvite {
	p.t.Helper()
	inv, err := p.na.d.inviteLink(context.Background(), LinkInviteReq{Session: p.sa.ID, Dir: sessDir(p.na, p.sa.ID), Label: label})
	if err != nil {
		p.t.Fatal(err)
	}
	return inv
}

func (p *linkPair) redeem(invite, label string, files, wake bool) LinkInfo {
	p.t.Helper()
	info, err := p.nb.d.redeemLink(context.Background(), LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: invite, Label: label, Files: files, Wake: wake})
	if err != nil {
		p.t.Fatal(err)
	}
	return info
}

func storedLink(t *testing.T, n *node, id string) store.Link {
	t.Helper()
	l, ok, err := n.d.store.Link(id)
	if err != nil || !ok {
		t.Fatalf("link %s: %v %v", id, ok, err)
	}
	return l
}

func waitLinkState(t *testing.T, n *node, id, state string) store.Link {
	t.Helper()
	var l store.Link
	eventually(t, "link state "+state, func() bool {
		var ok bool
		l, ok, _ = n.d.store.Link(id)
		return ok && l.State == state
	})
	return l
}

// redeemed runs an invite and its redemption until the inviter pinned it.
func (p *linkPair) redeemed(files, wake bool) string {
	p.t.Helper()
	inv := p.invite("to beta")
	p.redeem(inv.Invite, "to alpha", files, wake)
	waitLinkState(p.t, p.na, inv.ID, store.LinkRedeemed)
	return inv.ID
}

// active sets up a link both sides hold as active.
func (p *linkPair) active(filesA, filesB bool) string {
	p.t.Helper()
	id := p.redeemed(filesB, false)
	fp := storedLink(p.t, p.nb, id).Fingerprint
	if _, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: fp, Files: filesA}); err != nil {
		p.t.Fatal(err)
	}
	waitLinkState(p.t, p.na, id, store.LinkActive)
	waitLinkState(p.t, p.nb, id, store.LinkActive)
	return id
}

func hasLinkKeys(n *node, id string) bool {
	_, ok := n.d.currentLinkKeys().Get(id)
	return ok
}

func userText(err error) string {
	var ue *userError
	if errors.As(err, &ue) {
		return ue.text
	}
	if err == nil {
		return ""
	}
	return "not a user error: " + err.Error()
}

func TestInviteRegistersOffer(t *testing.T) {
	p := newLinkPair(t, nil)
	var checked atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step != linkStepCreate {
			return nil
		}
		links, err := p.na.d.store.XLinks()
		if err != nil || len(links) != 1 {
			t.Errorf("links at the create: %+v %v", links, err)
			return nil
		}
		l := links[0]
		s, _, _ := p.na.d.store.Session(p.sa.ID)
		sl, ok := p.na.storedLinkKeys().Get(l.ID)
		if !ok {
			t.Error("the link keys were not saved before the create")
			return nil
		}
		cur, _ := sl.Current()
		known, _ := p.na.d.store.OwnLinkKeyKnown(l.ID, cur.Public().KeyID())
		if l.State != store.LinkInvited || l.Workdir != s.Dir || l.SessionName != s.Name || !l.ExpiresAt.Equal(l.CreatedAt.Add(7*24*time.Hour)) || !known {
			t.Errorf("link at the create: %+v, key recorded %v", l, known)
		}
		checked.Store(true)
		return nil
	})
	inv := p.invite("to beta")
	if !checked.Load() {
		t.Fatal("the create was not checked")
	}
	parsed, err := xlink.ParseInvite(inv.Invite)
	if err != nil || parsed.Link.String() != inv.ID {
		t.Fatalf("invite %v %v", parsed, err)
	}
	sl, _ := p.na.storedLinkKeys().Get(inv.ID)
	signer := devicekey.NewSigner(sl.Seed)
	if !bytes.Equal(parsed.Sign, signer.PublicKey()) || !bytes.Equal(parsed.Secret[:], sl.Secret) {
		t.Fatal("the invite does not carry the link signing key and the secret")
	}
	st, _ := p.xl.state(inv.ID)
	o, err := xlink.VerifyOffer(st.Offer, signer.PublicKey())
	cur, _ := sl.Current()
	if err != nil || o.EncHash != cur.Public().Hash() {
		t.Fatalf("offer %+v %v", o, err)
	}
}

func TestInviteRefuses(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	invite := func(session, label string) error {
		_, err := p.na.d.inviteLink(ctx, LinkInviteReq{Session: session, Dir: sessDir(p.na, session), Label: label})
		return err
	}
	p.invite("taken")
	for _, label := range []string{"taken", "-x", strings.Repeat("a", 32), `say "hi"`, ""} {
		if err := invite(p.sa.ID, label); err == nil {
			t.Fatalf("label %q was taken", label)
		}
	}
	unknown := p.na.register(t.TempDir())
	us, _, _ := p.na.d.store.Session(unknown.ID)
	us.Dir = ""
	if err := p.na.d.store.UpsertSession(us); err != nil {
		t.Fatal(err)
	}
	if err := invite(unknown.ID, "unknown dir"); !strings.Contains(userText(err), "has not reported its directory yet; try again after its next turn") {
		t.Fatalf("unknown directory: %v", err)
	}
	dir := t.TempDir()
	twin1 := linkSession(t, p.na, dir)
	twin2 := linkSession(t, p.na, dir)
	sameName(t, p.na, twin2.ID, twin1.Name)
	if err := invite(twin1.ID, "shared"); userText(err) != "another live session is also named "+twin1.Name+", and a link goes by the session name; rename one of them first" {
		t.Fatalf("shared name: %v", err)
	}
	ended := linkSession(t, p.na, t.TempDir())
	if err := p.na.d.store.EndSession(ended.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := invite(ended.ID, "ended"); err == nil {
		t.Fatal("an ended session took a link")
	}
	setStop(t, p.na, true)
	if err := invite(p.sa.ID, "stopped"); !errors.Is(err, errStopped) {
		t.Fatalf("in a stop: %v", err)
	}
	setStop(t, p.na, false)
	before := len(p.na.storedLinkKeys().Links)

	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == linkStepCreate {
			return &linkAnswer{code: api.CodeLimitReached}
		}
		return nil
	})
	if err := invite(p.sa.ID, "refused"); err == nil {
		t.Fatal("a refused create succeeded")
	}
	if _, ok, _ := p.na.d.store.LinkByLabel("refused"); ok || len(p.na.storedLinkKeys().Links) != before {
		t.Fatal("a refused create left a link or keys behind")
	}
	// A proxy's 502 reads as internal: the relay may hold the link, so the
	// invite is withdrawn, not forgotten.
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == linkStepCreate {
			return &linkAnswer{code: api.CodeInternal, stored: true}
		}
		return nil
	})
	if err := invite(p.sa.ID, "proxied"); userText(err) != textWithdrawn {
		t.Fatalf("internal create: %v", err)
	}
	var proxied store.Link
	for _, l := range xlinksOf(t, p.na) {
		if l.Label == "proxied" {
			proxied = l
		}
	}
	if proxied.State != store.LinkEnded || proxied.EndReason != endWithdrawn || hasLinkKeys(p.na, proxied.ID) {
		t.Fatalf("internal create left %+v", proxied)
	}
	if _, ok := p.xl.state(proxied.ID); ok || proxied.Pending != nil {
		t.Fatal("the withdrawn invite's end did not reach the relay")
	}

	var endUp atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		switch {
		case step == linkStepCreate:
			return &linkAnswer{lost: true}
		case step == api.LinkStepEnd && !endUp.Load():
			return &linkAnswer{down: true}
		}
		return nil
	})
	err := invite(p.sa.ID, "lost")
	if userText(err) != "the relay did not answer, so the invite was withdrawn; run the command again" {
		t.Fatalf("lost create: %v", err)
	}
	l, ok, _ := p.na.d.store.Link(lostLinkID(t, p.na))
	if !ok || l.State != store.LinkEnded || l.EndReason != endWithdrawn || l.Pending == nil || hasLinkKeys(p.na, l.ID) {
		t.Fatalf("withdrawn link: %+v", l)
	}
	if _, ok := p.xl.state(l.ID); !ok {
		t.Fatal("the relay should still hold the lost create")
	}
	endUp.Store(true)
	if err := p.na.d.syncLinks(ctx); err != nil {
		t.Fatal(err)
	}
	if l := storedLink(t, p.na, l.ID); l.Pending != nil {
		t.Fatal("the end was not resent")
	}
	if _, ok := p.xl.state(l.ID); ok {
		t.Fatal("the relay kept a withdrawn invite")
	}
}

// lostLinkID is the ID of n's link labelled "lost".
func lostLinkID(t *testing.T, n *node) string {
	t.Helper()
	links, err := n.d.store.XLinks()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Label == "lost" {
			return l.ID
		}
	}
	t.Fatal("no link labelled lost")
	return ""
}

func TestRedeemFlow(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	inv := p.invite("to beta")
	parsed, _ := xlink.ParseInvite(inv.Invite)
	redeem := func(s string) error {
		_, err := p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: s, Label: "to alpha"})
		return err
	}
	nothingStored := func(what string) {
		t.Helper()
		if links, _ := p.nb.d.store.XLinks(); len(links) != 0 || len(p.nb.storedLinkKeys().Links) != 0 {
			t.Fatalf("%s: links %d, keys %d", what, len(links), len(p.nb.storedLinkKeys().Links))
		}
	}
	other := parsed
	other.Sign = newSigner(t).PublicKey()
	if err := redeem(other.String()); err == nil {
		t.Fatal("an offer signed by another key was taken")
	}
	nothingStored("another signing key")

	sl, _ := p.na.storedLinkKeys().Get(inv.ID)
	signer := devicekey.NewSigner(sl.Seed)
	st, _ := p.xl.state(inv.ID)
	o, _ := xlink.VerifyOffer(st.Offer, signer.PublicKey())
	otherID, _ := xlink.NewID()
	o.Link = otherID
	forOther, err := xlink.SignOffer(signer, o)
	if err != nil {
		t.Fatal(err)
	}
	p.xl.edit(inv.ID, func(l *fakeLink) { l.st.Offer = forOther })
	if err := redeem(inv.Invite); err == nil {
		t.Fatal("an offer for another link was taken")
	}
	nothingStored("another link")
	p.xl.edit(inv.ID, func(l *fakeLink) { l.st.Offer, l.st.Inviter.Enc = st.Offer, newEnc(t) })
	if err := redeem(inv.Invite); err == nil {
		t.Fatal("an offer whose key differs from its hash was taken")
	}
	nothingStored("another key")
	p.xl.edit(inv.ID, func(l *fakeLink) { l.st.Inviter.Enc = st.Inviter.Enc })

	var checked atomic.Bool
	p.xl.setHook(func(step string, dev devicekey.ID) *linkAnswer {
		if step != api.LinkStepRedeem {
			return nil
		}
		links, _ := p.nb.d.store.XLinks()
		if len(links) != 1 {
			t.Error("no link stored before the redemption")
			return nil
		}
		l := links[0]
		sl, _ := p.nb.storedLinkKeys().Get(l.ID)
		cur, _ := sl.Current()
		known, _ := p.nb.d.store.OwnLinkKeyKnown(l.ID, cur.Public().KeyID())
		req, err := decodeRequest(l.Pending)
		if l.State != store.LinkRedeeming || l.Fingerprint == "" || !known || err != nil || req.Step != api.LinkStepRedeem {
			t.Errorf("before the redemption: %+v, key recorded %v, %v", l, known, err)
			return nil
		}
		r, err := xlink.OpenRedeem(parsed.Secret, parsed.Link, req.Redeem.Sealed)
		if err != nil || r.EncHash != cur.Public().Hash() {
			t.Errorf("the sealed redemption does not open: %v", err)
		}
		checked.Store(true)
		return nil
	})
	info := p.redeem(inv.Invite, "to alpha", false, false)
	if !checked.Load() || info.State != store.LinkRedeemed || info.Fingerprint == "" {
		t.Fatalf("redeemed: %+v, checked %v", info, checked.Load())
	}
	if l := storedLink(t, p.nb, inv.ID); l.Pending != nil {
		t.Fatal("the taken redemption stayed pending")
	}
}

func TestRedeemLostAnswer(t *testing.T) {
	p := newLinkPair(t, nil)
	startSynced(t, p, p.nb)
	ctx := context.Background()
	inv := p.invite("to beta")
	var taken atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepRedeem && !taken.Load() {
			return &linkAnswer{lost: true}
		}
		return nil
	})
	if _, err := p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: inv.Invite, Label: "to alpha"}); err == nil {
		t.Fatal("a lost answer reported success")
	}
	l := storedLink(t, p.nb, inv.ID)
	st, _ := p.xl.state(inv.ID)
	if l.State != store.LinkRedeeming || l.Pending == nil {
		t.Fatalf("after a lost answer: %+v", l)
	}
	req, _ := decodeRequest(l.Pending)
	if !bytes.Equal(st.Redeem, req.Redeem.Sealed) {
		t.Fatal("the relay does not hold the stored redemption")
	}
	// A rerun asking for something else is refused; the stored redemption
	// stays as it was.
	other := p.nb.register(mkdir(t, "other"))
	for _, r := range []LinkRedeemReq{
		{Session: other.ID, Invite: inv.Invite, Label: "to alpha"},
		{Session: p.sb.ID, Invite: inv.Invite, Label: "renamed"},
		{Session: p.sb.ID, Invite: inv.Invite, Label: "to alpha", Files: true},
		{Session: p.sb.ID, Invite: inv.Invite, Label: "to alpha", Wake: true},
	} {
		r.Dir = sessDir(p.nb, r.Session)
		_, err := p.nb.d.redeemLink(ctx, r)
		if want := fmt.Sprintf("a redemption of this invite for session %s is still being sent; see falar link list", p.sb.Name); userText(err) != want {
			t.Fatalf("rerun %+v: %v", r, err)
		}
	}
	if l2 := storedLink(t, p.nb, inv.ID); !bytes.Equal(l2.Pending, l.Pending) || l2.Label != "to alpha" || l2.FilesIn || l2.Wake {
		t.Fatalf("a refused rerun changed the link: %+v", l2)
	}
	taken.Store(true)
	posts := p.xl.postCount(api.LinkStepRedeem)
	info := p.redeem(inv.Invite, "to alpha", false, false)
	if info.State != store.LinkRedeemed || p.xl.postCount(api.LinkStepRedeem) != posts+1 {
		t.Fatalf("redeem again: %+v", info)
	}
	if st2, _ := p.xl.state(inv.ID); !bytes.Equal(st2.Redeem, req.Redeem.Sealed) {
		t.Fatal("a second redemption was sealed")
	}
}

// startSynced waits for the start-up link sync of n, which holds linkMu
// from its list on, so it cannot settle a redemption a test leaves pending.
func startSynced(t *testing.T, p *linkPair, n *node) {
	t.Helper()
	eventually(t, "the start-up link sync", func() bool { return p.xl.listCount(n.id) > 0 })
}

func TestRedeemConflictHeld(t *testing.T) {
	p := newLinkPair(t, nil)
	startSynced(t, p, p.nb)
	inv := p.invite("to beta")
	var calls atomic.Int32
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step != api.LinkStepRedeem {
			return nil
		}
		if calls.Add(1) == 1 {
			return &linkAnswer{lost: true}
		}
		return &linkAnswer{code: api.CodeConflict}
	})
	if _, err := p.nb.d.redeemLink(context.Background(), LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: inv.Invite, Label: "to alpha"}); err == nil {
		t.Fatal("a lost answer reported success")
	}
	info := p.redeem(inv.Invite, "to alpha", false, false)
	if info.State != store.LinkRedeemed {
		t.Fatalf("a conflict over this side's own redemption: %+v", info)
	}
}

func TestRedeemErrors(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	if _, err := p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: "0123-4567", Label: "x"}); userText(err) != textInviteTypo {
		t.Fatalf("mistyped: %v", err)
	}
	for _, c := range []struct {
		code, text, reason string
		stored             bool // the relay stores the redemption, then refuses
	}{
		{api.CodeConflict, "this invite was already used; if you did not redeem it, tell the person who sent it not to accept the link", endUsed, false},
		{api.CodeExpired, "this invite has expired", endExpired, false},
		{api.CodeForbidden, "this invite comes from your own account, whose sessions already talk to each other", endOwnInvite, false},
		{api.CodeNotFound, "the relay does not know this invite", endUnknownInvite, false},
		{api.CodeNotFound, "the relay does not know this invite", endUnknownInvite, true},
		{api.CodeLimitReached, "this account already holds its 20 links; end one with falar link revoke, then ask the person who sent the invite for a new invite", endLinkLimit, false},
	} {
		inv := p.invite(fmt.Sprintf("invite %s %v", c.code, c.stored))
		p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
			if step == api.LinkStepRedeem {
				return &linkAnswer{code: c.code, stored: c.stored}
			}
			return nil
		})
		req := LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: inv.Invite, Label: fmt.Sprintf("from %s %v", c.code, c.stored)}
		_, err := p.nb.d.redeemLink(ctx, req)
		if userText(err) != c.text {
			t.Fatalf("%s: %v", c.code, err)
		}
		l, ok, _ := p.nb.d.store.Link(inv.ID)
		if !ok || l.State != store.LinkEnded || l.EndReason != c.reason || l.Pending != nil || hasLinkKeys(p.nb, inv.ID) {
			t.Fatalf("%s: link %+v %v, keys %v", c.code, l, ok, hasLinkKeys(p.nb, inv.ID))
		}
		// The end stays, so a rerun seals no second redemption.
		p.xl.setHook(nil)
		posts := p.xl.postCount(api.LinkStepRedeem)
		if _, err := p.nb.d.redeemLink(ctx, req); userText(err) != textRedeemedHere || p.xl.postCount(api.LinkStepRedeem) != posts {
			t.Fatalf("%s: rerun %v", c.code, err)
		}
	}
	// The device that created an invite cannot redeem it.
	own := p.invite("own")
	if _, err := p.na.d.redeemLink(ctx, LinkRedeemReq{Session: p.sa.ID, Dir: sessDir(p.na, p.sa.ID), Invite: own.Invite, Label: "self"}); userText(err) != textInviteOwn {
		t.Fatalf("own invite: %v", err)
	}
}

func TestAcceptFlow(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(true, false)
	la, lb := storedLink(t, p.na, id), storedLink(t, p.nb, id)
	sb, _ := p.nb.d.linkSigner(id)
	if !bytes.Equal(la.PeerSign, sb.PublicKey()) || !la.PeerFiles || la.Fingerprint != xlink.FingerprintHash(lb.Fingerprint) {
		t.Fatalf("pinned: %+v", la)
	}
	if len(p.na.warnings(warnLinkPending)) != 1 {
		t.Fatal("no link_pending alarm")
	}
	var checked atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step != api.LinkStepAccept {
			return nil
		}
		l := storedLink(t, p.na, id)
		req, err := decodeRequest(l.Pending)
		if err != nil || req.Step != api.LinkStepAccept {
			t.Errorf("no acceptance stored before the post: %v", err)
			return nil
		}
		sa, _ := p.na.d.linkSigner(id)
		a, err := xlink.VerifyAccept(req.Accept.Accept, sa.PublicKey())
		if err != nil || !bytes.Equal(a.Redeemer, sb.PublicKey()) || !a.Files {
			t.Errorf("stored acceptance %+v %v", a, err)
		}
		checked.Store(true)
		return nil
	})
	info, err := p.na.d.acceptLink(context.Background(), "to beta", LinkAcceptReq{Fingerprint: lb.Fingerprint, Files: true, Wake: true})
	if err != nil || !checked.Load() || info.State != store.LinkActive || !info.FilesIn || !info.Wake {
		t.Fatalf("accept: %+v %v, checked %v", info, err, checked.Load())
	}
	if sl, _ := p.na.storedLinkKeys().Get(id); sl.Secret != nil {
		t.Fatal("the secret outlived the acceptance")
	}
	if len(p.na.warnings(warnLinkPending)) != 0 {
		t.Fatal("link_pending outlived the acceptance")
	}
	if l := waitLinkState(t, p.nb, id, store.LinkActive); !l.PeerFiles {
		t.Fatalf("redeemer: %+v", l)
	}
}

func TestAcceptLostAnswer(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	var taken atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepAccept && !taken.Load() {
			return &linkAnswer{lost: true}
		}
		return nil
	})
	fp := storedLink(t, p.nb, id).Fingerprint
	if _, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: fp}); err == nil {
		t.Fatal("a lost answer reported success")
	}
	l := storedLink(t, p.na, id)
	if l.State != store.LinkRedeemed || l.Pending == nil {
		t.Fatalf("after a lost answer: %+v", l)
	}
	taken.Store(true)
	if err := p.na.d.syncLinks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l := storedLink(t, p.na, id); l.State != store.LinkActive || l.Pending != nil {
		t.Fatalf("after the resend: %+v", l)
	}
}

// secondRedemption seals another redemption of p's invite with the
// inviter's secret, as someone else holding the invite would.
func secondRedemption(t *testing.T, p *linkPair, id string, secret []byte) ([]byte, devicekey.EncPublic) {
	t.Helper()
	lid, _ := xlink.ParseID(id)
	enc := newEnc(t)
	sealed, err := xlink.SealRedeem(xlink.Secret(secret), newSigner(t), xlink.Redeem{Link: lid, EncHash: enc.Hash(), CreatedAt: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	return sealed, enc
}

func TestRedemptionPinned(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	id := p.redeemed(false, false)
	pinned := storedLink(t, p.na, id)
	p.xl.edit(id, func(l *fakeLink) { l.st.Redeem = []byte("not a redemption") })
	if err := p.na.d.syncLink(ctx, id); err != nil {
		t.Fatal(err)
	}
	if l := storedLink(t, p.na, id); l.State != store.LinkRedeemed || !bytes.Equal(l.PeerSign, pinned.PeerSign) || len(p.na.warnings(warnLinkBadRedemption)) != 1 {
		t.Fatalf("after one that does not open: %+v", l)
	}
	sl, _ := p.na.storedLinkKeys().Get(id)
	sealed, enc := secondRedemption(t, p, id, sl.Secret)
	p.xl.edit(id, func(l *fakeLink) { l.st.Redeem, l.st.Redeemer.Enc = sealed, enc })
	if err := p.na.d.syncLink(ctx, id); err != nil {
		t.Fatal(err)
	}
	l := storedLink(t, p.na, id)
	ws := p.na.warnings(warnLinkSecondRedemption)
	if l.State != store.LinkEnded || hasLinkKeys(p.na, id) || len(ws) != 1 ||
		ws[0].Detail != `the invite of link "to beta" was redeemed twice, so someone other than the person you sent it to holds it; the link was ended` {
		t.Fatalf("after a second redemption: %+v %+v", l, ws)
	}
	if st, _ := p.xl.state(id); st.State != api.LinkEnded || st.End == nil {
		t.Fatalf("the end was not posted: %+v", st)
	}
}

func TestAcceptMismatchInterception(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	stored := storedLink(t, p.na, id).Fingerprint
	for typed, want := range map[string]string{
		"AAAAA-AAAAA-AAAAA-AAAAA": TextFingerprintMismatch,
		"ABCDE":                   "invalid fingerprint",
		"":                        "invalid fingerprint",
		stored:                    "invalid fingerprint",
	} {
		_, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: typed})
		if userText(err) != want {
			t.Errorf("%q: %v", typed, err)
		}
		if l := storedLink(t, p.na, id); l.Pending != nil || l.State != store.LinkRedeemed || l.Fingerprint != stored || p.xl.postCount(api.LinkStepAccept) != 0 {
			t.Fatalf("%q: an acceptance was signed: %+v", typed, l)
		}
	}
}

func TestAcceptTypedFingerprint(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	fp := storedLink(t, p.nb, id).Fingerprint
	typed := strings.ToLower(strings.ReplaceAll(fp, "-", ""))
	info, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: typed})
	if err != nil || info.State != store.LinkActive || info.Fingerprint != fp || storedLink(t, p.na, id).Fingerprint != fp {
		t.Fatalf("accept: %+v %v, want the fingerprint %s", info, err, fp)
	}
}

// listed returns the entry of link id that the admin listing gives n, and
// fails if the listing for sessions carries any fingerprint.
func listed(t *testing.T, n *node, id string) LinkInfo {
	t.Helper()
	open, err := n.d.links(context.Background(), LinksReq{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range open {
		if l.Fingerprint != "" {
			t.Errorf("daemon.sock lists the fingerprint of %s", l.ID)
		}
	}
	all, err := n.d.adminLinks(context.Background(), LinksReq{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range all {
		if l.ID == id {
			return l
		}
	}
	t.Fatalf("link %s is not listed", id)
	return LinkInfo{}
}

func TestInviterKeepsOnlyHash(t *testing.T) {
	p := newLinkPair(t, nil)
	inv := p.invite("to beta")
	red := p.redeem(inv.Invite, "to alpha", false, false)
	id := inv.ID
	in := waitLinkState(t, p.na, id, store.LinkRedeemed)
	fp := storedLink(t, p.nb, id).Fingerprint
	if in.Fingerprint != xlink.FingerprintHash(fp) || red.Fingerprint != fp {
		t.Fatalf("the inviter stores %q and the redemption answers %q, for %s", in.Fingerprint, red.Fingerprint, fp)
	}
	// Nothing the inviter's daemon answers gives the fingerprint away.
	if got := listed(t, p.na, id).Fingerprint; got != "" {
		t.Errorf("the inviter lists %q", got)
	}
	if got, err := p.na.d.linkFingerprint(context.Background(), id); userText(err) != `link "to beta" has no fingerprint to show` {
		t.Errorf("the inviter's fingerprint route: %+v %v", got, err)
	}
	if info, err := p.na.d.scopeLink(context.Background(), id, LinkScope{Wake: true}); err != nil || info.Fingerprint != "" {
		t.Errorf("a scope change answers %+v %v", info, err)
	}
	// The redeemer sees it again only through its own route.
	if got := listed(t, p.nb, id).Fingerprint; got != "" {
		t.Errorf("the redeemer lists %q", got)
	}
	if got, err := p.nb.d.linkFingerprint(context.Background(), id); err != nil || got.Fingerprint != fp {
		t.Errorf("the redeemer's fingerprint route: %+v %v", got, err)
	}
	if _, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: fp, Wake: true}); err != nil {
		t.Fatal(err)
	}
	waitLinkState(t, p.nb, id, store.LinkActive)
	for _, n := range []*node{p.na, p.nb} {
		if got := listed(t, n, id).Fingerprint; got != fp {
			t.Errorf("an active link lists %q, want %s", got, fp)
		}
	}
}

// TestPendingFingerprintHashedAtStart: an earlier release stored the
// fingerprint itself for a link that waits for this side's acceptance.
func TestPendingFingerprintHashedAtStart(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	fp := storedLink(t, p.nb, id).Fingerprint
	l := storedLink(t, p.na, id)
	l.Fingerprint = fp
	if err := p.na.d.store.UpdateLink(l); err != nil {
		t.Fatal(err)
	}
	p.na.restart()
	if got := storedLink(t, p.na, id).Fingerprint; got != xlink.FingerprintHash(fp) {
		t.Fatalf("after the start the store holds %q", got)
	}
	if info, err := p.na.d.acceptLink(context.Background(), id, LinkAcceptReq{Fingerprint: fp}); err != nil || info.State != store.LinkActive {
		t.Fatalf("accept: %+v %v", info, err)
	}
}

func TestDaemonSocketLinksCarryNoFingerprint(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	sock, admin := serveNode(t, p.nb, nil)
	for path, want := range map[string]bool{sock: false, admin: true} {
		var list []map[string]any
		if code, msg := call(t, path, http.MethodPost, PathLinks, LinksReq{}, &list); code != 200 || len(list) != 1 || list[0]["id"] != id {
			t.Fatalf("links: %d %s %+v", code, msg, list)
		}
		if _, ok := list[0]["fingerprint"]; ok != want {
			t.Errorf("%s: fingerprint listed %v, want %v", path, ok, want)
		}
	}
}

func TestInviterNotActiveWithoutOwnAccept(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	p.xl.edit(id, func(l *fakeLink) { l.st.State = api.LinkActive })
	if err := p.na.d.syncLink(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if l := storedLink(t, p.na, id); l.State != store.LinkRedeemed {
		t.Fatalf("the inviter took the relay's state: %+v", l)
	}
}

func TestAcceptMismatch(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.redeemed(false, false)
	sa, _ := p.na.d.linkSigner(id)
	lid, _ := xlink.ParseID(id)
	rec, err := xlink.SignAccept(sa, xlink.Accept{Link: lid, Redeemer: newSigner(t).PublicKey(), Time: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	p.xl.edit(id, func(l *fakeLink) { l.st.Accept, l.st.State = &rec, api.LinkActive })
	if err := p.nb.d.syncLink(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	l := storedLink(t, p.nb, id)
	if l.State != store.LinkEnded || l.EndReason != endNotAccepted || hasLinkKeys(p.nb, id) || len(p.nb.warnings(warnLinkEnded)) != 1 {
		t.Fatalf("redeemer after another key was accepted: %+v", l)
	}
	st, _ := p.xl.state(id)
	if st.State != api.LinkEnded || st.EndReason != xlink.ReasonNotAccepted {
		t.Fatalf("the relay did not record the end: %+v", st)
	}
}

func TestRedeemUnopenable(t *testing.T) {
	p := newLinkPair(t, nil)
	inv := p.invite("to beta")
	p.xl.edit(inv.ID, func(l *fakeLink) {
		l.st.Redeem, l.st.State, l.st.Redeemer.Enc = []byte("garbage"), api.LinkRedeemed, newEnc(t)
	})
	if err := p.na.d.syncLink(context.Background(), inv.ID); err != nil {
		t.Fatal(err)
	}
	l := storedLink(t, p.na, inv.ID)
	ws := p.na.warnings(warnLinkBadRedemption)
	if l.State != store.LinkEnded || l.EndReason != endBadRedemption || len(ws) != 1 || !strings.Contains(ws[0].Detail, "did not come from someone holding the invite") {
		t.Fatalf("after an unopenable redemption: %+v %+v", l, ws)
	}
}

func TestRevokeOffline(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	id := p.active(false, false)
	var up atomic.Bool
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if !up.Load() && (step == api.LinkStepEnd || step == api.LinkStepAnnounce) {
			return &linkAnswer{down: true}
		}
		return nil
	})
	if _, err := p.na.d.scopeLink(ctx, id, LinkScope{Files: true}); err != nil {
		t.Fatal(err)
	}
	if req, _ := decodeRequest(storedLink(t, p.na, id).Pending); req.Step != api.LinkStepAnnounce {
		t.Fatal("no announcement waits")
	}
	info, err := p.na.d.revokeLink(ctx, id)
	if err != nil || info.State != store.LinkEnded {
		t.Fatalf("revoke: %+v %v", info, err)
	}
	l := storedLink(t, p.na, id)
	req, _ := decodeRequest(l.Pending)
	if req.Step != api.LinkStepEnd || hasLinkKeys(p.na, id) {
		t.Fatalf("after an offline revoke: %+v", l)
	}
	if err := p.na.d.syncLinks(ctx); err == nil {
		t.Log("the list read went through")
	}
	if !bytes.Equal(storedLink(t, p.na, id).Pending, l.Pending) {
		t.Fatal("the stored end changed")
	}
	up.Store(true)
	if err := p.na.d.syncLinks(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ := p.xl.state(id)
	if storedLink(t, p.na, id).Pending != nil || !sameRecord(st.End, req.End.End) {
		t.Fatalf("the end was not resent unchanged: %+v", st)
	}
	l2 := waitLinkState(t, p.nb, id, store.LinkEnded)
	if l2.EndReason != endPeer || len(p.nb.warnings(warnLinkEnded)) != 1 {
		t.Fatalf("the other side: %+v", l2)
	}
}

func TestPeerEnd(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()

	id := p.active(false, false)
	p.nb.d.linkMu.Lock()
	p.nb.d.endLink(ctx, storedLink(t, p.nb, id), endMisbehaved, "test")
	p.nb.d.linkMu.Unlock()
	l := waitLinkState(t, p.na, id, store.LinkEnded)
	eventually(t, "the keys dropped", func() bool { return !hasLinkKeys(p.na, id) }) // after the end is stored
	ws := p.na.warnings(warnLinkEnded)
	if l.EndReason != endPeerMisbehaved || len(ws) != 1 ||
		ws[0].Detail != `link "to beta": the other side ended it, reporting that this side broke the link's rules` {
		t.Fatalf("misbehaved end: %+v %+v", l, ws)
	}

	for _, c := range []struct {
		name  string
		edit  func(id string)
		text  string
		label string
	}{
		{"by the relay", func(id string) { p.xl.endByRelay(id, api.EndRelay) }, "the relay ended the link", "relay"},
		{"a forged end", func(id string) {
			lid, _ := xlink.ParseID(id)
			rec, _ := xlink.SignEnd(newSigner(t), xlink.End{Link: lid, Role: xlink.RoleRedeemer, Reason: xlink.ReasonRevoked, Time: time.Now().UTC().Truncate(time.Second)})
			p.xl.edit(id, func(l *fakeLink) { l.st.End, l.st.State, l.st.EndReason = &rec, api.LinkEnded, xlink.ReasonRevoked })
		}, "the relay ended the link", "forged"},
		{"missing", func(id string) {
			p.xl.mu.Lock()
			delete(p.xl.links, id)
			p.xl.mu.Unlock()
		}, "the relay no longer has this link", "missing"},
	} {
		inv, err := p.na.d.inviteLink(ctx, LinkInviteReq{Session: p.sa.ID, Dir: sessDir(p.na, p.sa.ID), Label: c.label})
		if err != nil {
			t.Fatal(err)
		}
		p.redeem(inv.Invite, "from "+c.label, false, false)
		waitLinkState(t, p.na, inv.ID, store.LinkRedeemed)
		fp := storedLink(t, p.nb, inv.ID).Fingerprint
		if _, err := p.na.d.acceptLink(ctx, inv.ID, LinkAcceptReq{Fingerprint: fp}); err != nil {
			t.Fatal(err)
		}
		c.edit(inv.ID)
		if err := p.na.d.syncLinks(ctx); err != nil {
			t.Fatal(err)
		}
		l := storedLink(t, p.na, inv.ID)
		var got string
		for _, w := range p.na.warnings(warnLinkEndedRelay) {
			if w.Subject == inv.ID {
				got = w.Detail
			}
		}
		if l.State != store.LinkEnded || hasLinkKeys(p.na, inv.ID) || got != `link "`+c.label+`": `+c.text {
			t.Fatalf("%s: %+v, warning %q", c.name, l, got)
		}
	}
}

// sessDir is the stored directory of session id, as a terminal shows it.
func sessDir(n *node, id string) string {
	s, _, _ := n.d.store.Session(id)
	return s.Dir
}

func xlinksOf(t *testing.T, n *node) []store.Link {
	t.Helper()
	ls, err := n.d.store.XLinks()
	if err != nil {
		t.Fatal(err)
	}
	return ls
}

// A change refused because the other side ended the link shows the other
// side's end.
func TestRefusedChangeShowsPeerEnd(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	peerEnds := func(id string) {
		sb, ok := p.nb.d.linkSigner(id)
		if !ok {
			t.Fatal("no redeemer signer")
		}
		lid, _ := xlink.ParseID(id)
		rec, err := xlink.SignEnd(sb, xlink.End{Link: lid, Role: xlink.RoleRedeemer, Reason: xlink.ReasonRevoked, Time: time.Now().UTC().Truncate(time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		p.xl.edit(id, func(l *fakeLink) { l.st.End, l.st.State, l.st.EndReason = &rec, api.LinkEnded, xlink.ReasonRevoked })
	}
	check := func(id string) {
		t.Helper()
		l := storedLink(t, p.na, id)
		if l.State != store.LinkEnded || l.EndReason != endPeer {
			t.Fatalf("end reason %q", l.EndReason)
		}
		for _, w := range p.na.warnings(warnLinkEndedRelay) {
			if w.Subject == id {
				t.Fatalf("relay-driven warning %q", w.Detail)
			}
		}
	}
	announced := p.active(false, false)
	peerEnds(announced)
	if _, err := p.na.d.scopeLink(ctx, announced, LinkScope{Files: true}); err != nil {
		t.Fatal(err)
	}
	check(announced)

	inv := p.invite("second")
	p.redeem(inv.Invite, "from second", false, false)
	accepted := waitLinkState(t, p.na, inv.ID, store.LinkRedeemed).ID
	peerEnds(accepted)
	fp := storedLink(t, p.nb, accepted).Fingerprint
	if _, err := p.na.d.acceptLink(ctx, accepted, LinkAcceptReq{Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	check(accepted)
}

func TestLinkExpires(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	shown := p.invite("shown expired")
	gone := p.invite("gone")
	p.xl.edit(shown.ID, func(l *fakeLink) { l.st.State, l.st.EndReason = api.LinkEnded, api.EndExpired })
	p.xl.mu.Lock()
	delete(p.xl.links, gone.ID)
	p.xl.mu.Unlock()
	clock.add(7*24*time.Hour + time.Minute)
	if err := p.na.d.syncLinks(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{shown.ID, gone.ID} {
		info := p.na.d.linkInfo(storedLink(t, p.na, id))
		if info.State != store.LinkEnded || info.Ended != "the invite expired before it was accepted" {
			t.Fatalf("expired invite: %+v", info)
		}
	}

	// The signed expires_at holds even while the relay still lists the
	// link as open.
	listed := p.invite("still listed")
	p.redeem(listed.Invite, "from listed", false, false)
	waitLinkState(t, p.na, listed.ID, store.LinkRedeemed)
	late := p.invite("redeemed late")
	clock.add(7*24*time.Hour + time.Minute)
	if _, err := p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: late.Invite, Label: "late"}); userText(err) != textInviteExpired {
		t.Fatalf("redeem past expires_at: %v", err)
	}
	if _, ok, _ := p.nb.d.store.Link(late.ID); ok {
		t.Fatal("an expired invite was stored")
	}
	fp := storedLink(t, p.nb, listed.ID).Fingerprint
	if _, err := p.na.d.acceptLink(ctx, listed.ID, LinkAcceptReq{Fingerprint: fp}); userText(err) != `link "still listed": the invite expired before it was accepted` {
		t.Fatalf("accept past expires_at: %v", err)
	}
	if p.xl.postCount(api.LinkStepAccept) != 0 {
		t.Fatal("an acceptance was posted past expires_at")
	}
	for _, n := range []*node{p.na, p.nb} {
		if err := n.d.syncLinks(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// The relay still listed them, so the expiry is posted; the redeemer
	// sees the inviter's end.
	for _, c := range []struct {
		n      *node
		id     string
		reason string
	}{{p.na, listed.ID, endExpiredHere}, {p.nb, listed.ID, endPeer}, {p.na, late.ID, endExpiredHere}} {
		if l := storedLink(t, c.n, c.id); l.State != store.LinkEnded || l.EndReason != c.reason || l.Pending != nil || hasLinkKeys(c.n, c.id) {
			t.Fatalf("past expires_at: %+v", l)
		}
	}
}

func TestScopeWhilePending(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	id := p.active(false, false)
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepAnnounce {
			return &linkAnswer{down: true}
		}
		return nil
	})
	if _, err := p.na.d.scopeLink(ctx, id, LinkScope{Files: true}); err != nil {
		t.Fatal(err)
	}
	pending := storedLink(t, p.na, id).Pending
	posts := p.xl.postCount(api.LinkStepAnnounce)
	_, err := p.na.d.scopeLink(ctx, id, LinkScope{Files: false})
	if userText(err) != `link "to beta": an earlier change has not reached the relay yet; try again once it has` {
		t.Fatalf("a second change: %v", err)
	}
	if !bytes.Equal(storedLink(t, p.na, id).Pending, pending) || p.xl.postCount(api.LinkStepAnnounce) != posts {
		t.Fatal("a second announcement was signed")
	}
	p.xl.setHook(nil)
	if err := p.na.d.syncLinks(ctx); err != nil {
		t.Fatal(err)
	}
	if l := storedLink(t, p.na, id); l.Pending != nil || l.OwnSeq != 1 {
		t.Fatalf("after the resend: %+v", l)
	}
	if l := waitLinkFiles(t, p.nb, id); !l.PeerFiles || l.PeerSeq != 1 {
		t.Fatalf("the other side: %+v", l)
	}
}

func waitLinkFiles(t *testing.T, n *node, id string) store.Link {
	t.Helper()
	var l store.Link
	eventually(t, "the peer's files scope", func() bool {
		l, _, _ = n.d.store.Link(id)
		return l.PeerFiles
	})
	return l
}

func TestScopeLocalWake(t *testing.T) {
	p := newLinkPair(t, nil)
	id := p.active(false, false)
	info, err := p.na.d.scopeLink(context.Background(), id, LinkScope{Wake: true})
	if err != nil || !info.Wake || info.FilesIn {
		t.Fatalf("wake on: %+v %v", info, err)
	}
	if p.xl.postCount(api.LinkStepAnnounce) != 0 || storedLink(t, p.na, id).Pending != nil {
		t.Fatal("a wake change reached the relay")
	}
}

func TestLinkEventSyncsOne(t *testing.T) {
	p := newLinkPair(t, nil)
	one, two := p.invite("one"), p.invite("two")
	before1, before2 := p.xl.readCount(one.ID), p.xl.readCount(two.ID)
	p.a.relay.linkEvent(p.na.id, api.Event{Type: api.EventLink, LinkID: one.ID})
	eventually(t, "a sync of the one link", func() bool { return p.xl.readCount(one.ID) > before1 })
	if p.xl.readCount(two.ID) != before2 {
		t.Fatal("an event for one link synced another")
	}
}

// The terminal sends the session ID it showed, so a session that takes the
// name while the prompts wait is not linked.
func TestLinkSessionReplaced(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	dir := mkdir(t, "proj")
	shown := p.na.register(dir)
	if err := p.na.d.store.EndSession(shown.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if next := p.na.register(dir); next.Name != shown.Name {
		t.Fatalf("the next session is named %q", next.Name)
	}
	_, err := p.na.d.inviteLink(ctx, LinkInviteReq{Session: shown.ID, Dir: sessDir(p.na, shown.ID), Label: "replaced"})
	if userText(err) != fmt.Sprintf("no live session %q on this device", shown.ID) {
		t.Fatalf("invite for a replaced session: %v", err)
	}
	inv := p.invite("to beta")
	bdir := mkdir(t, "bproj")
	bs := p.nb.register(bdir)
	if err := p.nb.d.store.EndSession(bs.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.nb.register(bdir)
	if _, err := p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: bs.ID, Dir: sessDir(p.nb, bs.ID), Invite: inv.Invite, Label: "replaced"}); userText(err) != fmt.Sprintf("no live session %q on this device", bs.ID) {
		t.Fatalf("redeem for a replaced session: %v", err)
	}
}

func TestAcceptRerunOtherScope(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	id := p.redeemed(false, false)
	p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
		if step == api.LinkStepAccept {
			return &linkAnswer{down: true}
		}
		return nil
	})
	fp := storedLink(t, p.nb, id).Fingerprint
	if _, err := p.na.d.acceptLink(ctx, id, LinkAcceptReq{Fingerprint: fp}); err == nil {
		t.Fatal("a lost acceptance reported success")
	}
	pending := storedLink(t, p.na, id).Pending
	for _, r := range []LinkAcceptReq{{Fingerprint: fp, Files: true}, {Fingerprint: fp, Wake: true}} {
		_, err := p.na.d.acceptLink(ctx, id, r)
		if userText(err) != `an acceptance of link "to beta" with another scope is still being sent; see falar link list` {
			t.Fatalf("rerun %+v: %v", r, err)
		}
	}
	if l := storedLink(t, p.na, id); !bytes.Equal(l.Pending, pending) || l.FilesIn || l.Wake {
		t.Fatalf("a refused rerun changed the link: %+v", l)
	}
	p.xl.setHook(nil)
	if info, err := p.na.d.acceptLink(ctx, id, LinkAcceptReq{Fingerprint: fp}); err != nil || info.State != store.LinkActive {
		t.Fatalf("the same acceptance again: %+v %v", info, err)
	}
}

// The relay activates the link before expires_at; the redeemer's state
// read fails past it, so nothing ends until a read succeeds.
func TestExpiryWaitsForStateRead(t *testing.T) {
	clock := &testClock{}
	p := newLinkPair(t, withClock(clock))
	ctx := context.Background()
	id := p.redeemed(false, false)
	p.b.relay.mu.Lock()
	p.b.relay.rawBody = map[string][]byte{api.LinkPath(id): []byte("{")}
	p.b.relay.mu.Unlock()
	fp := storedLink(t, p.nb, id).Fingerprint
	if _, err := p.na.d.acceptLink(ctx, id, LinkAcceptReq{Fingerprint: fp}); err != nil {
		t.Fatal(err)
	}
	waitLinkState(t, p.na, id, store.LinkActive)
	clock.add(7*24*time.Hour + time.Minute)
	if err := p.nb.d.syncLink(ctx, id); err == nil {
		t.Fatal("the broken read went through")
	}
	if l := storedLink(t, p.nb, id); l.State != store.LinkRedeemed {
		t.Fatalf("a failed read ended the link: %+v", l)
	}
	p.b.relay.mu.Lock()
	p.b.relay.rawBody = nil
	p.b.relay.mu.Unlock()
	if err := p.nb.d.syncLink(ctx, id); err != nil {
		t.Fatal(err)
	}
	if l := storedLink(t, p.nb, id); l.State != store.LinkActive {
		t.Fatalf("after a good read: %+v", l)
	}
}

// The relay takes a request, drops its answer and refuses the first
// resend past expires_at: no side ends the link alone.
func TestExpiryAfterLostAnswer(t *testing.T) {
	t.Run("acceptance", func(t *testing.T) {
		clock := &testClock{}
		p := newLinkPair(t, withClock(clock))
		ctx := context.Background()
		id := p.redeemed(false, false)
		var lost atomic.Bool
		lost.Store(true)
		p.xl.setHook(func(step string, dev devicekey.ID) *linkAnswer {
			switch {
			case step == api.LinkStepAccept && lost.Load():
				lost.Store(false)
				return &linkAnswer{lost: true}
			case step == api.LinkStepAccept:
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		})
		fp := storedLink(t, p.nb, id).Fingerprint
		if _, err := p.na.d.acceptLink(ctx, id, LinkAcceptReq{Fingerprint: fp}); err == nil {
			t.Fatal("a lost answer reported success")
		}
		clock.add(7*24*time.Hour + time.Minute)
		// A rerun past expires_at resends first; the refused resend ends
		// nothing.
		_, _ = p.na.d.acceptLink(ctx, id, LinkAcceptReq{Fingerprint: fp})
		if l := storedLink(t, p.na, id); l.State == store.LinkEnded {
			t.Fatalf("a rerun past expires_at ended the link: %+v", l)
		}
		if err := p.na.d.syncLinks(ctx); err != nil {
			t.Fatal(err)
		}
		if l := storedLink(t, p.na, id); l.State != store.LinkActive || l.Pending != nil {
			t.Fatalf("the acceptance the relay holds: %+v", l)
		}
		if st, _ := p.xl.state(id); st.State != api.LinkActive || st.End != nil {
			t.Fatalf("relay %+v", st)
		}
	})
	t.Run("redemption", func(t *testing.T) {
		clock := &testClock{}
		p := newLinkPair(t, withClock(clock))
		ctx := context.Background()
		inv := p.invite("to beta")
		var lost atomic.Bool
		lost.Store(true)
		p.xl.setHook(func(step string, _ devicekey.ID) *linkAnswer {
			switch {
			case step == api.LinkStepRedeem && lost.Load():
				lost.Store(false)
				return &linkAnswer{lost: true}
			case step == api.LinkStepRedeem:
				return &linkAnswer{code: api.CodeUnavailable}
			}
			return nil
		})
		if _, err := p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: p.sb.ID, Dir: sessDir(p.nb, p.sb.ID), Invite: inv.Invite, Label: "to alpha"}); err == nil {
			t.Fatal("a lost answer reported success")
		}
		// The inviter pins before the clock moves, and holding its link
		// lock keeps a sync it runs on an event from expiring the link
		// before the redeemer posts the end.
		waitLinkState(t, p.na, inv.ID, store.LinkRedeemed)
		func() {
			p.na.d.linkMu.Lock()
			defer p.na.d.linkMu.Unlock()
			clock.add(7*24*time.Hour + time.Minute)
			if err := p.nb.d.syncLinks(ctx); err != nil {
				t.Fatal(err)
			}
			if l := storedLink(t, p.nb, inv.ID); l.State != store.LinkRedeemed || l.Pending != nil {
				t.Fatalf("the redemption the relay holds: %+v", l)
			}
			// Settled and still not accepted: the expiry is posted, and the
			// inviter sees the other side's end.
			if err := p.nb.d.syncLinks(ctx); err != nil {
				t.Fatal(err)
			}
			if l := storedLink(t, p.nb, inv.ID); l.State != store.LinkEnded || l.EndReason != endExpiredHere || l.Pending != nil {
				t.Fatalf("redeemer past expires_at: %+v", l)
			}
			if st, _ := p.xl.state(inv.ID); st.State != api.LinkEnded || st.End == nil {
				t.Fatalf("relay %+v", st)
			}
		}()
		if err := p.na.d.syncLinks(ctx); err != nil {
			t.Fatal(err)
		}
		if l := storedLink(t, p.na, inv.ID); l.State != store.LinkEnded || l.EndReason != endPeer {
			t.Fatalf("inviter: %+v", l)
		}
	})
}

func TestLinkEndDropsUnread(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		end    func(p *linkPair, id string)
		unread int
	}{
		{"revoke", func(p *linkPair, id string) {
			if _, err := p.nb.d.revokeLink(ctx, id); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"misbehaved", func(p *linkPair, id string) {
			p.nb.d.linkMu.Lock()
			p.nb.d.misbehaved(ctx, storedLink(t, p.nb, id), warnLinkMisbehaved, "test")
			p.nb.d.linkMu.Unlock()
		}, 0},
		{"the peer's end", func(p *linkPair, id string) {
			if _, err := p.na.d.revokeLink(ctx, id); err != nil {
				t.Fatal(err)
			}
			waitLinkState(t, p.nb, id, store.LinkEnded)
		}, 0},
		{"the relay's end", func(p *linkPair, id string) {
			p.xl.endByRelay(id, api.EndRelay)
			if err := p.nb.d.syncLinks(ctx); err != nil {
				t.Fatal(err)
			}
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newLinkPair(t, nil)
			id := p.active(false, false)
			for _, text := range []string{"one", "two"} {
				if _, err := p.send(p.na, p.sa, id, text); err != nil {
					t.Fatal(err)
				}
			}
			eventually(t, "both messages", func() bool { return p.nb.unread(p.sb.ID) == 2 })
			if info := p.nb.d.linkInfo(storedLink(t, p.nb, id)); info.Unread != 2 {
				t.Fatalf("unread in the link entry: %d", info.Unread)
			}
			c.end(p, id)
			if l := storedLink(t, p.nb, id); l.State != store.LinkEnded {
				t.Fatalf("not ended: %+v", l)
			}
			if n := p.nb.unread(p.sb.ID); n != c.unread {
				t.Fatalf("unread %d, want %d", n, c.unread)
			}
		})
	}
}

func TestLinkDirectoryShown(t *testing.T) {
	p := newLinkPair(t, nil)
	ctx := context.Background()
	_, err := p.na.d.inviteLink(ctx, LinkInviteReq{Session: p.sa.ID, Dir: "/w/elsewhere", Label: "moved"})
	want := fmt.Sprintf("the directory of session %s changed since it was shown; run the command again", p.sa.Name)
	if userText(err) != want {
		t.Fatalf("invite with another directory: %v", err)
	}
	// Shown while the directory was unknown, learned since.
	if _, err := p.na.d.inviteLink(ctx, LinkInviteReq{Session: p.sa.ID, Label: "unknown"}); userText(err) != want {
		t.Fatalf("invite shown without a directory: %v", err)
	}
	inv := p.invite("to beta")
	_, err = p.nb.d.redeemLink(ctx, LinkRedeemReq{Session: p.sb.ID, Dir: "/w/elsewhere", Invite: inv.Invite, Label: "moved"})
	if userText(err) != fmt.Sprintf("the directory of session %s changed since it was shown; run the command again", p.sb.Name) {
		t.Fatalf("redeem with another directory: %v", err)
	}
	if _, ok, _ := p.nb.d.store.Link(inv.ID); ok {
		t.Fatal("a refused redeem stored a link")
	}
}
