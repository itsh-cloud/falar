package daemon

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
	"falar.dev/falar/protocol/filecrypt"
	"falar.dev/falar/protocol/project"
	"falar.dev/falar/protocol/xlink"
)

// forge has the relay deliver m to the machine to, signed by the one from
// signs with. Its key may be another one than to has.
func (pn *projNet) forge(from, to *node, kind string, m project.Message, key ...devicekey.EncPublic) {
	pn.t.Helper()
	if m.View == nil {
		m.View = make([]byte, 32)
	}
	enc := append(key, pn.keyOf(to))[0]
	e, err := project.Seal(pn.signer(from), enc, project.Header{ID: mustID(pn.t), Project: pn.stored(from).PID(), Kind: kind, To: pn.self(to),
		Counter: 1000, SentAt: to.d.nowSecond()}, m)
	if err != nil {
		pn.t.Fatal(err)
	}
	if kind == project.KindText {
		pn.ps.set(func() {
			if pn.ps.forged == nil {
				pn.ps.forged = map[project.MemberID]bool{}
			}
			pn.ps.forged[pn.self(from)] = true
		})
	}
	pn.relayOf(to).projectQueue(to.id, pn.id, e)
}

func (pn *projNet) relayOf(n *node) *fakeRelay {
	if slices.Contains(pn.a.nodes, n) {
		return pn.a.relay
	}
	return pn.b.relay
}

// textTo is a text to the session s of n.
func (pn *projNet) textTo(n *node, s LocalSession, text string, files ...filecrypt.Ref) project.Message {
	pn.t.Helper()
	var sid, name string
	eventually(pn.t, s.Name+" to be in the project", func() bool {
		ss, err := n.d.store.ProjectSessions(pn.id)
		if err != nil {
			pn.t.Fatal(err)
		}
		for _, ps := range ss {
			if ps.Session == s.ID {
				sid, name = ps.SID, ps.Name
			}
		}
		return sid != ""
	})
	return project.Message{From: project.Session{ID: mustID(pn.t), Name: "x"}, Text: text, Files: files,
		To: project.Address{How: project.HowSession, Sessions: []string{sid}, Name: name}}
}

// blob stores a file for n at the relay.
func (pn *projNet) blob(n *node) filecrypt.Ref {
	pn.t.Helper()
	ct, ref, err := filecrypt.Encrypt(strings.NewReader("the content"), "a.txt")
	if err != nil {
		pn.t.Fatal(err)
	}
	ref.BlobID = randomHex(16)
	pn.ps.set(func() { pn.ps.blobs[ref.BlobID] = fakeBlob{pn.id, pn.self(n), ct} })
	return ref
}

func (pn *projNet) noBlobs() bool {
	n := -1
	pn.ps.set(func() { n = len(pn.ps.blobs) })
	return n == 0
}

// redeemed sets a project up until beta has redeemed the invite, and alpha
// knows it.
func redeemed(t *testing.T) (pn *projNet, secret project.Secret, print string) {
	pn = newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b"})
	if err != nil {
		t.Fatal(err)
	}
	pn.id = inv.ID
	parsed, err := project.ParseInvite(inv.Invite)
	if err != nil {
		t.Fatal(err)
	}
	info, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: pn.place(nb), Invite: inv.Invite, Label: "to a"})
	if err != nil {
		t.Fatal(err)
	}
	pn.state(na, store.ProjectRedeemed)
	return pn, parsed.Secret, info.Fingerprint
}

// TestInviterForgetsWhatItNeedsNoMore: before the person typed the fingerprint
// there is only a hash of it, and after the acceptance no invite secret.
func TestInviterForgetsWhatItNeedsNoMore(t *testing.T) {
	pn, _, print := redeemed(t)
	na := pn.a.nodes[0]
	if got := pn.stored(na).Fingerprint; !xlink.IsFingerprintHash(got) || got == print {
		t.Fatalf("the inviter keeps %q", got)
	}
	if sl, ok := na.storedProjectKeys().Get(pn.id); !ok || sl.Secret == nil {
		t.Fatal("no secret to check a second redemption with")
	}
	if _, err := na.d.acceptProject(bg, pn.id, ProjectAcceptReq{Fingerprint: print}); err != nil {
		t.Fatal(err)
	}
	pn.state(na, store.ProjectActive)
	if sl, ok := na.storedProjectKeys().Get(pn.id); !ok || sl.Secret != nil {
		t.Fatalf("keys %v, secret %v", ok, sl.Secret != nil)
	}
}

func (pn *projNet) serveRedeem(sealed []byte) {
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			if dev == pn.a.nodes[0].id && len(st.Redeem) > 0 {
				st.Redeem = sealed
			}
		}
	})
}

func TestSecondProjectRedemptionEnds(t *testing.T) {
	pn, secret, _ := redeemed(t)
	na := pn.a.nodes[0]
	enc, err := devicekey.GenerateEncKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := project.SealRedeem(secret, newSigner(t), project.Redeem{Project: pn.stored(na).PID(), EncHash: enc.Public().Hash(), CreatedAt: na.d.nowSecond()})
	if err != nil {
		t.Fatal(err)
	}
	pn.serveRedeem(sealed)
	na.d.projSyncs.add(pn.id)
	if p := pn.state(na, store.ProjectEnded); p.EndReason != endSecondRedemption || len(na.warnings(warnProjectSecondRedemption)) != 1 {
		t.Fatalf("%+v", p)
	}
}

// TestUnopenableProjectRedemption: the relay cannot end a project with a
// redemption that does not open once one was pinned.
func TestUnopenableProjectRedemption(t *testing.T) {
	t.Run("before pinning", func(t *testing.T) {
		pn := newProjNet(t, nil, []string{"alpha"}, []string{"beta"})
		na, nb := pn.a.nodes[0], pn.b.nodes[0]
		inv, err := na.d.inviteProject(bg, ProjectInviteReq{Place: pn.place(na), Label: "to b"})
		if err != nil {
			t.Fatal(err)
		}
		pn.id = inv.ID
		pn.serveRedeem(make([]byte, 200))
		if _, err := nb.d.redeemProject(bg, ProjectRedeemReq{Place: pn.place(nb), Invite: inv.Invite, Label: "to a"}); err != nil {
			t.Fatal(err)
		}
		if p := pn.state(na, store.ProjectEnded); p.EndReason != endBadRedemption {
			t.Fatalf("%+v", p)
		}
	})
	t.Run("after pinning", func(t *testing.T) {
		pn, _, print := redeemed(t)
		na := pn.a.nodes[0]
		pn.serveRedeem(make([]byte, 200))
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
		if p := pn.stored(na); p.State != store.ProjectRedeemed || len(na.warnings(warnProjectBadRedemption)) != 1 {
			t.Fatalf("%+v", p)
		}
		if _, err := na.d.acceptProject(bg, pn.id, ProjectAcceptReq{Fingerprint: print}); err != nil {
			t.Fatal(err)
		}
		pn.state(na, store.ProjectActive)
	})
}

// TestProjectFilesRefusedAnyway: files that a machine sends although this one
// takes none are refused, and their blobs deleted unread.
func TestProjectFilesRefusedAnyway(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	s := pn.session(na, "from")
	if _, err := na.d.scopeProject(bg, pn.id, ProjectScope{Wake: true}); err != nil {
		t.Fatal(err)
	}
	pn.forge(nb, na, project.KindText, pn.textTo(na, s, "with a file", pn.blob(na)))
	if m := pn.gets(na, s, "with a file"); len(m.Files) != 1 || m.Files[0].Error != store.FilesRefused {
		t.Fatalf("%+v", m)
	}
	eventually(t, "the blob to go", pn.noBlobs)
}

// TestProjectScopeNarrowedInFlight: files are turned off after one arrived and
// before its download, which waits for disk space here.
func TestProjectScopeNarrowedInFlight(t *testing.T) {
	var full atomic.Bool
	full.Store(true)
	pn := projectOf(t, func(c *config) {
		c.freeSpace = func(string) (uint64, error) {
			if full.Load() {
				return 0, nil
			}
			return 1 << 40, nil
		}
	}, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	s := pn.session(na, "from")
	pn.forge(nb, na, project.KindText, pn.textTo(na, s, "with a file", pn.blob(na)))
	eventually(t, "the file to wait", func() bool {
		fs, err := na.d.store.PendingFiles(time.Now().Add(time.Hour))
		return err == nil && len(fs) == 1
	})
	if _, err := na.d.scopeProject(bg, pn.id, ProjectScope{Wake: true}); err != nil {
		t.Fatal(err)
	}
	full.Store(false)
	wakeUp(na.d.files.fetchWake)
	if m := pn.gets(na, s, "with a file"); len(m.Files) != 1 || m.Files[0].Error != store.FilesRefused {
		t.Fatalf("%+v", m)
	}
	eventually(t, "the blob to go", pn.noBlobs)
}

// TestEvidenceBlocksMachine: what only a machine with a stolen key or restored
// data signs blocks it, and not the others.
func TestEvidenceBlocksMachine(t *testing.T) {
	for kind, forge := range map[string]func(pn *projNet, na, nd *node, s LocalSession){
		warnProjectUnknownKey: func(pn *projNet, na, nd *node, s LocalSession) {
			enc, err := devicekey.GenerateEncKey()
			if err != nil {
				pn.t.Fatal(err)
			}
			pn.forge(nd, na, project.KindText, pn.textTo(na, s, "hello"), enc.Public())
		},
		warnProjectAckConflict: func(pn *projNet, na, nd *node, _ LocalSession) {
			pn.forge(nd, na, project.KindControl, project.Message{Acks: []project.Ack{{Ack: xlink.Ack{ID: mustID(pn.t), SentAt: na.d.nowSecond(), Kind: envelope.AckDelivered}}}})
		},
	} {
		t.Run(kind, func(t *testing.T) {
			pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta"})
			na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
			forge(pn, na, nd, pn.session(na, "from"))
			eventually(t, "delta to be blocked", func() bool { return !pn.statements(na).accepts(0, pn.self(nd)) })
			if !pn.statements(na).accepts(0, pn.self(nb)) || len(na.warnings(kind)) != 1 || pn.stored(na).State != store.ProjectActive {
				t.Fatalf("%+v", na.warnings(kind))
			}
		})
	}
}

func TestSessionListAsMessageIsDropped(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	pn.session(nb, "to")
	pn.sees(na, "to")
	pn.forge(nb, na, project.KindSessions, project.Message{Sessions: []project.SessionInfo{{ID: mustID(t), Name: "forged", Status: api.StatusIdle, Since: na.d.nowSecond()}}})
	eventually(t, "the warning", func() bool { return len(na.warnings(warnProjectBadEnvelope)) == 1 })
	pn.sees(na, "to")
	if !pn.statements(na).accepts(0, pn.self(nb)) {
		t.Fatal("beta is blocked")
	}
}

// TestWaitStartsNoLaterThanOwn: a member keeps its own start when the one that
// added it became known here later.
func TestWaitStartsNoLaterThanOwn(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na := pn.a.nodes[0]
	first := newSigner(t)
	id1 := pn.addKey(pn.signer(na), first)
	id2 := pn.addKey(first, newSigner(t))
	if err := na.d.syncProject(bg, pn.id); err != nil {
		t.Fatal(err)
	}
	early := time.Unix(1000, 0)
	known := map[project.MemberID]time.Time{id1: early.Add(time.Minute), id2: early}
	starts := waitStarts(pn.statements(na).recs[0], []project.MemberID{id1, id2}, func(id project.MemberID) (time.Time, bool) { return known[id], id == pn.self(na) })
	if !starts[id1].Equal(known[id1]) || !starts[id2].Equal(early) {
		t.Fatalf("%v", starts)
	}
}

// TestMembersTheRelayMakesUp: only who a statement added gets a row.
func TestMembersTheRelayMakesUp(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na := pn.a.nodes[0]
	before := pn.members(na)
	var served atomic.Int32
	pn.ps.set(func() {
		pn.ps.tweak = func(dev devicekey.ID, st *api.ProjectState) {
			for i := range st.Sides {
				for range 3 {
					s := newSigner(t)
					st.Sides[i].Members = append(st.Sides[i].Members, api.ProjectMember{ID: project.MemberIDOf(s.PublicKey()), Device: s.ID(), Online: true})
				}
			}
			served.Add(1)
		}
	})
	for range 3 {
		if err := na.d.syncProject(bg, pn.id); err != nil {
			t.Fatal(err)
		}
	}
	if after := pn.members(na); len(after) != len(before) || served.Load() < 3 {
		t.Fatalf("%d members after %d reads, were %d", len(after), served.Load(), len(before))
	}
}

// TestWarningNamesUnprovenMachineByID: the name the relay gives a machine
// without a proof is not one to remove it by.
func TestWarningNamesUnprovenMachineByID(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	id := pn.addKey(pn.signer(na), newSigner(t))
	pn.tweakOwn(id, func(m *api.ProjectMember) { m.Device = na.id })
	for _, n := range []*node{na, nb} {
		n.d.projSyncs.add(pn.id)
		eventually(t, n.name+" to know it", func() bool { return pn.statements(n).sets[0].Live[id] != nil })
	}
	nb.d.projMu.Lock()
	nb.d.blockForRules(pn.stored(nb), id)
	nb.d.projMu.Unlock()
	eventually(t, "the warning", func() bool { return len(na.warnings(warnProjectBlocked)) == 1 })
	want := "Remove it with falar project remove " + id.String() + " --project " + pn.id + ","
	if d := na.warnings(warnProjectBlocked)[0].Detail; !strings.Contains(d, want) || !strings.Contains(d, "machine "+id.String()) || strings.Contains(d, "alpha") {
		t.Fatal(d)
	}
}
