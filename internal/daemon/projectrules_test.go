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

// TestGoneMachineLeavesNothingUnread: what a machine sent before it was blocked
// or removed is neither read nor downloaded any more; another's is.
func TestGoneMachineLeavesNothingUnread(t *testing.T) {
	for name, gone := range map[string]func(pn *projNet, na *node){
		"blocked": func(pn *projNet, na *node) {
			na.d.projMu.Lock()
			defer na.d.projMu.Unlock()
			na.d.blockForRules(pn.stored(na), pn.self(pn.b.nodes[1]))
		},
		"removed": func(pn *projNet, _ *node) {
			if _, err := pn.b.nodes[0].d.removeFromProject(bg, "to a", ProjectRemoveReq{Machine: "delta"}); err != nil {
				pn.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			pn := projectOf(t, func(c *config) { c.freeSpace = func(string) (uint64, error) { return 0, nil } }, []string{"alpha"}, []string{"beta", "delta"})
			na, nb, nd := pn.a.nodes[0], pn.b.nodes[0], pn.b.nodes[1]
			s, beta := pn.session(na, "from"), pn.self(nb)
			for _, n := range []*node{nb, nd} {
				pn.sees(n, "from")
				pn.send(n, pn.session(n, n.name), "from", "from "+n.name)
				pn.forge(n, na, project.KindText, pn.textTo(na, s, "with a file", pn.blob(na)))
			}
			var files []store.PendingFile
			pending := func() int {
				var err error
				if files, err = na.d.store.PendingFiles(time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				return len(files)
			}
			eventually(t, "both texts and files", func() bool { return pn.unread(na, s) == 2 && pending() == 2 })
			old := files[slices.IndexFunc(files, func(f store.PendingFile) bool { return f.Member != beta })]
			gone(pn, na)
			eventually(t, "delta's to go", func() bool { return pn.unread(na, s) == 1 && pending() == 1 })
			if files[0].Member != beta {
				t.Fatal("beta's file went")
			}
			if ms := pn.read(na, s.ID); len(ms) != 1 || ms[0].Text != "from beta" {
				t.Fatalf("%+v", ms)
			}
			var gets int
			pn.failing(na, stepBlob, linkAnswer{code: api.CodeInternal}, func() bool { gets++; return true })
			na.d.fetchFile(bg, old) // on its way when its sender went
			pn.ps.set(func() {
				if gets != 0 {
					t.Fatal("a file of a machine that is gone is downloaded")
				}
			})
		})
	}
}

// TestFullProjectRefusesTexts: past the cap a text is refused with one warning a
// day, its sender never sees it delivered, and own messages still come.
func TestFullProjectRefusesTexts(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha", "gamma"}, []string{"beta"})
	na, ng, nb := pn.a.nodes[0], pn.a.nodes[1], pn.b.nodes[0]
	s, own, to := pn.session(na, "from"), ng.register(t.TempDir()), pn.session(nb, "to")
	pn.sees(nb, "from")
	dbExec(t, na, `PRAGMA busy_timeout = 5000; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
		INSERT INTO inbox (id, to_session, from_session, from_device, sent_at, received_at, text, project_id, project_member, to_name)
		SELECT 'flood' || i, '', '', '', unixepoch(), unixepoch(), 'x', (SELECT id FROM projects), '`+pn.self(nb).String()+`', 'gone' FROM n`)
	taken := func(res SendRes) {
		t.Helper()
		eventually(t, "the envelope to be taken in", func() bool {
			var n int
			dbQuery(t, na, "SELECT count(*) FROM project_accepted WHERE lane = 'text'", &n)
			return n == len(pn.sentBy(nb, to))
		})
		if m := pn.record(nb, to, res.ID); m.Delivered != 0 || m.Status == string(store.SignedDelivered) {
			t.Fatalf("a refused text is reported as %+v", m)
		}
	}
	warned := func(want int) {
		t.Helper()
		if ws := na.warnings(warnProjectFull); len(ws) != 1 || ws[0].Count != want {
			t.Fatalf("warnings %+v, want one counted %d times", ws, want)
		}
	}
	taken(pn.send(nb, to, "from", "one"))
	taken(pn.send(nb, to, "from", "two"))
	warned(1)
	na.d.projMu.Lock()
	na.d.projFull[pn.id] = na.d.projFull[pn.id].Add(-projectFullEvery)
	na.d.projMu.Unlock()
	taken(pn.send(nb, to, "from", "three"))
	warned(2)
	if _, err := ng.d.send(bg, SendReq{FromSession: own.ID, To: s.ID, Text: "own"}); err != nil {
		t.Fatal(err)
	}
	pn.gets(na, s, "own")
	na.d.projMu.Lock()
	for range 2 {
		na.d.warnFull(pn.stored(na), true)
	}
	na.d.projMu.Unlock()
	if warned(3); !strings.Contains(na.warnings(warnProjectFull)[0].Detail, "were deleted") {
		t.Fatalf("%+v", na.warnings(warnProjectFull))
	}
	// Nothing went back for the refused ones, also not later.
	dbExec(t, na, "PRAGMA busy_timeout = 5000; DELETE FROM inbox")
	last := pn.send(nb, to, "from", "four")
	pn.gets(na, s, "four")
	eventually(t, "the last one to be read", func() bool { return pn.record(nb, to, last.ID).Read == 1 })
	delivered := 0
	for _, m := range pn.sentBy(nb, to) {
		delivered += m.Delivered
	}
	if delivered != 1 {
		t.Fatalf("%d of 4 are reported as delivered", delivered)
	}
}

const (
	stepBlob     = "GET GET " + api.PathProjects + "/{id}/blobs/{blob}"
	stepBlobDrop = "DELETE DELETE " + api.PathProjects + "/{id}/blobs/{blob}"
)

// TestBlobRequestsHeedTheRelay: after a rate_limited no download and no delete
// of a project's files goes out for as long as the relay said, and the rest
// follow then.
func TestBlobRequestsHeedTheRelay(t *testing.T) {
	for name, c := range map[string]struct {
		step  string
		files bool
	}{"deletes": {stepBlobDrop, false}, "downloads": {stepBlob, true}} {
		t.Run(name, func(t *testing.T) {
			pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
			na, nb := pn.a.nodes[0], pn.b.nodes[0]
			s := pn.session(na, "from")
			if _, err := na.d.scopeProject(bg, pn.id, ProjectScope{Files: c.files, Wake: true}); err != nil {
				t.Fatal(err)
			}
			const wait = 2 * time.Second
			var asked []time.Time // under the lock of the hook's counter
			pn.ps.set(func() {
				pn.ps.hook = func(step string, dev devicekey.ID) (ans *linkAnswer) {
					if dev != na.id || step != stepBlob && step != stepBlobDrop {
						return nil
					}
					pn.ps.set(func() {
						if asked = append(asked, time.Now()); len(asked) == 1 {
							ans = &linkAnswer{code: api.CodeRateLimited, retryAfter: int(wait / time.Second)}
						}
					})
					return ans
				}
			})
			var refs []filecrypt.Ref
			for range envelope.MaxFiles {
				refs = append(refs, pn.blob(na))
			}
			pn.forge(nb, na, project.KindText, pn.textTo(na, s, "with files", refs...))
			// The refused download itself waits out its own backoff on top.
			eventually(t, "the files to go", func() (gone bool) {
				pn.ps.set(func() { gone = len(pn.ps.blobs) == 0 || c.files && len(pn.ps.blobs) == 1 })
				return gone
			})
			pn.ps.set(func() {
				if len(asked) < envelope.MaxFiles {
					t.Fatalf("%d requests", len(asked))
				}
				if gap := asked[1].Sub(asked[0]); gap < wait-50*time.Millisecond {
					t.Fatalf("the next request came %v after the refusal", gap)
				}
			})
		})
	}
}

// TestListEventsOfStrangers: an event about the list of a machine or a project
// the relay made up costs no request.
func TestListEventsOfStrangers(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta"})
	na, nb := pn.a.nodes[0], pn.b.nodes[0]
	eventually(t, "quiet", func() bool { return pn.quietFor(500 * time.Millisecond) })
	reads := func() (n int) { pn.ps.set(func() { n = pn.ps.posts[stepList] }); return n }
	before := reads()
	known, made := pn.self(nb), project.MemberIDOf(newSigner(t).PublicKey())
	pid, err := project.NewID()
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []api.Event{{ProjectID: pn.id, Member: made}, {ProjectID: pid.String(), Member: known}, {ProjectID: pn.id, Member: pn.self(na)}, {ProjectID: pn.id, Member: known}} {
		ev.Type = api.EventProjectSessions
		na.d.handleEvent(bg, nil, ev)
	}
	eventually(t, "beta's list to be read", func() bool { return reads() > before })
	eventually(t, "quiet", func() bool { return pn.quietFor(500 * time.Millisecond) })
	if n := reads() - before; n != 1 {
		t.Fatalf("%d lists read, want beta's alone", n)
	}
}

// TestNoFileOfWhoWentDuringDownload: a sender blocked, files turned off, a
// message deleted or a project ended while a file is downloaded or written
// leaves nothing in the inbox.
func TestNoFileOfWhoWentDuringDownload(t *testing.T) {
	for what, change := range map[string]func(pn *projNet, na *node){
		"blocked": func(pn *projNet, na *node) {
			na.d.projMu.Lock()
			defer na.d.projMu.Unlock()
			na.d.blockForRules(pn.stored(na), pn.self(pn.b.nodes[1]))
		},
		"files off": func(pn *projNet, na *node) {
			if _, err := na.d.storeProjectScope(pn.id, ProjectScope{Wake: true}); err != nil {
				pn.t.Error(err)
			}
		},
		"message deleted": func(_ *projNet, na *node) {
			dbExec(t, na, "PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON; DELETE FROM inbox")
		},
		"ended": func(pn *projNet, na *node) {
			na.d.projMu.Lock()
			defer na.d.projMu.Unlock()
			na.d.endProject(pn.stored(na), endRevoked, "test")
		},
	} {
		for _, when := range []string{"downloaded", "written"} {
			t.Run(what+" while it is "+when, func(t *testing.T) {
				var onTemp atomic.Pointer[func()]
				pn := projectOf(t, func(c *config) {
					c.freeSpace = func(string) (uint64, error) { return 0, nil } // the test fetches
					c.afterTemp = func(string) error {
						if fn := onTemp.Load(); fn != nil {
							(*fn)()
						}
						return nil
					}
				}, []string{"alpha"}, []string{"beta", "delta"})
				na := pn.a.nodes[0]
				pn.forge(pn.b.nodes[1], na, project.KindText, pn.textTo(na, pn.session(na, "from"), "with a file", pn.blob(na)))
				var files []store.PendingFile
				eventually(t, "the file to wait", func() bool {
					var err error
					files, err = na.d.store.PendingFiles(time.Now().Add(time.Hour))
					return err == nil && len(files) == 1
				})
				var changed atomic.Int32
				fn := func() { changed.Add(1); change(pn, na) }
				if when == "written" {
					onTemp.Store(&fn)
				} else {
					pn.ps.set(func() {
						pn.ps.hang = func(step string, dev devicekey.ID, _ string) {
							if step == stepBlob && dev == na.id {
								fn()
							}
						}
					})
				}
				na.d.fetchFile(bg, files[0])
				if changed.Load() != 1 {
					t.Fatalf("%d changes during the download", changed.Load())
				}
				if names := dirNames(t, inboxDir(na, "project-"+pn.id)); len(names) != 0 {
					t.Fatalf("the inbox holds %v", names)
				}
			})
		}
	}
}

// TestBlockOutlivesBusyCheckpoint: a reader of the database that holds up the
// checkpoint keeps neither a block from the relay nor the texts of another
// machine that is gone.
func TestBlockOutlivesBusyCheckpoint(t *testing.T) {
	pn := projectOf(t, nil, []string{"alpha"}, []string{"beta", "delta", "gamma"})
	na, nd, ng := pn.a.nodes[0], pn.b.nodes[1], pn.b.nodes[2]
	s := pn.session(na, "from")
	for _, n := range []*node{nd, ng} {
		pn.sees(n, "from")
		pn.send(n, pn.session(n, n.name), "from", "from "+n.name)
	}
	eventually(t, "both texts", func() bool { return pn.unread(na, s) == 2 })
	reader, err := openRaw(t, na).Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback() }()
	var n int
	if err := reader.QueryRow("SELECT count(*) FROM inbox").Scan(&n); err != nil {
		t.Fatal(err)
	}
	na.d.projMu.Lock()
	p := pn.stored(na)
	err = na.d.signBlock(p, pn.self(ng)) // stored, and not cleaned up after
	if err == nil {
		na.d.blockForRules(p, pn.self(nd))
	}
	na.d.projMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := openRaw(t, na).QueryRow("SELECT count(*) FROM inbox").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d texts of blocked machines are left: %v", n, err)
	}
	eventually(t, "both blocks at the relay", func() (all bool) {
		pn.ps.set(func() {
			blocks := pn.ps.all[pn.id].set(p.Side).Blocks
			all = blocks[pn.self(nd)] && blocks[pn.self(ng)]
		})
		return all
	})
}
