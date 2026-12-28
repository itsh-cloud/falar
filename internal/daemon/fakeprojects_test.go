package daemon

import (
	"crypto/ed25519"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"falar.dev/falar/internal/keystore"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

type fakeMember struct {
	id    project.MemberID
	side  project.Side
	sign  ed25519.PublicKey
	dev   devicekey.ID
	relay *fakeRelay
	enc   devicekey.EncPublic
	ann   *project.Record
	away  bool
	join  *api.ProjectJoin // the proof of its device
}

type fakeCard struct {
	from   devicekey.ID
	sealed []byte
}

type fakeProject struct {
	id       string
	pid      project.ID
	state    string
	offer    project.Record
	redeem   []byte
	accept   *project.Record
	relays   [2]*fakeRelay // of the sides' accounts
	roots    [2]*fakeMember
	recs     [2][]project.Record
	members  []*fakeMember // every one there ever was
	joins    []api.ProjectOpenJoin
	cards    map[devicekey.ID]fakeCard
	end      *project.Record
	reason   string
	paused   [2]string // what each side is told
	sessions map[[2]project.MemberID]project.Envelope
	expires  time.Time
}

type fakeBlob struct {
	project string
	to      project.MemberID
	data    []byte
}

// fakeProjects holds the projects of every account whose relay shares it. It
// applies the rules of the protocol package, as the relay does.
type fakeProjects struct {
	mu   sync.Mutex
	all  map[string]*fakeProject
	hook func(step string, dev devicekey.ID) *linkAnswer
	// tweak changes a state on its way to dev: what a relay that lies can do.
	tweak func(dev devicekey.ID, st *api.ProjectState)
	// quiet drops the project events, as a relay that withholds them.
	quiet bool
	// drop has the relay take an envelope and lose it.
	drop  func(h project.Header) bool
	posts map[string]int
	sent  []project.Header // of the envelopes taken, in order
	ids   map[string]bool
	blobs map[string]fakeBlob
	// forged has the members whose name a test signed a text in. Control
	// envelopes for them get lost: they never sent the text, so its
	// acknowledgement would have them block the machine it comes from, which
	// can end the project.
	forged map[project.MemberID]bool
	cut    bool // file transfers break off halfway
	old    bool // a relay without project links
	// hang holds up a request about project id for as long as it runs.
	hang func(step string, dev devicekey.ID, id string)
}

func newFakeProjects() *fakeProjects {
	return &fakeProjects{all: map[string]*fakeProject{}, posts: map[string]int{}, ids: map[string]bool{}, blobs: map[string]fakeBlob{}}
}

func (f *fakeRelay) projectSet() *fakeProjects {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.projects
}

// shareProjects makes the relays of a and b serve one set of projects.
func shareProjects(a, b *testNet) {
	ps := a.relay.projectSet()
	b.relay.mu.Lock()
	b.relay.projects = ps
	b.relay.mu.Unlock()
}

func (ps *fakeProjects) set(fn func()) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	fn()
}

// headers returns the headers of the envelopes of kind taken for to.
func (ps *fakeProjects) headers(kind string, to project.MemberID) []project.Header {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(ps.sent), func(h project.Header) bool { return h.Kind != kind || h.To != to })
}

func (p *fakeProject) live(id project.MemberID) *fakeMember {
	for _, m := range p.members {
		if m.id == id && p.set(m.side).Live[id] != nil {
			return m
		}
	}
	return nil
}

func (p *fakeProject) set(side project.Side) project.Set {
	return project.Members(p.roots[side].sign, p.pid, side, p.recs[side])
}

func (p *fakeProject) of(dev devicekey.ID) *fakeMember {
	for _, m := range p.members {
		if m.dev == dev && (p.state != api.ProjectActive || p.live(m.id) != nil) {
			return m
		}
	}
	return nil
}

func (f *fakeRelay) projectRoutes(mux *http.ServeMux) {
	h := func(fn func(ps *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, p *fakeProject)) http.HandlerFunc {
		return f.auth(func(w http.ResponseWriter, r *http.Request, dev devicekey.ID) {
			step := r.PathValue("step")
			if step == "" {
				step = r.Method + " " + r.Pattern
			}
			ps := f.projectSet()
			ps.mu.Lock()
			ps.posts[step]++
			hook, old, hang := ps.hook, ps.old, ps.hang
			ps.mu.Unlock()
			if hang != nil {
				hang(step, dev, r.PathValue("id"))
			}
			if old || !api.HasFeature(r.Header, api.FeatureProjects) {
				writeRelayError(w, api.CodeNotFound, 0) // as for any route it does not know
				return
			}
			var ans *linkAnswer
			if hook != nil {
				ans = hook(step, dev)
			}
			switch {
			case ans != nil && ans.down:
				panic(http.ErrAbortHandler)
			case ans != nil && ans.code != "" && !ans.stored:
				w.Header().Set("Content-Type", api.ContentType)
				w.WriteHeader(api.HTTPStatus(ans.code))
				writeJSON(w, api.ErrorBody{Error: api.Error{Code: ans.code, Limit: ans.limit, RetryAfter: ans.retryAfter}})
				return
			}
			ps.mu.Lock()
			defer ps.mu.Unlock()
			var p *fakeProject
			if id := r.PathValue("id"); id != "" {
				if p = ps.all[id]; p == nil {
					writeRelayError(w, api.CodeNotFound, 0)
					return
				}
			}
			if ans != nil && (ans.lost || ans.stored) {
				fn(ps, discard{http.Header{}}, r, dev, p)
				panic(http.ErrAbortHandler)
			}
			fn(ps, w, r, dev, p)
		})
	}
	mux.HandleFunc("POST "+api.PathProjects, h(f.projectCreate))
	mux.HandleFunc("GET "+api.PathProjects, h(f.projectList))
	mux.HandleFunc("GET "+api.PathProjects+"/{id}", h(f.projectGet))
	mux.HandleFunc("GET "+api.PathProjects+"/{id}/offer", h(f.projectOffer))
	mux.HandleFunc("POST "+api.PathProjects+"/{id}/{step}", h(f.projectPost))
	mux.HandleFunc("DELETE "+api.PathProjects+"/{id}/join", h(f.projectLeave))
	mux.HandleFunc("PUT "+api.PathProjects+"/{id}/sessions/{member}", h(f.projectPutSessions))
	mux.HandleFunc("GET "+api.PathProjects+"/{id}/sessions/{member}", h(f.projectGetSessions))
	mux.HandleFunc("POST "+api.PathProjects+"/{id}/blobs/{member}", h(f.projectPutBlob))
	mux.HandleFunc("GET "+api.PathProjects+"/{id}/blobs/{blob}", h(f.projectBlob))
	mux.HandleFunc("DELETE "+api.PathProjects+"/{id}/blobs/{blob}", h(f.projectBlob))
}

type discard struct{ h http.Header }

func (d discard) Header() http.Header         { return d.h }
func (d discard) Write(b []byte) (int, error) { return len(b), nil }
func (d discard) WriteHeader(int)             {}

// changed tells every device of both accounts. The caller holds ps.mu.
func (ps *fakeProjects) changed(p *fakeProject) {
	if ps.quiet {
		return
	}
	for _, r := range p.relays {
		if r != nil {
			r.mu.Lock()
			r.broadcast(api.Event{Type: api.EventProject, ProjectID: p.id})
			r.mu.Unlock()
		}
	}
}

func (f *fakeRelay) projectCreate(ps *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, _ *fakeProject) {
	var c api.ProjectCreate
	if api.Decode(r.Body, api.MaxProjectBody, &c) != nil {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	o, err := project.PeekOffer(c.Offer)
	if err != nil || o.EncHash != c.Enc.Hash() {
		writeRelayError(w, api.CodeBadRequest, 0)
		return
	}
	p := &fakeProject{id: o.Project.String(), pid: o.Project, state: api.ProjectInvited, offer: c.Offer, expires: o.ExpiresAt,
		cards: map[devicekey.ID]fakeCard{}, sessions: map[[2]project.MemberID]project.Envelope{}}
	m := &fakeMember{id: project.MemberIDOf(o.Sign), sign: o.Sign, dev: dev, relay: f, enc: c.Enc}
	p.relays[0], p.roots[0], p.members = f, m, []*fakeMember{m}
	ps.all[p.id] = p
	writeJSON(w, api.ProjectCreated{ID: p.id, ExpiresAt: o.ExpiresAt})
}

func (p *fakeProject) sideOf(f *fakeRelay) (project.Side, bool) {
	switch f {
	case p.relays[0]:
		return project.SideInviter, true
	case p.relays[1]:
		return project.SideRedeemer, true
	}
	return 0, false
}

func (f *fakeRelay) projectList(ps *fakeProjects, w http.ResponseWriter, _ *http.Request, dev devicekey.ID, _ *fakeProject) {
	var out api.ProjectList
	for _, p := range ps.all {
		if side, ok := p.sideOf(f); ok {
			c := p.cards[dev]
			out.Projects = append(out.Projects, api.ProjectEntry{ID: p.id, State: p.state, Side: side, ExpiresAt: p.expires,
				Paused: p.paused[side], EndReason: p.reason, Card: c.sealed, CardFrom: c.from})
		}
	}
	writeJSON(w, out)
}

func (f *fakeRelay) projectOffer(_ *fakeProjects, w http.ResponseWriter, _ *http.Request, _ devicekey.ID, p *fakeProject) {
	if p.state != api.ProjectInvited || p.relays[0] == f {
		writeRelayError(w, api.CodeConflict, 0)
		return
	}
	writeJSON(w, api.ProjectOffer{Offer: p.offer, Enc: p.roots[0].enc})
}

func (f *fakeRelay) projectGet(ps *fakeProjects, w http.ResponseWriter, _ *http.Request, dev devicekey.ID, p *fakeProject) {
	side, ok := p.sideOf(f)
	if !ok {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	st := api.ProjectState{ID: p.id, State: p.state, Side: side}
	me := p.of(dev)
	for _, s := range []project.Side{0, 1} {
		if p.roots[s] == nil || me == nil && s != side {
			continue
		}
		out := api.ProjectSide{Side: s}
		if me != nil {
			out.Statements = p.recs[s]
			if s == side {
				out.Joins = slices.DeleteFunc(slices.Clone(p.joins), func(j api.ProjectOpenJoin) bool {
					b, err := project.VerifyJoin(j.Join)
					return err != nil || b.Side != s
				})
			}
		}
		for _, m := range p.members {
			if m.side != s || p.state == api.ProjectActive && p.live(m.id) == nil {
				continue
			}
			v := api.ProjectMember{ID: m.id, Online: !m.away}
			if s == side {
				v.Device = m.dev
				if me != nil && m.join != nil {
					v.Join, v.DeviceSig = &m.join.Join, m.join.DeviceSig
				}
			}
			if me != nil {
				v.Enc, v.Announce = m.enc, m.ann
			}
			out.Members = append(out.Members, v)
		}
		st.Sides = append(st.Sides, out)
	}
	if me != nil {
		st.ExpiresAt, st.Offer, st.Redeem, st.Accept, st.Paused, st.End, st.EndReason = p.expires, &p.offer, p.redeem, p.accept, p.paused[side], p.end, p.reason
	} else {
		st.Card, st.CardFrom = p.cards[dev].sealed, p.cards[dev].from
	}
	if ps.tweak != nil {
		ps.tweak(dev, &st)
	}
	writeJSON(w, st)
}

func (f *fakeRelay) projectPost(ps *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, p *fakeProject) {
	refuse := func(code string) { writeRelayError(w, code, 0) }
	body := func(max int64, v any) bool {
		if err := api.Decode(r.Body, max, v); err != nil {
			refuse(api.CodeBadRequest)
			return false
		}
		return true
	}
	me := p.of(dev)
	side, _ := p.sideOf(f)
	step := r.PathValue("step")
	if step != api.ProjectStepRedeem && step != api.ProjectStepJoin && step != api.ProjectStepKeep && me == nil {
		refuse(api.CodeNotFound) // whoever is out learns no more
		return
	}
	switch step {
	case api.ProjectStepRedeem:
		var in api.ProjectRedeem
		if !body(api.MaxProjectBody, &in) {
			return
		}
		if p.state != api.ProjectInvited {
			refuse(api.CodeConflict)
			return
		}
		m := &fakeMember{side: 1, dev: dev, relay: f, enc: in.Enc}
		p.relays[1], p.roots[1], p.redeem, p.state = f, m, in.Sealed, api.ProjectRedeemed
		p.members = append(p.members, m)
	case api.ProjectStepAccept:
		var in api.ProjectAccept
		if !body(api.MaxProjectBody, &in) {
			return
		}
		a, err := project.VerifyAccept(in.Accept, p.roots[0].sign)
		if err != nil || p.state != api.ProjectRedeemed {
			refuse(api.CodeConflict)
			return
		}
		p.roots[1].sign, p.roots[1].id = a.Redeemer, project.MemberIDOf(a.Redeemer)
		p.accept, p.state = &in.Accept, api.ProjectActive
	case api.ProjectStepEnd:
		var in api.ProjectEnd
		if !body(api.MaxProjectBody, &in) {
			return
		}
		if p.state != api.ProjectEnded {
			e, err := project.PeekEnd(in.End)
			if err != nil {
				refuse(api.CodeBadRequest)
				return
			}
			p.end, p.reason, p.state = &in.End, e.Reason, api.ProjectEnded
		}
	case api.ProjectStepCards:
		var in api.ProjectCards
		if !body(api.MaxProjectCards, &in) {
			return
		}
		for _, c := range in.Cards {
			p.cards[c.Device] = fakeCard{dev, c.Sealed}
		}
	case api.ProjectStepJoin:
		var in api.ProjectJoin
		if !body(api.MaxProjectBody, &in) {
			return
		}
		b, err := project.VerifyJoin(in.Join)
		if err != nil || p.state != api.ProjectActive || me != nil && (me != p.roots[side] || project.MemberIDOf(b.Sign) != me.id) {
			refuse(api.CodeConflict)
			return
		}
		if me != nil {
			same := me.join != nil && sameRecord(&me.join.Join, in.Join)
			me.join = &in
			if same {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			break
		}
		if slices.ContainsFunc(p.joins, func(j api.ProjectOpenJoin) bool { return j.Device == dev && sameRecord(&j.Join, in.Join) }) {
			w.WriteHeader(http.StatusNoContent) // a resend tells nobody
			return
		}
		p.joins = slices.DeleteFunc(p.joins, func(j api.ProjectOpenJoin) bool { return j.Device == dev })
		p.joins = append(p.joins, api.ProjectOpenJoin{Device: dev, Join: in.Join, Enc: in.Enc, DeviceSig: in.DeviceSig})
	case api.ProjectStepStatements:
		var in api.ProjectStatement
		if !body(api.MaxProjectStatement, &in) {
			return
		}
		if p.state != api.ProjectActive {
			refuse(api.CodeConflict)
			return
		}
		sides := [2]project.SideRecords{{Root: p.roots[0].sign, Statements: p.recs[0]}, {Root: p.roots[1].sign, Statements: p.recs[1]}}
		kept, isNew, _, err := project.Admit(p.pid, sides, in.Statement)
		if err != nil {
			refuse(api.CodeConflict)
			return
		}
		if !isNew {
			writeJSON(w, api.ProjectStatement{Statement: kept})
			return
		}
		s, _ := project.PeekStatement(kept)
		if s.Kind == project.KindAdd {
			i := slices.IndexFunc(p.joins, func(j api.ProjectOpenJoin) bool {
				b, err := project.VerifyJoin(j.Join)
				return err == nil && project.MemberIDOf(b.Sign) == s.Member
			})
			if i < 0 {
				refuse(api.CodeConflict)
				return
			}
			p.members = append(p.members, &fakeMember{id: s.Member, side: s.Side, sign: s.Sign, dev: p.joins[i].Device, relay: f, enc: p.joins[i].Enc,
				join: &api.ProjectJoin{Join: p.joins[i].Join, Enc: p.joins[i].Enc, DeviceSig: p.joins[i].DeviceSig}})
			p.joins = slices.Delete(p.joins, i, i+1)
		}
		p.recs[side] = append(p.recs[side], kept)
		writeJSON(w, api.ProjectStatement{Statement: kept})
	case api.ProjectStepAnnounce:
		var in api.ProjectAnnounce
		if !body(api.MaxProjectBody, &in) {
			return
		}
		a, err := project.VerifyAnnounce(in.Announce, me.sign)
		var seq uint64
		if me.ann != nil {
			old, _ := project.VerifyAnnounce(*me.ann, me.sign)
			seq = old.Seq
		}
		if err != nil || a.EncHash != in.Enc.Hash() || a.Seq <= seq {
			refuse(api.CodeConflict)
			return
		}
		me.ann, me.enc = &in.Announce, in.Enc
	case api.ProjectStepKeep:
	case api.ProjectStepMessages:
		var in api.ProjectSend
		if !body(api.MaxSendBody, &in) {
			return
		}
		h, err := project.VerifySender(in.Envelope, me.sign)
		if err != nil || h.Kind == project.KindSessions {
			refuse(api.CodeBadRequest)
			return
		}
		if p.paused[side] != "" {
			refuse(api.CodeProjectPaused)
			return
		}
		to := p.live(h.To)
		if to == nil {
			refuse(api.CodeNotFound)
			return
		}
		if !ps.ids[p.id+h.ID] {
			ps.ids[p.id+h.ID] = true
			ps.sent = append(ps.sent, h)
			if (h.Kind != project.KindControl || !ps.forged[h.To]) && (ps.drop == nil || !ps.drop(h)) {
				to.relay.projectQueue(to.dev, p.id, in.Envelope)
			}
		}
		writeJSON(w, api.Sent{ID: h.ID})
		return
	default:
		refuse(api.CodeNotFound)
		return
	}
	ps.changed(p)
	if step != api.ProjectStepStatements {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeRelay) projectLeave(_ *fakeProjects, w http.ResponseWriter, _ *http.Request, dev devicekey.ID, p *fakeProject) {
	had := len(p.joins)
	p.joins = slices.DeleteFunc(p.joins, func(j api.ProjectOpenJoin) bool { return j.Device == dev })
	switch {
	case p.of(dev) != nil:
		writeRelayError(w, api.CodeConflict, 0)
	case len(p.joins) == had:
		writeRelayError(w, api.CodeNotFound, 0)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (f *fakeRelay) projectQueue(dev devicekey.ID, id string, e project.Envelope) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.heads[dev]++
	f.queues[dev] = append(f.queues[dev], api.Event{Type: api.EventMessage, Seq: f.heads[dev], ProjectID: id, ProjectEnvelope: &e})
	f.bump()
}

func (f *fakeRelay) projectPutSessions(ps *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, p *fakeProject) {
	var in api.ProjectSessions
	me := p.of(dev)
	to, err := project.ParseMemberID(r.PathValue("member"))
	if me == nil || err != nil || p.live(to) == nil || api.Decode(r.Body, api.MaxProjectSessions, &in) != nil {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	if side, _ := p.sideOf(f); p.paused[side] != "" {
		writeRelayError(w, api.CodeProjectPaused, 0)
		return
	}
	p.sessions[[2]project.MemberID{me.id, to}] = in.Envelope
	ps.sent = append(ps.sent, func() project.Header { h, _ := project.PeekHeader(in.Envelope); return h }())
	t := p.live(to)
	if !ps.quiet {
		t.relay.mu.Lock()
		t.relay.events[t.dev] = append(t.relay.events[t.dev], api.Event{Type: api.EventProjectSessions, ProjectID: p.id, Member: me.id})
		t.relay.bump()
		t.relay.mu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeRelay) projectGetSessions(_ *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, p *fakeProject) {
	me := p.of(dev)
	from, _ := project.ParseMemberID(r.PathValue("member"))
	if me != nil {
		if e, ok := p.sessions[[2]project.MemberID{from, me.id}]; ok {
			writeJSON(w, api.ProjectSessions{Envelope: e})
			return
		}
	}
	writeRelayError(w, api.CodeNotFound, 0)
}

func (f *fakeRelay) projectPutBlob(ps *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, p *fakeProject) {
	to, _ := project.ParseMemberID(r.PathValue("member"))
	if ps.cut {
		_, _ = io.CopyN(io.Discard, r.Body, r.ContentLength/2)
		panic(http.ErrAbortHandler)
	}
	b, err := io.ReadAll(r.Body)
	if p.of(dev) == nil || p.live(to) == nil || err != nil {
		writeRelayError(w, api.CodeForbidden, 0)
		return
	}
	id := randomHex(16)
	ps.blobs[id] = fakeBlob{p.id, to, b}
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, api.BlobCreated{ID: id, Expires: time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)})
}

func (f *fakeRelay) projectBlob(ps *fakeProjects, w http.ResponseWriter, r *http.Request, dev devicekey.ID, p *fakeProject) {
	b, ok := ps.blobs[r.PathValue("blob")]
	if me := p.of(dev); !ok || me == nil || b.project != p.id || b.to != me.id {
		writeRelayError(w, api.CodeNotFound, 0)
		return
	}
	if r.Method == http.MethodDelete {
		delete(ps.blobs, r.PathValue("blob"))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", api.BlobContentType)
	if ps.cut {
		w.Header().Set("Content-Length", strconv.Itoa(len(b.data)))
		_, _ = w.Write(b.data[:len(b.data)/2])
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(b.data)
}

// nodeProjectKeys is a node's project key file, kept in the node.
type nodeProjectKeys struct{ n *node }

func (k nodeProjectKeys) Save(keys keystore.LinkKeys) error {
	k.n.keyMu.Lock()
	defer k.n.keyMu.Unlock()
	k.n.projKeys = keys
	return nil
}

func (n *node) storedProjectKeys() keystore.LinkKeys {
	n.keyMu.Lock()
	defer n.keyMu.Unlock()
	return n.projKeys
}
