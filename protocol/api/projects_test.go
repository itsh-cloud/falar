package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/project"
)

func must[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func numberedSigner(side project.Side, k int) *devicekey.Signer {
	seed := devicekey.Seed{31: byte(side + 1)}
	binary.BigEndian.PutUint32(seed[:], uint32(k))
	return devicekey.NewSigner(seed)
}

// largestState is everything the relay can hold for a member of an ended
// project: per side 64 adds and a remove and a block by each of 65 machines
// for each of 65, the removes with full Keep lists, 10 members, and a join
// for each of 100 devices. No state carries a card beside it; it is added to
// show that it would fit.
func largestState(t testing.TB) ProjectState {
	const all = project.MaxAdded + 1
	id := project.ID{0x81}
	last := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	enc := make(devicekey.EncPublic, 1216)
	max := maxRecord()
	st := ProjectState{ID: id.String(), State: ProjectRedeemed, Side: project.SideRedeemer, ExpiresAt: last, Offer: &max,
		Redeem: make([]byte, project.MaxSealedRedeem), Accept: &max, Paused: PausedOther, End: &max, EndReason: project.ReasonNotAccepted,
		Card: make([]byte, project.MaxCard), CardFrom: devicekey.ID{1}}
	for side := range project.Side(2) {
		s := ProjectSide{Side: side}
		var own, other [all]*devicekey.Signer
		for k := range own {
			own[k], other[k] = numberedSigner(side, k), numberedSigner(side.Other(), k)
		}
		sign := func(by int, b project.Statement) project.Record {
			b.Project, b.Side, b.Time = id, side, last
			r := must(project.SignStatement(own[by], b))(t)
			s.Statements = append(s.Statements, r)
			return r
		}
		var keep [all][]project.StatementID
		for k := 1; k < all; k++ {
			by := (k - 1) / 2
			keep[by] = append(keep[by], project.StatementIDOf(sign(by, project.Statement{Kind: project.KindAdd, Sign: own[k].PublicKey()})))
		}
		for by := range all {
			for k := range all {
				sign(by, project.Statement{Kind: project.KindRemove, Member: project.MemberIDOf(own[k].PublicKey()), Keep: keep[k]})
				sign(by, project.Statement{Kind: project.KindBlock, Member: project.MemberIDOf(other[k].PublicKey())})
			}
		}
		s.Members = slices.Repeat([]ProjectMember{{ID: project.MemberID{1}, Device: devicekey.ID{1}, Enc: enc, Announce: &max, Online: true, Join: &max, DeviceSig: make([]byte, 64)}}, project.MaxMembers)
		s.Joins = slices.Repeat([]ProjectOpenJoin{{Device: devicekey.ID{1}, Join: max, Enc: enc, DeviceSig: make([]byte, 64)}}, 100)
		st.Sides = append(st.Sides, s)
	}
	return st
}

func TestLargestProjectStateFits(t *testing.T) {
	st := largestState(t)
	statements := 0
	for _, s := range st.Sides {
		statements += len(must(json.Marshal(s.Statements))(t))
	}
	t.Logf("%d statements a side, %d bytes for both", len(st.Sides[0].Statements), statements)
	fits(t, "ProjectState", st, MaxProjectState, new(ProjectState))
}

func TestProjectWireBodies(t *testing.T) {
	a, b, device := newSigner(t), newSigner(t), newSigner(t)
	enc := must(devicekey.GenerateEncKey())(t).Public()
	pid := must(project.NewID())(t)
	id, member := pid.String(), project.MemberIDOf(a.PublicKey())
	offer := must(project.SignOffer(a, project.Offer{Project: pid, EncHash: enc.Hash(), CreatedAt: t0, ExpiresAt: t0.Add(project.MaxInviteLife)}))(t)
	add := must(project.SignStatement(a, project.Statement{Project: pid, Kind: project.KindAdd, Sign: b.PublicKey(), Time: t0}))(t)
	join := must(project.SignJoin(b, project.Join{Project: pid, EncHash: enc.Hash(), Time: t0}))(t)
	sig := must(project.SignJoinDevice(device, join))(t)
	h := project.Header{ID: hexID, Project: pid, Kind: project.KindSessions, To: project.MemberID{1}, Counter: 1, SentAt: t0}
	env := must(project.Seal(a, enc, h, project.Message{View: make([]byte, 32)}))(t)
	m := ProjectMember{ID: member, Device: device.ID(), Enc: enc, Announce: &offer, Online: true, Join: &join, DeviceSig: sig}
	open := ProjectOpenJoin{Device: device.ID(), Join: join, Enc: enc, DeviceSig: sig}
	entry := ProjectEntry{ID: id, State: ProjectActive, Side: 1, ExpiresAt: t0, Paused: PausedOwn, EndReason: EndRelay, Card: []byte{1}, CardFrom: device.ID()}
	state := ProjectState{ID: id, State: ProjectActive, ExpiresAt: t0, Offer: &offer, Redeem: []byte{1}, Accept: &offer,
		Sides:  []ProjectSide{{Side: 0, Statements: []project.Record{add}, Members: []ProjectMember{m}, Joins: []ProjectOpenJoin{open}}, {Side: 1}},
		Paused: PausedOther, End: &offer, EndReason: project.ReasonRevoked}
	outsider := ProjectState{ID: id, State: ProjectActive, Side: 1, Card: []byte{1}, CardFrom: device.ID(),
		Sides: []ProjectSide{{Side: 1, Members: []ProjectMember{{ID: member, Device: device.ID()}}}}}

	for _, c := range []struct {
		name string
		v    any
		into any
	}{
		{"ProjectCreate", ProjectCreate{offer, enc}, new(ProjectCreate)},
		{"ProjectCreated", ProjectCreated{id, t0}, new(ProjectCreated)},
		{"ProjectOffer", ProjectOffer{offer, enc}, new(ProjectOffer)},
		{"ProjectRedeem", ProjectRedeem{[]byte{1}, enc}, new(ProjectRedeem)},
		{"ProjectAccept", ProjectAccept{offer}, new(ProjectAccept)},
		{"ProjectEnd", ProjectEnd{offer}, new(ProjectEnd)},
		{"ProjectCards", ProjectCards{[]ProjectCard{{device.ID(), []byte{1}}}}, new(ProjectCards)},
		{"ProjectJoin", ProjectJoin{join, enc, sig}, new(ProjectJoin)},
		{"ProjectStatement", ProjectStatement{add}, new(ProjectStatement)},
		{"ProjectAnnounce", ProjectAnnounce{offer, enc}, new(ProjectAnnounce)},
		{"ProjectSessions", ProjectSessions{env}, new(ProjectSessions)},
		{"ProjectSend", ProjectSend{env}, new(ProjectSend)},
		{"ProjectKeep", ProjectKeep{}, new(ProjectKeep)},
		{"ProjectState", state, new(ProjectState)},
		{"ProjectState for no member", outsider, new(ProjectState)},
		{"ProjectList", ProjectList{[]ProjectEntry{entry, {ID: id, State: ProjectInvited, ExpiresAt: t0}}}, new(ProjectList)},
		{"Event message", Event{Type: EventMessage, Seq: 1, ProjectID: id, ProjectEnvelope: &env}, new(Event)},
		{"Event project_sessions", Event{Type: EventProjectSessions, ProjectID: id, Member: member}, new(Event)},
		{"PlanLimits", PlanLimits{Machines: 10, Projects: 20}, new(PlanLimits)},
	} {
		text := must(json.Marshal(c.v))(t)
		checkKeys(t, c.name, text)
		if err := Decode(bytes.NewReader(text), int64(len(text)), c.into); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if re := must(json.Marshal(c.into))(t); !bytes.Equal(re, text) {
			t.Errorf("%s:\n got %s\nwant %s", c.name, re, text)
		}
		unknown := strings.TrimSuffix(string(text), "}") + `,"x":1}`
		if text[1] == '}' {
			unknown = `{"x":1}`
		}
		if err := Decode(strings.NewReader(unknown), 1<<20, c.into); err == nil {
			t.Errorf("%s: an unknown field passed", c.name)
		}
	}

	max, pub := maxRecord(), make(devicekey.EncPublic, 1216)
	statement := project.Record{Body: bytes.Repeat([]byte{0xff}, project.MaxStatement), Sig: max.Sig}
	control := project.Envelope{Header: make([]byte, 4<<10), Sealed: make([]byte, project.MaxControl-4<<10-64), Sig: max.Sig}
	text := project.Envelope(*maxEnvelope())
	fits(t, "ProjectCreate", ProjectCreate{max, pub}, MaxProjectBody, new(ProjectCreate))
	fits(t, "ProjectOffer", ProjectOffer{max, pub}, MaxProjectBody, new(ProjectOffer))
	fits(t, "ProjectRedeem", ProjectRedeem{make([]byte, project.MaxSealedRedeem), pub}, MaxProjectBody, new(ProjectRedeem))
	fits(t, "ProjectAccept", ProjectAccept{max}, MaxProjectBody, new(ProjectAccept))
	fits(t, "ProjectEnd", ProjectEnd{max}, MaxProjectBody, new(ProjectEnd))
	fits(t, "ProjectJoin", ProjectJoin{max, pub, max.Sig}, MaxProjectBody, new(ProjectJoin))
	fits(t, "ProjectAnnounce", ProjectAnnounce{max, pub}, MaxProjectBody, new(ProjectAnnounce))
	fits(t, "ProjectCreated", ProjectCreated{id, t0}, MaxSmallBody, new(ProjectCreated))
	fits(t, "ProjectStatement", ProjectStatement{statement}, MaxProjectStatement, new(ProjectStatement))
	card := make([]byte, project.MaxCard)
	fits(t, "ProjectCards", ProjectCards{slices.Repeat([]ProjectCard{{device.ID(), card}}, 100)}, MaxProjectCards, new(ProjectCards))
	fits(t, "ProjectSessions", ProjectSessions{control}, MaxProjectSessions, new(ProjectSessions))
	fits(t, "ProjectSend", ProjectSend{text}, MaxSendBody, new(ProjectSend))
	fits(t, "Event", Event{Type: EventMessage, Seq: 1<<64 - 1, ProjectID: id, ProjectEnvelope: &text}, MaxFrame, new(Event))
	entry.Card, entry.EndReason = card, project.ReasonNotAccepted
	fits(t, "ProjectList", ProjectList{slices.Repeat([]ProjectEntry{entry}, MaxProjectEntries)}, MaxProjectList, new(ProjectList))
}

// TestProjectFieldsAreOptional: what the relay sends without the feature
// header must hold none of the new names, since a v1.0 client refuses them.
func TestProjectFieldsAreOptional(t *testing.T) {
	env := sampleEnvelope()
	for _, v := range []any{Event{Type: EventMessage, Seq: 1, Envelope: &env}, Plan{Plan: PlanFree, State: PlanActive, Offers: []PlanOffer{{}}}} {
		if b := must(json.Marshal(v))(t); bytes.Contains(b, []byte("project")) || bytes.Contains(b, []byte(`"member"`)) {
			t.Errorf("%s", b)
		}
	}
}

func TestHasFeature(t *testing.T) {
	for _, c := range []struct {
		values []string
		want   bool
	}{
		{nil, false}, {[]string{""}, false}, {[]string{"projects"}, true}, {[]string{"a, projects ,b"}, true}, {[]string{"a", "projects"}, true},
		{[]string{"projects2"}, false}, {[]string{"Projects"}, false}, {[]string{"no projects"}, false},
	} {
		if got := HasFeature(http.Header{HeaderFeatures: c.values}, FeatureProjects); got != c.want {
			t.Errorf("%q: %v", c.values, got)
		}
	}
}

func TestProjectPaths(t *testing.T) {
	m := project.MemberID{0xab}
	member := "ab" + strings.Repeat("0", 30)
	for got, want := range map[string]string{
		PathProjects:       "/v1/projects",
		ProjectPath(hexID): "/v1/projects/" + hexID,
		ProjectStepPath(hexID, ProjectStepAccept): "/v1/projects/" + hexID + "/accept",
		ProjectSessionsPath(hexID, m):             "/v1/projects/" + hexID + "/sessions/" + member,
		ProjectUploadPath(hexID, m):               "/v1/projects/" + hexID + "/blobs/" + member,
		ProjectBlobPath(hexID, hexID2):            "/v1/projects/" + hexID + "/blobs/" + hexID2,
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func FuzzProjectBodies(f *testing.F) {
	f.Add([]byte(`{"projects":[]}`))
	f.Add([]byte(`{"id":"x","state":"active","side":0,"sides":[{"side":1,"members":[{"id":"` + hexID + `"}]}]}`))
	f.Add([]byte(`{"type":"project_sessions","project_id":"x","member":"` + hexID + `"}`))
	f.Add([]byte(`{"envelope":{"header":"","sealed":"","sig":""}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, v := range []any{new(ProjectCreate), new(ProjectRedeem), new(ProjectCards), new(ProjectJoin), new(ProjectStatement), new(ProjectAnnounce),
			new(ProjectSend), new(ProjectState), new(ProjectList), new(Event)} {
			if Decode(bytes.NewReader(b), MaxProjectBody, v) != nil {
				continue
			}
			if len(b) > MaxProjectBody {
				t.Errorf("%d bytes decoded", len(b))
			}
			if err := Decode(bytes.NewReader(must(json.Marshal(v))(t)), MaxProjectState, v); err != nil {
				t.Errorf("%T of %s does not come back: %v", v, b, err)
			}
		}
	})
}
