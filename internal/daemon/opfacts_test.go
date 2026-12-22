package daemon

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
)

func mustView(t *testing.T, n *node, ref string) OpView {
	t.Helper()
	v, err := n.d.opView(bg, ref)
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	return v
}

func TestOpViewFacts(t *testing.T) {
	p, _ := newOpPair(t)
	p.redeemed(false, false)
	s := p.na.stored(p.sa.ID)
	view := func(kind string, params OpParams) OpView {
		t.Helper()
		op := mustPrepare(t, p.na, p.sa.ID, kind, params)
		v := mustView(t, p.na, op.Code)
		if byID := mustView(t, p.na, op.ID); byID.Digest != v.Digest || byID.Code != op.Code {
			t.Errorf("%s by ID: %+v", kind, byID)
		}
		if v.ID != op.ID || v.Kind != kind || v.SessionName != s.Name || v.SessionDir != s.Dir || v.Harness != api.HarnessClaudeCode ||
			!v.ExpiresAt.Equal(op.ExpiresAt) || !v.PreparedAt.Equal(op.ExpiresAt.Add(-opLife)) || v.Digest == "" || OpTitle(kind) == "" {
			t.Errorf("%s: %+v", kind, v)
		}
		for _, f := range v.Facts {
			if f.Value == s.Name {
				t.Errorf("%s: the session name is a fact: %+v", kind, f)
			}
		}
		if err := p.na.d.store.DeleteOp(op.ID); err != nil {
			t.Fatal(err)
		}
		return v
	}
	label := []OpFact{{"Label your agent proposed", "to gamma"}}
	v := view(OpLinkInvite, OpParams{Label: "to gamma"})
	if !slices.Equal(v.Chosen, label) || len(v.Facts) != 0 || v.HolderName != "" || v.HolderDir != "" {
		t.Errorf("invite: %+v", v)
	}
	v = view(OpLinkRedeem, OpParams{Label: "to gamma", Files: new(true)})
	if !slices.Equal(v.Chosen, label) || v.HolderDir != "" ||
		!slices.Equal(v.Facts, []OpFact{{"Files in your agent proposed", "yes"}, {"Wake your agent proposed", "off"}}) {
		t.Errorf("redeem: %+v", v)
	}
	v = view(OpLinkAccept, OpParams{Link: "to beta"})
	if v.HolderName != s.Name || v.HolderDir != s.Dir || len(v.Chosen) != 0 || !slices.Equal(v.Facts, []OpFact{{"Link", "to beta"}}) {
		t.Errorf("accept: %+v", v)
	}
	v = view(OpLinkScope, OpParams{Link: "to beta", Wake: new(true)})
	if !slices.Equal(v.Facts, []OpFact{{"Link", "to beta"}, {"Files in now", "no"}, {"Wake now", "off"},
		{"Files in your agent proposed", "no"}, {"Wake your agent proposed", "on"}}) || !reflect.DeepEqual(v.Proposed, OpParams{Link: "to beta", Files: new(false), Wake: new(true)}) {
		t.Errorf("scope: %+v", v)
	}
}

func TestOpViewUnread(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.active(false, false)
	op := mustPrepare(t, p.na, p.sa.ID, OpLinkRevoke, OpParams{Link: "to beta"})
	digest := mustView(t, p.na, op.ID).Digest
	for i := range 2 {
		if _, err := p.nb.d.send(bg, SendReq{FromSession: p.sb.ID, Link: "to alpha", Text: "hello " + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the message", func() bool { n, _ := p.na.d.store.LinkUnread(id); return n == i+1 })
	}
	v := mustView(t, p.na, op.ID)
	if v.Digest != digest || !slices.Contains(v.Facts, OpFact{"Unread messages ending it deletes", strconv.Itoa(2)}) {
		t.Fatalf("with unread messages: %+v", v)
	}
}

func TestOpDigestBindsFacts(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.active(false, false)
	s, l := p.na.stored(p.sa.ID), storedLink(t, p.na, id)
	base := opFacts{session: s, link: l}
	seen := map[string]string{base.digest(OpLinkScope): "the facts as they are"}
	for what, edit := range map[string]func(*opFacts){
		"session ID": func(f *opFacts) { f.session.ID = "x" }, "session name": func(f *opFacts) { f.session.Name = "x" },
		"session directory": func(f *opFacts) { f.session.Dir = "/x" }, "link ID": func(f *opFacts) { f.link.ID = "x" },
		"label": func(f *opFacts) { f.link.Label = "x" }, "state": func(f *opFacts) { f.link.State = store.LinkRedeemed },
		"holder name": func(f *opFacts) { f.link.SessionName = "x" }, "holder directory": func(f *opFacts) { f.link.Workdir = "/x" },
		"files": func(f *opFacts) { f.link.FilesIn = true }, "wake": func(f *opFacts) { f.link.Wake = true },
	} {
		f := base
		edit(&f)
		d := f.digest(OpLinkScope)
		if other := seen[d]; other != "" {
			t.Errorf("%s and %s have one digest", what, other)
		}
		seen[d] = what
	}
	if seen[base.digest(OpLinkRevoke)] != "" {
		t.Error("the digest does not bind the kind")
	}
}

func TestOpChangedFactsDropIt(t *testing.T) {
	p, _ := newOpPair(t)
	id := p.redeemed(false, false)
	for what, change := range map[string]func(){
		"a rename":         func() { sameName(t, p.na, p.sa.ID, "alpha/other") },
		"a wake change":    func() { setWake(t, p.na, id, !storedLink(t, p.na, id).Wake) },
		"an ended session": func() { _ = p.na.d.store.EndSession(p.sa.ID, p.na.d.nowSecond()) },
	} {
		before := p.na.stored(p.sa.ID)
		op := mustPrepare(t, p.na, p.sa.ID, OpLinkAccept, OpParams{Link: "to beta"})
		change()
		if list, err := p.na.d.opViews(bg); err != nil || len(list) != 0 {
			t.Errorf("%s: listed %+v %v", what, list, err)
		}
		if _, ok := storedOp(t, p.na, op.ID); ok {
			t.Errorf("%s: the operation is still there", what)
		}
		if err := p.na.d.store.UpsertSession(before); err != nil {
			t.Fatal(err)
		}
	}
	op := mustPrepare(t, p.na, p.sa.ID, OpLinkAccept, OpParams{Link: "to beta"})
	sameName(t, p.na, p.sa.ID, "alpha/other")
	_, err := p.na.d.opView(bg, op.ID)
	refusedWith(t, "a view after a rename", err, http.StatusConflict, "the facts of this operation changed since it was prepared; prepare it again")
	if _, err := p.na.d.opView(bg, op.ID); !errors.Is(err, errNoOp) {
		t.Errorf("a second view: %v", err)
	}
}

func setWake(t *testing.T, n *node, id string, on bool) {
	t.Helper()
	l := storedLink(t, n, id)
	l.Wake = on
	if err := n.d.store.UpdateLink(l); err != nil {
		t.Fatal(err)
	}
}

func TestOpViewsListWaiting(t *testing.T) {
	n, s, clock := newOpNode(t)
	first := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "one"})
	clock.add(5 * opLife / 10)
	second := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "two"})
	started := mustPrepare(t, n, s, OpLinkInvite, OpParams{Label: "three"})
	if ok, err := n.d.store.AdvanceOp(started.ID, 0, 1, "", ""); err != nil || !ok {
		t.Fatal(ok, err)
	}
	ids := func() []string {
		t.Helper()
		list, err := n.d.opViews(bg)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, v := range list {
			out = append(out, v.ID)
		}
		return out
	}
	if got := ids(); !slices.Equal(got, []string{first.ID, second.ID}) {
		t.Fatalf("waiting %v", got)
	}
	clock.add(6 * opLife / 10)
	if got := ids(); !slices.Equal(got, []string{second.ID}) {
		t.Fatalf("waiting after the first expired: %v", got)
	}
	for _, id := range []string{first.ID, started.ID} {
		if _, err := n.d.opView(bg, id); !errors.Is(err, errNoOp) {
			t.Errorf("view of %s: %v", id, err)
		}
	}
}
