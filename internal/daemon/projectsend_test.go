package daemon

import (
	"testing"
)

// TestProjectSendNeverReachesOwnAccount: a send that names a project goes
// over it or nowhere, also when a session of the own account has the name it
// is for.
func TestProjectSendNeverReachesOwnAccount(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	from, own := a.register("/w/from"), b.register("/w/atlas")
	eventually(t, "the own session to be listed", func() bool {
		a.d.dropPeers()
		_, err := a.d.resolve(bg, own.Name)
		return err == nil
	})
	file := writeTemp(t, "f.txt", "data")
	for _, to := range []string{own.Name, own.ID, ProjectToFree, ProjectToAll, ""} {
		for _, r := range []SendReq{{Text: "hello"}, {Text: "hello", Files: []string{file}}, {Text: "hello", Link: "x"}} {
			r.FromSession, r.To, r.Project = from.ID, to, "work"
			if res, err := a.d.send(bg, r); err == nil {
				t.Errorf("to %q with %d files: %+v", to, len(r.Files), res)
			}
		}
	}
	res, err := a.d.sent(bg, SentReq{Session: from.ID})
	if err != nil || len(res.Messages) != 0 || tn.relay.sendCount() != 0 || b.unread(own.ID) != 0 {
		t.Fatalf("something was sent: %+v %v", res, err)
	}
	if heads, err := a.d.store.FileSendHeads(); err != nil || len(heads) != 0 {
		t.Fatalf("something was queued: %+v %v", heads, err)
	}
}

// TestProjectFieldsOnlyForProjectOps: no other operation takes a project or
// a folder and ignores it.
func TestProjectFieldsOnlyForProjectOps(t *testing.T) {
	n := newNet(t, "alpha").nodes[0]
	s, err := n.d.session(linkSession(t, n, t.TempDir()).ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{OpLinkInvite, OpDeviceApprove} {
		for _, p := range []OpParams{{Label: "x", Project: "work"}, {Label: "x", Folder: ProjectOneFolder}} {
			if _, err := n.d.newOp(bg, s, OpPrepare{Session: s.ID, Kind: kind, Params: p}, n.d.nowSecond()); userText(err) != userText(errNotProjectOp) {
				t.Errorf("%s %+v: %v", kind, p, err)
			}
		}
	}
}
