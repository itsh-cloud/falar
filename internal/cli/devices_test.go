package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

func devicesHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, nil)
	h.admin.devices = fixtureDevices()
	h.admin.pairings = fixturePairings()
	h.daemon = &fakeDaemon{st: daemon.Status{State: daemon.StateRunning, ChainSeq: 9}}
	return h
}

func TestDevicesGolden(t *testing.T) {
	h := devicesHarness(t)
	for name, args := range map[string][]string{
		"devices": {"devices"}, "devices-show": {"devices", "show", "desk"}, "devices-show-self": {"devices", "show", "laptop"},
		"devices-show-missed": {"devices", "show", "old desk"}, "devices-show-recovery": {"devices", "show", "recovery"},
	} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
	h.env["CLICOLOR_FORCE"] = "1"
	for name, args := range map[string][]string{"devices.json": {"devices", "--json"}, "devices-show.json": {"devices", "show", "desk", "--json"}} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkJSON(t, out)
		checkGolden(t, name, out)
	}

	delete(h.env, "CLICOLOR_FORCE")
	h.admin.pairings = h.admin.pairings[:1]
	if _, out, _ := h.runSplit(nil, "devices"); !strings.HasSuffix(out, "Approve it with falar devices approve "+waitingA.String()+".\n") {
		t.Fatalf("one waiting:\n%s", out)
	}
}

// TestDevicesWithoutPairings: when the relay cannot list the waiting
// devices, the devices still show and the command succeeds.
func TestDevicesWithoutPairings(t *testing.T) {
	h := devicesHarness(t)
	h.admin.pairingsErr = errors.New("relay down")
	code, out, errOut := h.runSplit(nil, "devices")
	if code != 0 || !strings.Contains(out, "laptop") || strings.Contains(out, "Waiting") ||
		errOut != "falar: the devices waiting for approval could not be listed: relay down\n" {
		t.Fatalf("exit %d, stderr %q:\n%s", code, errOut, out)
	}
	code, out, _ = h.runSplit(nil, "devices", "--json")
	if code != 0 || !strings.Contains(out, `"waiting": null`) {
		t.Fatalf("json: exit %d:\n%s", code, out)
	}
	checkJSON(t, out)
}

func TestRotationsActivityGolden(t *testing.T) {
	h := devicesHarness(t)
	at := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	h.admin.rotations = []daemon.RotationInfo{
		{Seq: 3, Time: at, LinkHash: chain.Hash{7}, EncHash: devicekey.EncHash{1}},
		{Seq: 12, Time: testNow.Add(-5 * time.Hour), NotAccepted: true, SignedHere: true},
	}
	h.admin.activity = daemon.ActivityReport{SentSince: at.Add(-24 * time.Hour), AsOf: testNow,
		Days: []daemon.ActivityDay{
			{Day: at.Add(-24 * time.Hour).Truncate(24 * time.Hour), SignedTo: 1, Incomplete: true},
			{Day: at.Truncate(24 * time.Hour), SignedTo: 3, AcceptedFrom: 12},
		}}
	for name, args := range map[string][]string{
		"rotations": {"devices", "rotations", "laptop"}, "activity": {"devices", "activity", "desk"},
	} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkGolden(t, name, out)
	}
	h.env["CLICOLOR_FORCE"] = "1"
	for name, args := range map[string][]string{
		"rotations.json": {"devices", "rotations", "laptop", "--json"}, "activity.json": {"devices", "activity", "desk", "--json"},
	} {
		code, out, errOut := h.runSplit(nil, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		checkJSON(t, out)
		checkGolden(t, name, out)
	}
	// Another device's rotations say nothing of where they were signed.
	_, out, _ := h.runSplit(nil, "devices", "rotations", "desk", "--json")
	if !strings.Contains(out, `"signed_here": null`) || !strings.Contains(out, `"this_device": false`) {
		t.Fatalf("other device:\n%s", out)
	}

	delete(h.env, "CLICOLOR_FORCE")
	if code, _, errOut := h.runSplit(nil, "devices", "activity", "desk", "--json", "--entries"); code != 2 ||
		!strings.HasPrefix(errOut, "falar: --json does not go with --entries\n") {
		t.Fatalf("json with entries: exit %d, %s", code, errOut)
	}
	h.admin.rotations, h.admin.activity.Days = nil, nil
	if _, out, _ := h.runSplit(nil, "devices", "rotations", "desk"); out != "\"desk\" ("+shortID(deskID.String())+") has no key rotations.\n" {
		t.Fatalf("no rotations:\n%s", out)
	}
	if _, out, _ := h.runSplit(nil, "devices", "activity", "desk"); out != "No envelopes with \"desk\" ("+shortID(deskID.String())+") are recorded.\n" {
		t.Fatalf("no activity:\n%s", out)
	}
	// A revoked device is named by its full ID.
	gone := devicekey.ID{0x55}
	if code, out, errOut := h.runSplit(nil, "devices", "rotations", gone.String()); code != 0 || !strings.HasPrefix(out, shortID(gone.String())+" has") {
		t.Fatalf("revoked device: exit %d, %s\n%s", code, errOut, out)
	}
}

func TestRevokeAsks(t *testing.T) {
	h := devicesHarness(t)
	desk := "Device \"desk\" (" + shortID(deskID.String()) + "), added 2026-12-06 12:58\n"
	ask := "Revoke device \"desk\" (" + shortID(deskID.String()) + ")? [y/N] "
	for _, answer := range []string{"", "n"} {
		h.term.answer(answer)
		code, out := h.run(nil, "devices", "revoke", "desk")
		if code != 1 || len(h.admin.revoked) != 0 || !strings.Contains(out, "nothing was changed") || h.term.output() != desk+ask {
			t.Fatalf("answer %q: exit %d, revoked %v:\n%s\nterminal:\n%s", answer, code, h.admin.revoked, out, h.term.output())
		}
	}
	// Type-ahead is dropped before the question.
	h.term = &fakeTerm{typeahead: []string{"y"}}
	if code, _ := h.run(nil, "devices", "revoke", "desk"); code != 1 || len(h.admin.revoked) != 0 {
		t.Fatalf("type-ahead answered: exit %d, revoked %v", code, h.admin.revoked)
	}
	if got := h.term.events; len(got) != 2 || got[0] != "flush" || got[1] != "read" {
		t.Fatalf("terminal events %v", got)
	}
	h.term.answer("y")
	code, out := h.run(nil, "devices", "revoke", short(deskID.String(), 5))
	if code != 0 || len(h.admin.revoked) != 1 || h.admin.revoked[0] != deskID ||
		h.term.output() != desk+ask+"Device \"desk\" ("+shortID(deskID.String())+") was revoked.\n" {
		t.Fatalf("exit %d, revoked %v:\n%s\nterminal:\n%s", code, h.admin.revoked, out, h.term.output())
	}

	h = devicesHarness(t)
	h.term.answer("")
	if code, _ := h.run(nil, "devices", "revoke", "laptop"); code != 1 || len(h.admin.revoked) != 0 ||
		!strings.Contains(h.term.output(), "\nThis is the device you are on: falar stops working here once it is revoked.\nRevoke device ") {
		t.Fatalf("self: exit %d:\n%s", code, h.term.output())
	}

	h = devicesHarness(t)
	h.noTerm = true
	if code, out := h.run(nil, "devices", "revoke", "desk"); code != 1 || !strings.Contains(out, daemon.TextRefused) || len(h.admin.revoked) != 0 {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}

	// An ambiguous prefix names nothing and asks nothing.
	h = devicesHarness(t)
	twin := deskID
	twin[6] = 0xff
	h.admin.devices = append(h.admin.devices, daemon.DeviceInfo{ID: twin, Name: "desk2", Kind: "device", AddedAt: testNow})
	code, out = h.run(nil, "devices", "revoke", short(deskID.String(), 5))
	if code != 1 || len(h.admin.revoked) != 0 || h.term.output() != "" || !strings.Contains(out, " matches 2 devices:\n") {
		t.Fatalf("ambiguous: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
	// With a device whose ID shares the first 8 characters, the block and
	// the question show as many as tell them apart.
	h.term.answer("")
	h.run(nil, "devices", "revoke", "desk2")
	n := idLen(deskID.String(), twin.String())
	if n <= shortLen || !strings.Contains(h.term.output(), "Device \"desk2\" ("+short(twin.String(), n)+"), added ") ||
		!strings.Contains(h.term.output(), "Revoke device \"desk2\" ("+short(twin.String(), n)+")? ") {
		t.Fatalf("long ID (%d):\n%s", n, h.term.output())
	}
}

func TestApproveBinding(t *testing.T) {
	h := devicesHarness(t)
	h.admin.approving = daemon.Approving{SAS: "482913", JoinerName: "beta", JoinerID: waitingB}
	for _, arg := range []string{short(waitingB.String(), 4), short(waitingB.String(), 15), "beta"} {
		code, out := h.run(nil, "devices", "approve", arg)
		if code != 1 || len(h.admin.approved) != 0 || !strings.Contains(out, "give the full ID the new device printed") {
			t.Fatalf("%q: exit %d, approved %v:\n%s", arg, code, h.admin.approved, out)
		}
	}
	for _, arg := range []string{short(waitingB.String(), 16), waitingB.String()} {
		h = devicesHarness(t)
		h.admin.approving = daemon.Approving{SAS: "482913", JoinerName: "beta", JoinerID: waitingB}
		h.term.answer("y")
		code, out := h.run(nil, "devices", "approve", arg)
		if code != 0 || len(h.admin.approved) != 1 || h.admin.approved[0] != "p2" ||
			!strings.Contains(h.term.output(), "\nDevice ID    "+waitingB.String()+"\n") {
			t.Fatalf("%q: exit %d, approved %v:\n%s", arg, code, h.admin.approved, out)
		}
	}
	// Two waiting entries for one device ID are never told apart by order.
	h = devicesHarness(t)
	h.admin.pairings[1].JoinerDevice = waitingA
	code, out := h.run(nil, "devices", "approve", waitingA.String())
	if code != 1 || len(h.admin.approved) != 0 || !strings.Contains(out, "2 waiting devices have the ID ") {
		t.Fatalf("same ID twice: exit %d, approved %v:\n%s", code, h.admin.approved, out)
	}
	// Without an argument and several waiting, the full IDs are listed.
	h = devicesHarness(t)
	code, out = h.run(nil, "devices", "approve")
	if code != 2 || !strings.Contains(out, "\n"+waitingA.String()+"  ") || !strings.Contains(out, "\n"+waitingB.String()+"  ") {
		t.Fatalf("several: exit %d:\n%s", code, out)
	}
}

func TestApproveReadsTerminalOnly(t *testing.T) {
	const id = "p1"
	setup := func() *harness {
		h := devicesHarness(t)
		h.admin.pairings = h.admin.pairings[:1]
		h.admin.approving = daemon.Approving{SAS: "482913", JoinerName: "beta", JoinerID: waitingA}
		return h
	}
	want := "Code         482913\nDevice name  \"\u2068beta\u2069\"\nDevice ID    " + waitingA.String() +
		"\nHas the new device accepted the code? [y/N] "
	h := setup()
	h.term.typeahead = []string{"y"}
	code, out := h.run(strings.NewReader("y\ny\n"), "devices", "approve")
	if code != 1 || len(h.admin.confirmed) != 0 || !slices.Equal(h.admin.aborted, []string{id}) || !strings.Contains(out, "the approval was cancelled") {
		t.Fatalf("a y on standard input: exit %d, confirmed %v, aborted %v:\n%s", code, h.admin.confirmed, h.admin.aborted, out)
	}
	if got := h.term.output(); got != want+"\n" || strings.Contains(out, "482913") {
		t.Fatalf("terminal:\n%q\nwant\n%q\noutput:\n%s", got, want, out)
	}

	h = setup()
	h.term.answer("y")
	code, out = h.run(nil, "devices", "approve")
	if code != 0 || out != "" || !slices.Equal(h.admin.confirmed, []string{id}) || !slices.Equal(h.admin.codes, []string{h.admin.approving.SAS}) || len(h.admin.aborted) != 0 {
		t.Fatalf("a y on the terminal: exit %d, confirmed %v:\n%s", code, h.admin.confirmed, out)
	}
	if got := h.term.output(); got != want+"Device \"beta\" ("+shortID(waitingA.String())+") was added.\n" {
		t.Fatalf("terminal:\n%q", got)
	}
}

func TestApproveNeedsTerminal(t *testing.T) {
	h := devicesHarness(t)
	h.noTerm = true
	code, out := h.run(strings.NewReader("y\n"), "devices", "approve", waitingA.String())
	if code != 1 || !strings.Contains(out, daemon.TextRefused) || len(h.admin.approved)+len(h.admin.aborted) != 0 {
		t.Fatalf("exit %d, approved %v:\n%s", code, h.admin.approved, out)
	}
}

func TestRevokeListsEnrolled(t *testing.T) {
	h := devicesHarness(t)
	for i, d := range h.admin.devices {
		if d.ID == phoneID {
			h.admin.devices[i].EnrolledBy = deskID
		}
	}
	h.term.answer("")
	code, _ := h.run(nil, "devices", "revoke", "desk")
	desk := "\"desk\" (" + shortID(deskID.String()) + ")"
	want := "Device " + desk + ", added 2026-12-06 12:58\n" +
		"Devices added through its enrollment keys stay active after the revoke:\n  \"phone\" (" + shortID(phoneID.String()) + ")\n" +
		"Revoke device " + desk + "? [y/N] "
	if code != 1 || len(h.admin.revoked) != 0 || h.term.output() != want {
		t.Fatalf("exit %d, terminal:\n%q\nwant\n%q", code, h.term.output(), want)
	}
}

// TestMissedRemovalNamesDevice: the footer's command names the device the
// note is about, by its ID when its name names another one too.
func TestMissedRemovalNamesDevice(t *testing.T) {
	h := devicesHarness(t)
	h.admin.devices = append(h.admin.devices, daemon.DeviceInfo{ID: devicekey.ID{0x31, 0x99}, Name: "Old Desk", Kind: "device"})
	_, out, _ := h.runSplit(nil, "devices")
	if !strings.Contains(out, "falar devices show "+shortID(oldID.String())+" has the details.") {
		t.Fatalf("footer:\n%s", out)
	}
}

func TestKeptTableIDLength(t *testing.T) {
	c := &CLI{Now: func() time.Time { return testNow }, Location: time.UTC}
	a, b := devicekey.ID{1, 2, 3, 4, 5, 6}, devicekey.ID{1, 2, 3, 4, 5, 7}
	all := []chain.Entry{{ID: a, Name: "a"}, {ID: b, Name: "b"}}
	n := idLen(a.String(), b.String())
	got := c.keptTable(all, all[1:]).render(styles{})
	if n <= shortLen || !strings.Contains(got, "\n"+short(b.String(), n)+"  b") {
		t.Fatalf("length %d:\n%s", n, got)
	}
}
