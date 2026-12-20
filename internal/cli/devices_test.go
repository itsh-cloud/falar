package cli

import (
	"errors"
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
	if _, out, _ := h.runSplit(nil, "devices"); !strings.HasSuffix(out, "Approve it with falar devices approve "+short(waitingA.String(), shortLen)+".\n") {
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
	if _, out, _ := h.runSplit(nil, "devices", "rotations", "desk"); out != "desk ("+short(deskID.String(), shortLen)+") has no key rotations.\n" {
		t.Fatalf("no rotations:\n%s", out)
	}
	if _, out, _ := h.runSplit(nil, "devices", "activity", "desk"); out != "No envelopes with desk ("+short(deskID.String(), shortLen)+") are recorded.\n" {
		t.Fatalf("no activity:\n%s", out)
	}
	// A revoked device is named by its full ID.
	gone := devicekey.ID{0x55}
	if code, out, errOut := h.runSplit(nil, "devices", "rotations", gone.String()); code != 0 || !strings.HasPrefix(out, short(gone.String(), shortLen)+" has") {
		t.Fatalf("revoked device: exit %d, %s\n%s", code, errOut, out)
	}
}

func TestRevokeAsks(t *testing.T) {
	h := devicesHarness(t)
	desk := "Device \"desk\" (" + short(deskID.String(), shortLen) + ")\n"
	for _, answer := range []string{"", "n"} {
		h.term.answer(answer)
		code, out := h.run(nil, "devices", "revoke", "desk")
		if code != 1 || len(h.admin.revoked) != 0 || !strings.Contains(out, "nothing was changed") ||
			h.term.output() != desk+"Revoke this device? [y/N] " {
			t.Fatalf("answer %q: exit %d, revoked %v:\n%s\nterminal:\n%s", answer, code, h.admin.revoked, out, h.term.output())
		}
	}
	h.term.answer("y")
	code, out := h.run(nil, "devices", "revoke", short(deskID.String(), 5))
	if code != 0 || len(h.admin.revoked) != 1 || h.admin.revoked[0] != deskID ||
		h.term.output() != desk+"Revoke this device? [y/N] Device \"desk\" ("+short(deskID.String(), shortLen)+") was revoked.\n" {
		t.Fatalf("exit %d, revoked %v:\n%s\nterminal:\n%s", code, h.admin.revoked, out, h.term.output())
	}

	h = devicesHarness(t)
	h.term.answer("")
	if code, _ := h.run(nil, "devices", "revoke", "laptop"); code != 1 || len(h.admin.revoked) != 0 ||
		!strings.Contains(h.term.output(), "\nThis is the device you are on: falar stops working here once it is revoked.\nRevoke this device? ") {
		t.Fatalf("self: exit %d:\n%s", code, h.term.output())
	}

	h = devicesHarness(t)
	h.noTerm = true
	if code, out := h.run(nil, "devices", "revoke", "desk"); code != 1 || !strings.Contains(out, errNoTerminal.Error()) || len(h.admin.revoked) != 0 {
		t.Fatalf("no terminal: exit %d:\n%s", code, out)
	}

	// An ambiguous prefix names nothing and asks nothing.
	h = devicesHarness(t)
	twin := devicekey.ID{deskID[0], deskID[1], deskID[2], deskID[3], 0xff}
	h.admin.devices = append(h.admin.devices, daemon.DeviceInfo{ID: twin, Name: "desk2", Kind: "device"})
	code, out = h.run(nil, "devices", "revoke", short(deskID.String(), 5))
	if code != 1 || len(h.admin.revoked) != 0 || h.term.output() != "" || !strings.Contains(out, " matches 2 devices:\n") {
		t.Fatalf("ambiguous: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

func TestApproveByPrefix(t *testing.T) {
	h := devicesHarness(t)
	h.admin.approving = daemon.Approving{SAS: "482913", JoinerName: "beta", JoinerID: waitingB}
	code, out := h.run(strings.NewReader("y\n"), "devices", "approve", short(waitingB.String(), 4))
	if code != 0 || len(h.admin.approved) != 1 || h.admin.approved[0] != "p2" {
		t.Fatalf("exit %d, approved %v:\n%s", code, h.admin.approved, out)
	}
	h = devicesHarness(t)
	h.admin.pairings[1].JoinerDevice = devicekey.ID{waitingA[0], waitingA[1], waitingA[2], 0x01}
	code, out = h.run(strings.NewReader("y\n"), "devices", "approve", short(waitingA.String(), 4))
	if code != 1 || len(h.admin.approved) != 0 || !strings.Contains(out, " matches 2 waiting devices:\n") {
		t.Fatalf("ambiguous: exit %d, approved %v:\n%s", code, h.admin.approved, out)
	}
	// A waiting device is never named by a name.
	if code, out := h.run(strings.NewReader("y\n"), "devices", "approve", "beta"); code != 1 || len(h.admin.approved) != 0 {
		t.Fatalf("by name: exit %d:\n%s", code, out)
	}
}
