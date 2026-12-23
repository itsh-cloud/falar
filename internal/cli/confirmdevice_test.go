package cli

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
)

// deviceOpHarness has one device operation of kind waiting under D-K7Q2.
func deviceOpHarness(t *testing.T, kind string) *harness {
	t.Helper()
	h := devicesHarness(t)
	v := opHarness(t, kind).admin.ops[0]
	v.Code, v.HolderName, v.HolderDir = "D-K7Q2", "", ""
	if kind == daemon.OpDeviceApprove {
		v.Facts = []daemon.OpFact{{Label: "Device ID", Value: waitingA.String()}, {Label: "Devices waiting", Value: "2"}}
		v.Proposed = daemon.OpParams{}
		h.admin.opResult = daemon.OpResult{Approving: &daemon.Approving{SAS: "482913", JoinerName: "beta", JoinerID: waitingA},
			Approved: &daemon.Approved{DeviceID: waitingA}}
	} else {
		v.Facts = []daemon.OpFact{{Label: "Device ID", Value: deskID.String()}, {Label: "This device", Value: "no"}}
		v.Chosen = []daemon.OpFact{{Label: "Name the device gave itself", Value: "desk"}}
		v.Proposed = daemon.OpParams{Device: deskID.String()}
		h.admin.opResult = daemon.OpResult{Revoked: &daemon.Revoked{Seq: 4}}
	}
	h.admin.ops = []daemon.OpView{v}
	return h
}

func TestConfirmDeviceApprove(t *testing.T) {
	asked := opHead("Approve a new device", "Device ID: "+waitingA.String()+"\n", "Devices waiting: 2\n") +
		"Compare the ID with the line \"This device:\" on the new machine.\n" +
		"Say no unless you just ran falar login on a machine in front of you.\n" +
		"Start the approval? [y/N] "
	shown := asked + "Code         482913\nDevice name  \"\u2068beta\u2069\"\nDevice ID    " + waitingA.String() + "\n" +
		"Has the new device accepted the code? [y/N] "
	steps := func(accepted bool) []opAnswer {
		return []opAnswer{{opID, daemon.OpConfirm{Digest: "d1", Step: 1}}, {opID, daemon.OpConfirm{Digest: "d1", Step: 2, Accepted: accepted, SAS: "482913"}}}
	}
	h := deviceOpHarness(t, daemon.OpDeviceApprove)
	h.term.answer("y", "y")
	code, out := h.run(nil, "confirm", "d-k7q2")
	if want := shown + "Device \"beta\" (" + shortID(waitingA.String()) + ") was added.\n"; code != 0 || out != "" || h.term.output() != want {
		t.Fatalf("exit %d:\n%s\nterminal:\n%q\nwant\n%q", code, out, h.term.output(), want)
	}
	if !reflect.DeepEqual(h.admin.confirms, steps(true)) {
		t.Fatalf("confirms %+v", h.admin.confirms)
	}

	// Both at the second question.
	interrupted := func(h *harness) (int, string) {
		ctx, cancel := context.WithCancel(context.Background())
		h.term.onRead = func() error {
			if len(h.admin.confirms) == 0 {
				return nil
			}
			cancel()
			return ctx.Err()
		}
		h.term.answer("y")
		return h.runCtx(ctx, nil, "confirm", "D-K7Q2")
	}
	typedAhead := func(h *harness) (int, string) {
		h.term.onRead = func() error {
			if len(h.admin.confirms) == 0 { // one answers the first question
				h.term.typeahead = []string{"y", "y"}
			}
			return nil
		}
		return h.run(strings.NewReader("y\ny\n"), "confirm", "D-K7Q2")
	}
	for what, run := range map[string]func(*harness) (int, string){"typed ahead": typedAhead, "interrupted": interrupted} {
		h := deviceOpHarness(t, daemon.OpDeviceApprove)
		code, out := run(h)
		if code == 0 || strings.Contains(out, "482913") || h.term.output() != shown+"\n" || !reflect.DeepEqual(h.admin.confirms, steps(false)) {
			t.Errorf("%s: exit %d, confirms %+v:\n%s\nterminal:\n%q", what, code, h.admin.confirms, out, h.term.output())
		}
	}

	// Without a yes to the first question nothing starts, and a no declines.
	h = deviceOpHarness(t, daemon.OpDeviceApprove)
	h.term.typeahead = []string{"y"}
	if code, out := h.run(nil, "confirm", "D-K7Q2"); code != 1 || h.term.output() != asked || len(h.admin.confirms) != 0 || !slices.Equal(h.admin.declines, []string{opID}) {
		t.Fatalf("a no: exit %d, confirms %+v, declines %v:\n%s\nterminal:\n%q", code, h.admin.confirms, h.admin.declines, out, h.term.output())
	}
	h = deviceOpHarness(t, daemon.OpDeviceApprove)
	h.term.onRead = func() error { return errors.New("the terminal is gone") }
	if code, _ := h.run(nil, "confirm", "D-K7Q2"); code != 1 || len(h.admin.confirms)+len(h.admin.declines) != 0 {
		t.Fatalf("without an answer: exit %d, %+v %v", code, h.admin.confirms, h.admin.declines)
	}

	// A first step that fails shows no code and asks nothing more.
	h = deviceOpHarness(t, daemon.OpDeviceApprove)
	h.term.answer("y")
	h.admin.confirmErr = &daemonclient.Error{Status: http.StatusConflict, Text: "the pairing was aborted"}
	if code, out := h.run(nil, "confirm", "D-K7Q2"); code != 1 || out != "falar: the pairing was aborted\n" || h.term.lines != 1 || len(h.admin.confirms) != 1 ||
		strings.Contains(h.term.output(), "Code") {
		t.Fatalf("a failed start: exit %d:\n%s\nterminal:\n%s", code, out, h.term.output())
	}
}

func TestConfirmDeviceRevoke(t *testing.T) {
	desk := "\"desk\" (" + shortID(deskID.String()) + ")"
	shown := opHead("Revoke a device", "Device ID: "+deskID.String()+"\n", "This device: no\n", "Name the device gave itself: \"desk\"\n") +
		"Device " + desk + ", added 2026-12-06 12:58\n" +
		"Devices added through its enrollment keys stay active after the revoke:\n  \"phone\" (" + shortID(phoneID.String()) + ")\n" +
		"Revoke device " + desk + "? [y/N] "
	for _, yes := range []bool{true, false} {
		h := deviceOpHarness(t, daemon.OpDeviceRevoke)
		for i, d := range h.admin.devices {
			if d.ID == phoneID {
				h.admin.devices[i].EnrolledBy = deskID
			}
		}
		if yes {
			h.term.answer("y")
		} else {
			h.term.typeahead = []string{"y"}
		}
		code, out := h.run(nil, "confirm", "D-K7Q2")
		if len(h.admin.revoked) != 0 {
			t.Fatalf("revoked past the operation: %v", h.admin.revoked)
		}
		if yes {
			if code != 0 || out != "" || h.term.output() != shown+"Device "+desk+" was revoked.\n" || len(h.admin.declines) != 0 ||
				!reflect.DeepEqual(h.admin.confirms, []opAnswer{{opID, daemon.OpConfirm{Digest: "d1"}}}) {
				t.Errorf("yes: exit %d, confirms %+v:\n%s\nterminal:\n%q\nwant\n%q", code, h.admin.confirms, out, h.term.output(), shown)
			}
		} else if code != 1 || h.term.output() != shown || len(h.admin.confirms) != 0 || !slices.Equal(h.admin.declines, []string{opID}) {
			t.Errorf("no: exit %d, confirms %+v, declines %v:\n%s\nterminal:\n%q", code, h.admin.confirms, h.admin.declines, out, h.term.output())
		}
	}

	h := deviceOpHarness(t, daemon.OpDeviceRevoke)
	h.admin.ops[0].Proposed.Device = thisID(h)
	h.term.answer("")
	h.run(nil, "confirm", "D-K7Q2")
	if !strings.Contains(h.term.output(), "\nThis is the device you are on: falar stops working here once it is revoked.\n") {
		t.Fatalf("this device:\n%s", h.term.output())
	}
	h = deviceOpHarness(t, daemon.OpDeviceRevoke)
	h.term.onRead = func() error { return errors.New("the terminal is gone") }
	if code, _ := h.run(nil, "confirm", "D-K7Q2"); code != 1 || len(h.admin.confirms)+len(h.admin.declines) != 0 {
		t.Fatalf("without an answer: exit %d, %+v %v", code, h.admin.confirms, h.admin.declines)
	}
}

func thisID(h *harness) string {
	d, _ := thisDevice(h.admin.devices)
	return d.ID.String()
}
