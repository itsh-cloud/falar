package cli

import (
	"strings"
	"testing"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

func mustDevID(t *testing.T, s string) devicekey.ID {
	t.Helper()
	id, err := devicekey.ParseID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestResolve(t *testing.T) {
	items := []candidate{
		{id: "0123456789abcdef", name: "acme", named: true},
		{id: "0123456799abcdef", name: "globex", named: true},
		{id: "acme1234ffffffff", name: "initech", named: true},
		{id: "fedcba9876543210", name: "old", named: false},
	}
	for arg, want := range map[string]int{
		"0123456789abcdef": 0,  // full ID
		"acme":             -1, // a name and another item's prefix
		"globex":           1,
		"01234567":         -1, // ambiguous prefix
		"012345678":        0,
		"acme1":            2,
		"fedc":             3, // an unnamed item by prefix
		"old":              -1,
		"FEDC":             -1, // IDs match as given
		"012":              -1, // too short
	} {
		got, err := resolve(arg, kindLink, items)
		if got != want || (want < 0) != (err != nil) {
			t.Errorf("%q: %d, %v; want %d", arg, got, err, want)
		}
	}
	_, err := resolve("01234567", kindLink, items)
	if got := err.Error(); got != "\"01234567\" matches 2 links:\n  012345678  acme\n  012345679  globex\nGive more of the ID." {
		t.Errorf("ambiguous prefix:\n%s", got)
	}
	_, err = resolve("acme", kindLink, items)
	if got := err.Error(); got != `"acme" is the label of link 01234567 and an ID prefix of link acme1234; give the full ID` {
		t.Errorf("name and prefix:\n%s", got)
	}
	_, err = resolve("012", kindLink, items)
	if got := err.Error(); got != `no link matches "012"; an ID prefix needs 4 or more characters` {
		t.Errorf("too short:\n%s", got)
	}
	_, err = resolve("0000", kindLink, items)
	if got := err.Error(); got != `no link matches "0000"` {
		t.Errorf("no match:\n%s", got)
	}
}

func TestResolveDuplicateNames(t *testing.T) {
	a, b := mustDevID(t, "oriaaaaaaaaaaaaaaaaaaaaaaa"), mustDevID(t, "orbaaaaaaaaaaaaaaaaaaaaaaa")
	devs := []daemon.DeviceInfo{{ID: a, Name: "ori"}, {ID: b, Name: "ori"}}
	_, err := resolveDevice("ori", devs, false)
	if err == nil || err.Error() != "\"ori\" is the name of 2 devices:\n  oriaaaaa  ori\n  orbaaaaa  ori\nGive the ID instead." {
		t.Errorf("devices: %v", err)
	}
	if d, err := resolveDevice("orba", devs, false); err != nil || d.ID != b {
		t.Errorf("device by prefix: %v %v", d.ID, err)
	}

	links := []daemon.LinkInfo{
		{ID: "11111111111111111111111111111111", Label: "acme", State: daemon.LinkActive},
		{ID: "22222222222222222222222222222222", Label: "acme", State: daemon.LinkInvited},
		{ID: "33333333333333333333333333333333", Label: "acme", State: daemon.LinkEnded},
	}
	_, err = resolveLink("acme", links)
	if err == nil || !strings.HasPrefix(err.Error(), "\"acme\" is the label of 2 links:\n  11111111  acme\n  22222222  acme\n") {
		t.Errorf("links: %v", err)
	}
	if l, err := resolveLink("acme", links[1:]); err != nil || l.ID != links[1].ID {
		t.Errorf("an ended link's label still names it: %v %v", l.ID, err)
	}

	live := []daemon.LinkSession{{ID: "s1aaaaaa", Name: "dev/proj"}, {ID: "s2aaaaaa", Name: "dev/proj"}}
	_, err = resolveSession("dev/proj", live)
	if err == nil || !strings.HasPrefix(err.Error(), "\"dev/proj\" is the name of 2 live sessions on this device:") {
		t.Errorf("sessions: %v", err)
	}
	if _, err := resolveSession("dev/x", live); err == nil || err.Error() != `no live session on this device matches "dev/x"` {
		t.Errorf("no session: %v", err)
	}
}

func TestResolveDeviceUnlisted(t *testing.T) {
	listed, gone := mustDevID(t, "laptopaaaaaaaaaaaaaaaaaaaa"), mustDevID(t, "goneaaaaaaaaaaaaaaaaaaaaaa")
	devs := []daemon.DeviceInfo{{ID: listed, Name: "laptop"}}
	if d, err := resolveDevice(gone.String(), devs, true); err != nil || d.ID != gone {
		t.Errorf("unlisted full ID: %v %v", d.ID, err)
	}
	if _, err := resolveDevice(gone.String(), devs, false); err == nil {
		t.Error("unlisted full ID passed without unlisted")
	}
	if _, err := resolveDevice("gone", devs, true); err == nil {
		t.Error("unlisted prefix passed")
	}
}

func TestResolvePendingByIDOnly(t *testing.T) {
	a, b := mustDevID(t, "betaaaaaaaaaaaaaaaaaaaaaaa"), mustDevID(t, "betbaaaaaaaaaaaaaaaaaaaaaa")
	pend := []api.PairingSummary{{ID: "p1", JoinerDevice: a}, {ID: "p2", JoinerDevice: b}}
	if p, err := resolvePending("betbaaaaaaaaaaaa", pend); err != nil || p.ID != "p2" {
		t.Errorf("by prefix: %v %v", p.ID, err)
	}
	if p, err := resolvePending(a.String(), pend); err != nil || p.ID != "p1" {
		t.Errorf("by ID: %v %v", p.ID, err)
	}
	if _, err := resolvePending("betbaaaaaaaaaaa", pend); err == nil || !strings.Contains(err.Error(), "too short to name a waiting device") {
		t.Errorf("15 characters: %v", err)
	}
	_, err := resolvePending("betaaaaaaaaaaaaa", []api.PairingSummary{{JoinerDevice: a}, {JoinerDevice: mustDevID(t, "betaaaaaaaaaaaaaaaaaaaaaae")}})
	if err == nil || !strings.HasPrefix(err.Error(), "\"betaaaaaaaaaaaaa\" matches 2 waiting devices:\n") {
		t.Errorf("ambiguous: %v", err)
	}
}

func TestResolveLookAlikeNames(t *testing.T) {
	a, b := mustDevID(t, "oriaaaaaaaaaaaaaaaaaaaaaaa"), mustDevID(t, "orbaaaaaaaaaaaaaaaaaaaaaaa")
	for _, other := range []string{"Desk", "desk\u0301", " desk\u00a0", "desk\ufe0f", "DESK\u20dd"} {
		devs := []daemon.DeviceInfo{{ID: a, Name: "desk"}, {ID: b, Name: other}}
		if _, err := resolveDevice("desk", devs, false); err == nil || !strings.Contains(err.Error(), "is the name of 2 devices:") {
			t.Errorf("%q: %v", other, err)
		}
	}
	for _, other := range []string{"laptop\u3164", "laptop\U000E0080", "laptop\u2800", "\ufe00 laptop"} {
		devs := []daemon.DeviceInfo{{ID: a, Name: "laptop"}, {ID: b, Name: other}}
		if _, err := resolveDevice("laptop", devs, false); err == nil || !strings.Contains(err.Error(), "is the name of 2 devices:") {
			t.Errorf("%q: %v", other, err)
		}
	}
	devs := []daemon.DeviceInfo{{ID: a, Name: "my  desk"}}
	if d, err := resolveDevice("My\u2003Desk", devs, false); err != nil || d.ID != a {
		t.Errorf("folded match: %v", err)
	}
}

// TestResolveIDIsNoName: an argument that is a whole ID never matches a
// name.
func TestResolveIDIsNoName(t *testing.T) {
	a, b := mustDevID(t, "oriaaaaaaaaaaaaaaaaaaaaaaa"), mustDevID(t, "orbaaaaaaaaaaaaaaaaaaaaaaa")
	if _, err := resolveDevice(b.String(), []daemon.DeviceInfo{{ID: a, Name: b.String()}}, false); err == nil {
		t.Error("a device ID matched a device's name")
	}
	links := []daemon.LinkInfo{{ID: "11111111111111111111111111111111", Label: "22222222222222222222222222222222", State: daemon.LinkActive}}
	if _, err := resolveLink("22222222222222222222222222222222", links); err == nil {
		t.Error("a link ID matched a label")
	}
	live := []daemon.LinkSession{{ID: "33333333333333333333333333333333", Name: "44444444444444444444444444444444"}}
	if _, err := resolveSession("44444444444444444444444444444444", live); err == nil {
		t.Error("a session ID matched a name")
	}
}
