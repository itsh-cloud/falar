package mcpserver

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
)

func newTestBox() (*stateBox, *time.Time) {
	now := time.Unix(1000, 0)
	b := newStateBox(func() time.Time { return now })
	b.prepared("op1")
	return b, &now
}

func opState() dialogState {
	return dialogState{Op: "op1", Step: 1, Tool: toolLinkChange, Kind: daemon.OpLinkInvite, Exp: 1600}
}

func TestStateRoundTrip(t *testing.T) {
	b, _ := newTestBox()
	got, err := b.open(b.seal(opState()), toolLinkChange)
	if got.Nonce == "" {
		t.Error("no nonce")
	}
	got.Nonce = ""
	if err != nil || got != opState() {
		t.Fatalf("open = %+v, %v", got, err)
	}
}

func TestStateRefusals(t *testing.T) {
	b, now := newTestBox()
	refused := func(what, s, tool string, want error) {
		t.Helper()
		if st, err := b.open(s, tool); !errors.Is(err, want) || want == errState && st != (dialogState{}) {
			t.Errorf("%s: %+v, %v", what, st, err)
		}
	}
	good := b.seal(opState())
	body, mac, _ := strings.Cut(good, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(mac)
	raw[0] ^= 1
	refused("a changed MAC", body+"."+base64.RawURLEncoding.EncodeToString(raw), toolLinkChange, errState)
	changed, _ := base64.RawURLEncoding.DecodeString(body)
	changed = []byte(strings.Replace(string(changed), `"step":1`, `"step":2`, 1))
	refused("a changed step", base64.RawURLEncoding.EncodeToString(changed)+"."+mac, toolLinkChange, errState)
	refused("no MAC", body, toolLinkChange, errState)
	refused("nothing", "", toolLinkChange, errState)
	refused("another tool", good, "falar_device_change", errState)
	other := opState()
	other.Op = "op2"
	refused("an operation not prepared here", b.seal(other), toolLinkChange, errState)
	foreign, _ := newTestBox()
	refused("a state of another process", foreign.seal(opState()), toolLinkChange, errState)

	if _, err := b.open(good, toolLinkChange); err != nil {
		t.Fatalf("the untouched state: %v", err)
	}
	refused("a state opened before", good, toolLinkChange, errState)

	late := b.seal(opState())
	*now = time.Unix(1600, 0)
	refused("an expired state", late, toolLinkChange, errStateExpired)
	refused("an expired state again", late, toolLinkChange, errState)
}

func TestStateCarriesNoSecret(t *testing.T) {
	b, _ := newTestBox()
	body, _, _ := strings.Cut(b.seal(opState()), ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if keys := slices.Sorted(maps.Keys(m)); !slices.Equal(keys, []string{"exp", "kind", "nonce", "op", "step", "tool"}) {
		t.Fatalf("the state holds %v", keys)
	}
}
