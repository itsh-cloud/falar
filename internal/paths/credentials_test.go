package paths

import (
	"errors"
	"os"
	"strings"
	"testing"

	"falar.dev/falar/protocol/devicekey"
)

func TestCredentialsRoundTrip(t *testing.T) {
	d := Dirs{Data: t.TempDir()}
	if _, err := LoadCredentials(d); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("missing file: %v", err)
	}
	c := Credentials{Relay: "https://relay.example", Account: strings.Repeat("ab", 16), DeviceID: devicekey.ID{1},
		DeviceToken: "fdt_" + strings.Repeat("A", 43)}
	if err := SaveCredentials(d, c); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(d.CredentialsFile())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	got, err := LoadCredentials(d)
	if err != nil || got != c {
		t.Fatalf("got %+v %v", got, err)
	}

	if err := os.Chmod(d.CredentialsFile(), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentials(d); !errors.Is(err, ErrInsecureFile) {
		t.Fatalf("group-readable file: %v", err)
	}
	if err := os.Remove(d.CredentialsFile()); err != nil {
		t.Fatal(err)
	}
	other := d.Data + "/other.json"
	if err := os.WriteFile(other, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, d.CredentialsFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentials(d); !errors.Is(err, ErrInsecureFile) {
		t.Fatalf("symlink: %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	d := Dirs{Config: t.TempDir()}
	if c, err := LoadConfig(d); err != nil || c.Relay != DefaultRelay || !c.UpdateCheck {
		t.Fatalf("missing file: %+v %v", c, err)
	}
	if err := os.WriteFile(d.ConfigFile(), []byte(`{"relay":"https://relay.example"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d.ConfigFile(), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(d); err != nil || c.Relay != "https://relay.example" {
		t.Fatalf("config %+v %v", c, err)
	}
	if err := os.WriteFile(d.ConfigFile(), []byte(`{"relay":"x","wake_bypass_sessions":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(d); err != nil || !c.WakeBypassSessions {
		t.Fatalf("wake_bypass_sessions: %+v %v", c, err)
	}
	for text, want := range map[string]bool{`{"relay":"x"}`: true, `{"update_check":true}`: true, `{"update_check":false}`: false} {
		if err := os.WriteFile(d.ConfigFile(), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if c, err := LoadConfig(d); err != nil || c.UpdateCheck != want {
			t.Fatalf("%s: %+v %v", text, c, err)
		}
	}
	if err := os.WriteFile(d.ConfigFile(), []byte(`{"relay":"x","other":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(d); err == nil || c.UpdateCheck {
		t.Fatalf("an unknown field: %+v %v", c, err)
	}
	if err := os.Chmod(d.ConfigFile(), 0o666); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadConfig(d); !errors.Is(err, ErrInsecureFile) || c.UpdateCheck {
		t.Fatalf("a world-writable config: %+v %v", c, err)
	}
}
