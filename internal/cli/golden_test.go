package cli

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// testNow is the time golden output is rendered at, in UTC.
var testNow = time.Date(2026, 12, 20, 22, 40, 0, 0, time.UTC)

// checkGolden compares got with testdata/name.golden, which -update
// rewrites.
func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	golden := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("output differs from %s:\n%s", golden, got)
	}
}

// Devices of the golden fixtures: this device, another and a recovery key.
var (
	laptopID   = devicekey.ID{0x59, 0x3a, 0x1c, 0x7e, 0x22, 0x10, 0x05}
	deskID     = devicekey.ID{0x12, 0x45, 0xbf, 0x0a, 0x91, 0x33, 0x08}
	phoneID    = devicekey.ID{0x02, 0x02}
	recoveryID = devicekey.ID{0xe7, 0x9c, 0x44, 0x01, 0x6d}
)

func before(d time.Duration) *time.Time {
	t := testNow.Add(-d)
	return &t
}

// fixturePeers are sessions of this device and of another, a few of them
// offline.
func fixturePeers() []daemon.Peer {
	return []daemon.Peer{
		{ID: "dacf84ce0b6e4f6a8c2d1e9f7a3b5c40", Name: "laptop/tools", Machine: "laptop", DeviceID: laptopID, Harness: "claude-code",
			Status: api.StatusIdle, Self: true, LastSeenAt: before(20 * time.Minute)},
		{ID: "5e7a0c3b9d214f88a6e1b2c3d4e5f607", Name: "desk/build", Machine: "desk", DeviceID: deskID, Harness: "codex",
			Status: api.StatusActive, LastSeenAt: before(3 * time.Minute)},
		{ID: "08ef09e766867516fb06839466484667", Name: "laptop/api", Machine: "laptop", DeviceID: laptopID, Harness: "claude-code",
			Status: api.StatusActive, Self: true, LastSeenAt: before(2 * time.Second)},
		{ID: "9f00aa11bb22cc33dd44ee55ff667788", Name: "desk/old", Machine: "desk", DeviceID: deskID, Harness: "claude-code",
			Status: api.StatusOffline, LastSeenAt: before(10 * 24 * time.Hour)},
		{ID: "ac397e40c1d2e3f405162738495a6b7c", Name: "laptop/web", Machine: "laptop", DeviceID: laptopID, Harness: "claude-code",
			Status: api.StatusIdle, Self: true, LastSeenAt: before(25 * time.Hour)},
		{ID: "11bf56bd0f1e2d3c4b5a69788796a5b4", Name: "laptop/web", Machine: "laptop", DeviceID: laptopID, Harness: "codex",
			Status: api.StatusIdle, Self: true, LastSeenAt: before(18 * time.Minute)},
		{ID: "475354f5e6d7c8b9a0f1e2d3c4b5a697", Name: "laptop/scratch", Machine: "laptop", DeviceID: laptopID, Harness: "codex",
			Status: api.StatusOffline, Self: true, LastSeenAt: before(50 * time.Hour)},
	}
}
