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
	oldID      = devicekey.ID{0x77, 0x31, 0x0c}
	recoveryID = devicekey.ID{0xe7, 0x9c, 0x44, 0x01, 0x6d}
	waitingA   = devicekey.ID{0x87, 0xe3, 0x1e, 0xf7}
	waitingB   = devicekey.ID{0xb4, 0x4c, 0x0d, 0x02}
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

// fixtureLinks are links in each state, one of them ended.
func fixtureLinks() []daemon.LinkInfo {
	return []daemon.LinkInfo{
		{ID: "7c1e5a90d3b24f6e8a0b1c2d3e4f5061", Label: "bridge", Session: "laptop/api", Holder: "08ef09e766867516fb06839466484667",
			Role: daemon.LinkRoleInviter, State: daemon.LinkActive, Fingerprint: "83P48-QT3F0-5WSS4-W4K1X", FilesIn: true, FilesOut: true, Wake: true},
		{ID: "0123456789abcdef0123456789abcdef", Label: "acme", Session: "laptop/web", Role: daemon.LinkRoleInviter, State: daemon.LinkRedeemed,
			Wake: true, Unread: 3, ExpiresAt: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)},
		{ID: "ffffffffffffffffffffffffffffffff", Label: "globex", Session: "laptop/tools", Role: daemon.LinkRoleRedeemer, State: daemon.LinkEnded,
			FilesIn: true, Ended: "the other side ended it"},
		{ID: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", Label: "initech", Session: "laptop/api", Role: daemon.LinkRoleInviter, State: daemon.LinkInvited,
			ExpiresAt: time.Date(2026, 12, 21, 9, 30, 0, 0, time.UTC)},
	}
}

// fixtureProjects are projects in each state.
func fixtureProjects() []daemon.ProjectInfo {
	laptop := daemon.ProjectMachine{Member: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", Device: laptopID, Name: "laptop", Self: true, Online: true}
	desk := daemon.ProjectMachine{Member: "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", Device: deskID, Name: "desk", Online: true}
	desk2 := desk
	desk2.Member = "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3"
	old := daemon.ProjectMachine{Member: "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4", Device: oldID, Name: "old desk"}
	return []daemon.ProjectInfo{
		{ID: "3f9a6c1207b84d5e9a0b1c2d3e4f5a6b", Label: "mara", State: daemon.ProjectActive, Fingerprint: linkFP,
			Folder: "/home/ada/shop-api", Choice: daemon.ProjectWholeRepository, Wake: true, FilesOut: true,
			Machines: []daemon.ProjectMachine{laptop, desk, old}, OtherMachines: 2, OtherOnline: 1, Unread: 2,
			OwnSessions: []daemon.ProjectOwnSession{
				{ID: "08ef09e766867516fb06839466484667", Name: "laptop/issue-42-login", Status: api.StatusActive},
				{ID: "dacf84ce0b6e4f6a8c2d1e9f7a3b5c40", Name: "laptop/notes", Status: api.StatusIdle, Hidden: true},
				{ID: "ac397e40c1d2e3f405162738495a6b7c", Name: "laptop/review", Status: api.StatusIdle, Restart: true},
			},
			Sessions: []daemon.ProjectSession{
				{ID: "d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5", Name: "coordinator", Status: api.StatusIdle, Since: *before(34 * time.Minute), CanWake: true},
				{ID: "e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6", Name: "issue-51-api", Status: api.StatusActive, Since: *before(2 * time.Minute)},
				{ID: "f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7", Name: "tests", Status: api.StatusOffline, Since: *before(50 * time.Hour)},
			}},
		{ID: "41d07be2c9f84a63b5d1e2f3a4b5c6d7", Label: "globex", State: daemon.ProjectPaused, Paused: daemon.ProjectPausedOwn, Side: 1,
			Folder: "/home/ada/globex/web", Choice: daemon.ProjectOneFolder, Problem: "the folder is gone or was moved",
			Machines: []daemon.ProjectMachine{laptop, desk2}, OtherMachines: 1},
		{ID: "52e18cf3da095b74c6e2f3a4b5c6d7e8", Label: "initech", State: daemon.ProjectPaused, Paused: daemon.ProjectPausedOther,
			Folder: "/home/ada/initech", Choice: daemon.ProjectWholeRepository, Machines: []daemon.ProjectMachine{laptop}, OtherMachines: 1, OtherOnline: 1},
		{ID: "63f29d04eb1a6c85d7f3a4b5c6d7e8f9", Label: "acme", State: daemon.ProjectInvited, Folder: "/home/ada/acme", Choice: daemon.ProjectWholeRepository,
			Machines: []daemon.ProjectMachine{laptop}, ExpiresAt: time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)},
		{ID: "7403ae15fc2b7d96e804b5c6d7e8f90a", Label: "hooli", State: daemon.ProjectRedeemed, Folder: "/home/ada/hooli", Choice: daemon.ProjectWholeRepository,
			Machines: []daemon.ProjectMachine{laptop}, ExpiresAt: time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)},
		{ID: "8514bf260d3c8ea7f915c6d7e8f90a1b", Label: "piper", State: daemon.ProjectRedeemed, Side: 1, Folder: "/home/ada/piper", Choice: daemon.ProjectWholeRepository,
			Machines: []daemon.ProjectMachine{laptop}, ExpiresAt: time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)},
		{ID: "9625c0371e4d9fb80a26d7e8f90a1b2c", Label: "shop-api", CardFolder: "shop-api", State: daemon.ProjectAvailable, Machines: []daemon.ProjectMachine{desk, old}},
		{ID: "a736d1482f5ea0c91b37e8f90a1b2c3d", State: daemon.ProjectJoining, Machines: []daemon.ProjectMachine{old}},
		{ID: "b847e259306fb1da2c48f90a1b2c3d4e", Label: "umbrella", State: daemon.ProjectEnded, Side: 1, Folder: "/home/ada/umbrella",
			Choice: daemon.ProjectWholeRepository, Ended: "the other person ended it"},
		{ID: "d0a6147f528bd3fc4e60", State: daemon.ProjectElsewhere},
	}
}

// fixtureDevices are this device, one heard from, one never heard from,
// one that missed a removal, and the recovery key.
func fixtureDevices() []daemon.DeviceInfo {
	at := func(s string) time.Time {
		t, err := time.Parse(time.DateTime, s)
		if err != nil {
			panic(err)
		}
		return t
	}
	return []daemon.DeviceInfo{
		{ID: laptopID, Name: "laptop", Kind: "device", AddedAt: at("2026-12-05 20:47:32"), Self: true,
			KeySince: at("2026-12-19 23:26:50"), Rotations: 2},
		{ID: recoveryID, Name: "recovery", Kind: "recovery", AddedSeq: 1, AddedAt: at("2026-12-05 20:47:32")},
		{ID: deskID, Name: "desk", Kind: "device", AddedSeq: 2, AddedAt: at("2026-12-06 12:58:47"), KeySince: at("2026-12-13 13:02:36"),
			Rotations: 1, SeenAt: at("2026-12-13 13:02:39"), Seq: 3, AckAt: at("2026-12-12 23:20:06")},
		{ID: oldID, Name: "old desk", Kind: "device", AddedSeq: 4, AddedAt: at("2026-11-23 10:00:00"), KeySince: at("2026-11-23 10:00:00"),
			SeenAt: at("2026-11-23 11:00:00"), Seq: 7, MissingRevokes: []uint64{9}},
		{ID: phoneID, Name: "phone", Kind: "device", Restricted: true, AddedSeq: 8, AddedAt: testNow.Add(-3 * time.Hour),
			KeySince: testNow.Add(-3 * time.Hour)},
	}
}

func fixturePairings() []api.PairingSummary {
	return []api.PairingSummary{
		{ID: "p1", JoinerDevice: waitingA, State: api.PairingCommitted, CreatedAt: testNow.Add(-2 * time.Minute)},
		{ID: "p2", JoinerDevice: waitingB, State: api.PairingCommitted, CreatedAt: testNow.Add(-10 * time.Second)},
		{ID: "p3", JoinerDevice: devicekey.ID{9}, State: api.PairingAborted, CreatedAt: testNow},
	}
}
