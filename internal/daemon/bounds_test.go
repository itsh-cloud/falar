package daemon

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

// forged is an envelope for n's device sealed by a key outside the chain
// for another account, as a relay can make at will.
func forged(t *testing.T, n *node, toSession string) envelope.Envelope {
	t.Helper()
	id, err := envelope.NewID()
	if err != nil {
		t.Fatal(err)
	}
	h := envelope.Header{ID: id, Account: randomHex(16), FromSession: randomHex(16), ToSession: toSession,
		Counter: 1, SentAt: time.Now().UTC().Truncate(time.Second)}
	e, err := envelope.Seal(newSigner(t), n.id, n.enc.Public(), h, envelope.Message{Text: "forged"})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestForgedEnvelopesDoNotEvictAlarms(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	a.d.warn(warnCounterGap, b.id.String(), "an alarm")
	for range 500 {
		tn.relay.inject(a.id, forged(t, a, sa.ID))
	}
	within(t, 3*time.Minute, "the forged envelopes to be consumed", func() bool { return tn.relay.ackedUpTo(a.id) == 500 })
	if bad := a.warnings(warnBadEnvelope); len(bad) != 1 || bad[0].Subject != "relay" || bad[0].Count != 500 {
		t.Fatalf("bad envelope warnings %+v", bad)
	}
	for i := range 500 {
		a.d.warn(warnBadSignature, fmt.Sprint(i), "a relay-driven warning")
	}
	ws := a.d.status().Warnings
	if len(ws) == 0 || ws[0].Kind != warnCounterGap {
		t.Fatalf("the alarm is not listed first: %+v", ws[:min(len(ws), 3)])
	}
}

func TestWarningLogThrottled(t *testing.T) {
	var clock testClock
	tn := newNetWith(t, withClock(&clock), "alpha")
	a := tn.nodes[0]
	lines := func() int { return strings.Count(a.log.String(), "kind="+warnBadEnvelope) }
	for range 100 {
		a.d.warn(warnBadEnvelope, "relay", "same")
	}
	if n := lines(); n != 1 {
		t.Fatalf("%d log lines for one warning row", n)
	}
	a.d.warn(warnBadEnvelope, "other", "new row")
	if n := lines(); n != 2 {
		t.Fatalf("%d log lines after a new row", n)
	}
	clock.add(warnLogGap)
	a.d.warn(warnBadEnvelope, "relay", "same")
	a.d.warn(warnBadEnvelope, "relay", "same")
	if n := lines(); n != 3 {
		t.Fatalf("%d log lines after the gap", n)
	}
}

func TestDaemonLogRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.log")
	l, err := openRotatingLog(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	for _, c := range "abc" {
		if _, err := l.Write([]byte(strings.Repeat(string(c), 60))); err != nil {
			t.Fatal(err)
		}
	}
	for file, want := range map[string]string{path: strings.Repeat("c", 60), path + ".1": strings.Repeat("b", 60)} {
		b, err := os.ReadFile(file)
		if err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", file, b, err)
		}
		if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v %v", file, fi.Mode(), err)
		}
	}
	if _, err := os.Stat(path + ".2"); err == nil {
		t.Fatal("more than one previous file kept")
	}
}

func TestDaemonLogReopenFailureBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.log")
	l, err := openRotatingLog(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	write := func(c string) {
		if _, err := l.Write([]byte(strings.Repeat(c, 60))); err != nil {
			t.Fatal(err)
		}
	}
	write("a")
	l.openFile = func(string) (*os.File, error) { return nil, errors.New("cannot open") }
	write("b")
	write("c")
	if b, err := os.ReadFile(path + ".1"); err != nil || string(b) != strings.Repeat("a", 60) {
		t.Fatalf("daemon.log.1 holds %d bytes: %v", len(b), err)
	}
	l.openFile = openLogFile
	write("d")
	if b, err := os.ReadFile(path); err != nil || string(b) != strings.Repeat("d", 60) {
		t.Fatalf("daemon.log after the reopen: %q %v", b, err)
	}
}

func TestSenderSyncsBounded(t *testing.T) {
	var clock testClock
	tn := newNetWith(t, withClock(&clock), "alpha")
	a := tn.nodes[0]
	for i := range maxSenderSyncs + 500 {
		a.d.syncForSender(bg, devicekey.ID{byte(i), byte(i >> 8), 1})
	}
	a.d.mu.Lock()
	n := len(a.d.senderSyncs)
	a.d.mu.Unlock()
	if n > maxSenderSyncs {
		t.Fatalf("%d senders remembered", n)
	}
	clock.add(senderSyncGap)
	if !a.d.syncForSender(bg, devicekey.ID{9, 9, 9}) {
		t.Fatal("no sync for a new sender after the old entries expired")
	}
	a.d.mu.Lock()
	n = len(a.d.senderSyncs)
	a.d.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d senders remembered after expiry", n)
	}
}

func TestChainEventSyncsCoalesced(t *testing.T) {
	tn := newNet(t, "alpha")
	a := tn.nodes[0]
	eventually(t, "the stream", func() bool { return a.d.status().Connected })
	time.Sleep(200 * time.Millisecond)
	before := tn.relay.chainGets()
	seq, head := tn.head()
	tn.relay.mu.Lock()
	for range 50 {
		tn.relay.broadcast(api.Event{Type: api.EventChain, ChainSeq: seq, ChainHead: head})
	}
	tn.relay.mu.Unlock()
	time.Sleep(1500 * time.Millisecond)
	if n := tn.relay.chainGets() - before; n < 1 || n > 3 {
		t.Fatalf("%d chain reads for 50 chain events", n)
	}
}

func TestRetryHeldSkipsUnknownSenders(t *testing.T) {
	tn := newNet(t, "alpha", "beta")
	a, b := tn.nodes[0], tn.nodes[1]
	sa := a.register("/w")
	seq, head := tn.head()
	unknown := devicekey.ID{7, 7, 7}
	for _, h := range []store.HeldEnvelope{
		{ID: "unknown-1", Sender: unknown, Envelope: forged(t, a, sa.ID), Until: time.Now().Add(time.Hour)},
		{ID: "known-1", Sender: b.id, Envelope: b.seal(a, randomHex(16), sa.ID, 1, "held", seq, head), Until: time.Now().Add(time.Hour)},
	} {
		if err := a.d.store.Hold(h); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", a.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec("UPDATE held SET envelope = x'00' WHERE sender = ?", unknown.String()); err != nil {
		t.Fatal(err)
	}
	a.d.retryHeld(bg)
	if a.unread(sa.ID) != 1 {
		t.Fatal("the known sender's envelope was not delivered")
	}
}
