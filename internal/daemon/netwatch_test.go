package daemon

import (
	"strconv"
	"testing"
	"time"
)

func TestNetWatch(t *testing.T) {
	addrs := "wlan0 192.0.2.1/24"
	w := netWatch{seen: addrs, addrs: func() (string, error) { return addrs, nil }}
	if w.look(netEvery, netEvery) {
		t.Fatal("a check without a change")
	}
	addrs = ""
	if w.look(netEvery, netEvery) {
		t.Fatal("a check with no address to dial on")
	}
	addrs = "wlan0 192.0.2.1/24"
	if !w.look(netEvery, netEvery) {
		t.Fatal("no check when the address came back")
	}
	if w.look(netEvery, netEvery) {
		t.Fatal("a second check for one change")
	}
}

func TestNetWatchSleep(t *testing.T) {
	for name, c := range map[string]struct{ mono, wall time.Duration }{
		"the monotonic clock stood still": {netEvery, time.Hour},
		"the wall clock was set back":     {time.Hour, -time.Hour},
	} {
		w := netWatch{addrs: func() (string, error) { return "", nil }}
		if !w.look(c.mono, c.wall) {
			t.Errorf("%s: no check after sleep", name)
		}
		if w.look(netEvery, netEvery) {
			t.Errorf("%s: a check without a change", name)
		}
	}
}

func TestNetWatchBounded(t *testing.T) {
	n := 0
	w := netWatch{addrs: func() (string, error) { n++; return strconv.Itoa(n), nil }}
	var checks []time.Duration
	for at := time.Duration(0); at < time.Hour; at += netEvery {
		if w.look(netEvery, netEvery) {
			checks = append(checks, at)
		}
	}
	for i, from := range checks {
		in := 0
		for _, at := range checks[i:] {
			if at < from+time.Minute {
				in++
			}
		}
		if in > netChecks+1 {
			t.Fatalf("%d checks within a minute", in)
		}
	}
	if len(checks) < 60 || len(checks) > 60+netChecks {
		t.Fatalf("%d checks in an hour of changes", len(checks))
	}
}

func TestUpAddrs(t *testing.T) {
	a, err := upAddrs()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%q", a)
}
