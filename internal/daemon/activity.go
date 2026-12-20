package daemon

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon/store"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/devicekey"
)

const (
	// MaxActivityBlock caps the activity block a comparison reads.
	MaxActivityBlock = 16 << 20

	activityVersion = "falar activity 1"
	activityEnd     = "end"

	// compareMargin keeps the last minute before a block's as_of out of a
	// comparison: stamps are whole seconds, and an envelope recorded in
	// the second of printing, or committed after the read, may be missing
	// from the block.
	compareMargin = time.Minute
	// compareSpan and compareEdge bound how far back a comparison reaches:
	// records are kept compareSpan, and the hour covers clock skew and the
	// purge interval.
	compareSpan = 30 * 24 * time.Hour
	compareEdge = time.Hour
)

// CopyBlockNote tells the user how an activity block must travel: falar
// cannot carry it, as a misused key can sign falar messages.
const CopyBlockNote = "Copy the block from the other device's own terminal yourself, never through falar, " +
	"since falar messages from a device whose key is in question can be forged."

// WriteActivityBlock writes r with its entries as the block that
// ReadActivityBlock reads on the other device.
func WriteActivityBlock(w io.Writer, r ActivityReport) error {
	var signed, accepted int
	for _, e := range r.Entries {
		if e.Dir == store.DirSigned {
			signed++
		} else {
			accepted++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\ndevice %s\npeer %s\nsent_since %s\nas_of %s\nfrom %s\nentries signed %d accepted %d\n",
		activityVersion, r.Device, r.Peer, stamp(r.SentSince), stamp(r.AsOf), stamp(r.From), signed, accepted)
	for _, e := range r.Entries {
		h, _ := e.SigHash.MarshalText()
		fmt.Fprintf(&b, "%s %s %s %s %s %s\n", e.Dir, stamp(e.SentAt), e.Lane, e.Form, e.ID, h)
	}
	b.WriteString(activityEnd + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ActivityBlock is a block another device printed: its records with Peer,
// read at AsOf, complete from SentSince, listed from From.
type ActivityBlock struct {
	Device    devicekey.ID
	Peer      devicekey.ID
	SentSince time.Time
	AsOf      time.Time
	From      time.Time
	Entries   []ActivityEntry
}

// BlockError refuses a block. Its text never repeats the input.
type BlockError struct{ text string }

func (e *BlockError) Error() string { return e.text }

func blockErr(format string, args ...any) error {
	return &BlockError{text: fmt.Sprintf(format, args...)}
}

// ReadActivityBlock reads one block of at most MaxActivityBlock bytes.
// Blank lines around it are allowed; it refuses a block that is cut off,
// whose counts do not match its lines, or that has lines it cannot read.
func ReadActivityBlock(r io.Reader) (ActivityBlock, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxActivityBlock+1))
	if err != nil {
		return ActivityBlock{}, err
	}
	if len(data) > MaxActivityBlock {
		return ActivityBlock{}, blockErr("the input is over %d MiB", MaxActivityBlock>>20)
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), MaxActivityBlock)
	for sc.Scan() {
		lines = append(lines, strings.TrimSuffix(sc.Text(), "\r"))
	}
	if err := sc.Err(); err != nil {
		return ActivityBlock{}, blockErr("the input cannot be read as lines")
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	var b ActivityBlock
	var signed, accepted int
	header := []func(string) bool{
		func(s string) bool { return s == activityVersion },
		func(s string) bool { return parseField(s, "device", &b.Device) },
		func(s string) bool { return parseField(s, "peer", &b.Peer) },
		func(s string) bool { return parseTimeField(s, "sent_since", &b.SentSince) },
		func(s string) bool { return parseTimeField(s, "as_of", &b.AsOf) },
		func(s string) bool { return parseTimeField(s, "from", &b.From) },
		func(s string) bool { return parseCounts(s, &signed, &accepted) },
	}
	if len(lines) < len(header) || lines[0] != activityVersion {
		return ActivityBlock{}, blockErr("the input does not start with an activity block")
	}
	bad := 0
	for i, parse := range header {
		if !parse(lines[i]) {
			bad++
		}
	}
	ended := false
	seen := map[string]bool{}
	var gotSigned, gotAccepted int
	for _, l := range lines[len(header):] {
		switch {
		case ended && strings.TrimSpace(l) == "":
		case ended:
			bad++
		case l == activityEnd:
			ended = true
		default:
			e, ok := parseEntry(l)
			if !ok || seen[e.Dir+" "+e.ID] {
				bad++
				continue
			}
			seen[e.Dir+" "+e.ID] = true
			if e.Dir == store.DirSigned {
				gotSigned++
			} else {
				gotAccepted++
			}
			b.Entries = append(b.Entries, e)
		}
	}
	switch {
	case bad > 0:
		return ActivityBlock{}, blockErr("%s of the block cannot be read", plural(bad, "line", "lines"))
	case !ended:
		return ActivityBlock{}, blockErr("the block has no end line; it may be cut off")
	case gotSigned != signed || gotAccepted != accepted:
		return ActivityBlock{}, blockErr("the block lists %d signed and %d accepted entries but counts %d and %d; it may be cut off",
			gotSigned, gotAccepted, signed, accepted)
	}
	return b, nil
}

func parseField(s, name string, id *devicekey.ID) bool {
	v, ok := strings.CutPrefix(s, name+" ")
	if !ok {
		return false
	}
	p, err := devicekey.ParseID(v)
	*id = p
	return err == nil
}

func parseTimeField(s, name string, t *time.Time) bool {
	v, ok := strings.CutPrefix(s, name+" ")
	return ok && parseStamp(v, t)
}

func parseStamp(v string, t *time.Time) bool {
	p, err := time.Parse(time.RFC3339, v)
	if err != nil || stamp(p) != v {
		return false
	}
	*t = p.UTC()
	return true
}

func parseCounts(s string, signed, accepted *int) bool {
	f := strings.Split(s, " ")
	if len(f) != 5 || f[0] != "entries" || f[1] != store.DirSigned || f[3] != store.DirAccepted {
		return false
	}
	return parseCount(f[2], signed) && parseCount(f[4], accepted)
}

func parseCount(v string, n *int) bool {
	c, err := strconv.Atoi(v)
	if err != nil || c < 0 || strconv.Itoa(c) != v {
		return false
	}
	*n = c
	return true
}

func parseEntry(l string) (ActivityEntry, bool) {
	f := strings.Split(l, " ")
	if len(f) != 6 {
		return ActivityEntry{}, false
	}
	e := ActivityEntry{Dir: f[0], Lane: f[2], Form: f[3], ID: f[4]}
	if e.Dir != store.DirSigned && e.Dir != store.DirAccepted || !parseStamp(f[1], &e.SentAt) ||
		e.Lane != store.LaneText && e.Lane != store.LaneControl ||
		e.Form != store.FormText && e.Form != store.FormAnnouncement && e.Form != store.FormAck ||
		!api.ValidID(e.ID) || e.SigHash.UnmarshalText([]byte(f[5])) != nil {
		return ActivityEntry{}, false
	}
	return e, true
}

// Comparison is the outcome of comparing this device's records with a
// block the peer printed. Entries are judged only from From to To.
type Comparison struct {
	From, To time.Time
	Matched  int
	// OwnKeyMisused: the peer accepted these from this device, but this
	// device never signed them or signed other content under their IDs.
	OwnKeyMisused []ActivityEntry
	// PeerKeyMisused: this device accepted these from the peer, but the
	// peer's block does not list them as signed, or lists other content.
	PeerKeyMisused []ActivityEntry
	// NotAcceptedThere and NotAcceptedHere were signed but not accepted, by
	// the peer and by this device: dropped or not delivered yet.
	NotAcceptedThere []ActivityEntry
	NotAcceptedHere  []ActivityEntry
	// Unjudged are unmatched entries outside From to To.
	Unjudged []ActivityEntry
}

// Empty reports whether no time lies in the range From to To, so nothing
// was judged.
func (c Comparison) Empty() bool { return c.To.Before(c.From) }

// ErrBlockDevices refuses a block printed by another device than the one
// named, or for another device than this one.
var ErrBlockDevices = errors.New("the block was not printed by that device for this device")

// CompareActivity compares mine, this device's report on peer read with
// its entries, with theirs, the block peer printed for this device.
func CompareActivity(mine ActivityReport, peer devicekey.ID, theirs ActivityBlock) (Comparison, error) {
	if theirs.Device != peer || theirs.Peer != mine.Device || mine.Peer != peer {
		return Comparison{}, ErrBlockDevices
	}
	c := Comparison{To: theirs.AsOf.Add(-compareMargin)}
	for _, t := range []time.Time{mine.SentSince, theirs.SentSince, mine.From, theirs.From,
		mine.AsOf.Add(-compareSpan + compareEdge), theirs.AsOf.Add(-compareSpan + compareEdge)} {
		if t.After(c.From) {
			c.From = t
		}
	}
	judged := func(t time.Time) bool { return !t.Before(c.From) && !t.After(c.To) }
	index := func(es []ActivityEntry, dir string) map[string]ActivityEntry {
		m := map[string]ActivityEntry{}
		for _, e := range es {
			if e.Dir == dir {
				m[e.ID] = e
			}
		}
		return m
	}
	mySigned, myAccepted := index(mine.Entries, store.DirSigned), index(mine.Entries, store.DirAccepted)
	theirSigned, theirAccepted := index(theirs.Entries, store.DirSigned), index(theirs.Entries, store.DirAccepted)
	// accepted entries are judged against the sender's signed ones.
	check := func(accepted []ActivityEntry, dir string, signed map[string]ActivityEntry, misused *[]ActivityEntry) {
		for _, e := range accepted {
			if e.Dir != dir {
				continue
			}
			s, ok := signed[e.ID]
			switch {
			case ok && s.SigHash == e.SigHash:
				c.Matched++
			case !judged(e.SentAt):
				c.Unjudged = append(c.Unjudged, e)
			default:
				*misused = append(*misused, e)
			}
		}
	}
	check(theirs.Entries, store.DirAccepted, mySigned, &c.OwnKeyMisused)
	check(mine.Entries, store.DirAccepted, theirSigned, &c.PeerKeyMisused)
	dropped := func(signed []ActivityEntry, accepted map[string]ActivityEntry, out *[]ActivityEntry) {
		for _, e := range signed {
			if _, ok := accepted[e.ID]; e.Dir != store.DirSigned || ok {
				continue
			}
			if judged(e.SentAt) {
				*out = append(*out, e)
			} else {
				c.Unjudged = append(c.Unjudged, e)
			}
		}
	}
	dropped(mine.Entries, theirAccepted, &c.NotAcceptedThere)
	dropped(theirs.Entries, myAccepted, &c.NotAcceptedHere)
	return c, nil
}
