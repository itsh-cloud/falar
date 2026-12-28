package project

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"

	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/internal/wire"
)

// Set is what the statements of one side say.
type Set struct {
	Live    map[MemberID]ed25519.PublicKey
	Removed map[MemberID]bool
	Blocks  map[MemberID]bool // members of the other side this side blocks
	// TooMany reports that more than MaxAdded keys were added, or that one
	// signer removed or blocked more than MaxTargets members. The rest is
	// empty then.
	TooMany bool
	// Flooding are the signers of more than MaxRepeats different adds, removes
	// or blocks of one member, which no honest machine is.
	Flooding map[MemberID]bool
}

// Members applies the statements of one side. root is the key the invite or
// the acceptance pinned for it.
//
// A key was ever a member when a chain of adds leads to it from root, removes
// left aside. A remove or block counts when such a key signed it, also after
// that key was removed itself: otherwise a removed machine could have the
// remove that ended it undone. An add counts when counting adds lead to its
// signer and every counting remove of that signer keeps it. Live is who
// counting adds lead to, less everyone a counting remove names.
//
// More than MaxRepeats different removes by one signer of one member count
// as removes that keep nothing, and more than MaxRepeats adds do not count;
// they still show who was ever a member. So whoever holds any MaxRepeats+1
// of them agrees with whoever holds all, and nobody has to store more.
//
// The result depends only on the set of statements, never on their order,
// repetition or times. A record that is malformed, belongs to another project
// or side or does not verify under its signer's key changes nothing. The key
// of a signer comes from root and the adds alone.
//
// Each distinct record costs at most one decoding and one signature check,
// and none when no chain of adds leads to its signer. What a side can sign
// with one remove and one block per signer and target is 64 adds, 65 * 65
// removes and as many blocks. A caller bounds the list it passes, as the cap
// of a project's state does.
func Members(root ed25519.PublicKey, project ID, side Side, recs []Record) Set {
	return NewLedger(root, project, side, recs, nil).Set()
}

// Ledger is what the statements of one side say. It answers any number of
// questions about them with one signature check for each. It never changes, so
// several goroutines may ask at once.
type Ledger struct {
	l   *ledger
	set Set
}

// NewLedger reads the statements of one side, as Members does. What known
// checked already, nil for nothing, is not checked again.
func NewLedger(root ed25519.PublicKey, project ID, side Side, recs []Record, known *Ledger) *Ledger {
	sts := parse(project, side, recs)
	if known != nil {
		for _, s := range sts {
			if old := known.l.byID[s.id]; old != nil {
				s.checked, s.ok, s.key = old.checked, old.ok, old.key
			}
		}
	}
	l := newLedger(root, sts, verifyParsed)
	return &Ledger{l, l.set()}
}

// Set is what Members returns. The caller does not change it.
func (l *Ledger) Set() Set { return l.set }

// Valid is what the function Valid returns.
func (l *Ledger) Valid() []Record {
	var out []Record
	for _, st := range l.l.kept() {
		out = append(out, st.rec)
	}
	return out
}

// Ever reports whether member was ever one.
func (l *Ledger) Ever(member MemberID) bool { return l.l.keys[member] != nil }

// Joined returns everyone who was ever a member, breadth first from the root:
// before each of them comes the signer of an add that leads to it.
func (l *Ledger) Joined() []MemberID { return slices.Clone(l.l.ever) }

// LiveAdds returns the counting adds that lead from the root to everyone live,
// one for each machine on the way, and before each the one that leads to its
// signer. Who holds them and no more removes counts the same machines as live.
func (l *Ledger) LiveAdds() []StatementID {
	keeps, _, _ := l.l.removes()
	via := map[MemberID]*statement{l.l.root: nil}
	var order []MemberID
	for queue := []MemberID{l.l.root}; len(queue) > 0; queue = queue[1:] {
		for _, s := range l.l.by[queue[0]] {
			if _, ok := via[s.Member]; !ok && l.l.counts(s, keeps) {
				via[s.Member] = s
				order, queue = append(order, s.Member), append(queue, s.Member)
			}
		}
	}
	needed := map[MemberID]bool{}
	for m := range l.set.Live {
		for ; !needed[m] && via[m] != nil; m = via[m].By {
			needed[m] = true
		}
	}
	var out []StatementID
	for _, m := range order {
		if needed[m] {
			out = append(out, via[m].id)
		}
	}
	return out
}

// Removed reports whether by signed a remove of member.
func (l *Ledger) Removed(by, member MemberID) bool {
	return len(l.l.said[by][subject{KindRemove, member}]) > 0
}

// PathTo is what the function PathTo returns.
func (l *Ledger) PathTo(signer MemberID) ([]Record, bool) {
	if !l.Ever(signer) {
		return nil, false
	}
	var out []Record
	for m := signer; m != l.l.root; m = l.l.via[m].By {
		out = append(out, l.l.via[m].rec)
	}
	slices.Reverse(out)
	return out, true
}

// Removals is what the function Removals returns.
func (l *Ledger) Removals(by MemberID, members ...MemberID) []Removal {
	return l.l.removals(by, members)
}

// KeepIn returns what a remove of member keeps when it may name only adds that
// other holds: the relay takes no remove that keeps an add it does not have.
func (l *Ledger) KeepIn(other *Ledger, member MemberID) []StatementID {
	keeps, _, _ := l.l.removes()
	return l.l.keepOf(member, keeps, l.l.reach(keeps), func(id StatementID) bool { return other.l.byID[id] != nil })
}

// Valid returns the statements of one side that a key that was ever a member
// signed, each once, ordered by ID. It is what a machine keeps of a list
// from outside and what View covers, so a record the relay makes up reaches
// neither. Of the adds, removes or blocks by one signer of one member it
// returns the MaxRepeats+1 with the lowest IDs at most. It is empty when
// Members reports TooMany.
//
// Whatever the input, it returns at most 63,375 records for one side: 65
// signers, 65 members each names, 3 kinds and 5 repeats. Their bodies and
// signatures take at most 107,991,000 bytes, nearly all of it the Keep lists of
// removes, which nothing here compares with the adds that exist. What Admit
// takes is far less.
func Valid(root ed25519.PublicKey, project ID, side Side, recs []Record) []Record {
	return NewLedger(root, project, side, recs, nil).Valid()
}

// kept returns the statements worth storing, ordered by ID.
func (l *ledger) kept() []*statement {
	var out []*statement
	for _, subjects := range l.said {
		for _, repeats := range subjects {
			out = append(out, repeats...)
		}
	}
	slices.SortFunc(out, func(a, b *statement) int { return compareIDs(a.id, b.id) })
	return out
}

// SideRecords is what is stored of one side: its root key and the statements
// that Admit took.
type SideRecords struct {
	Root       ed25519.PublicKey
	Statements []Record
}

// Admit decides whether the relay stores the statement r of a project whose
// sides, by Side, are given. It returns r and true for a new statement, with
// what Members says of its side once r is stored. For a resend it returns the
// stored one and false: the same statement, an add for a key that was added
// before, or a second remove or block by one signer of one member.
//
// It is for the relay alone, which passes what Admit took before: it verifies
// r and takes the signatures of the statements in sides as good. A machine
// never passes it a list from outside, which is for Valid and Members.
//
// Everything else is refused with an error:
//
//   - ErrMalformed, ErrWrongProject and ErrBadSignature as they say;
//   - ErrUnknownSigner: By was never a member of its side. Whether it still
//     is one is for the caller to check;
//   - ErrUnknownTarget: a remove of someone never a member of the side, a
//     block of someone never a member of the other, or an add of the root;
//   - ErrUnknownKeep: Keep names something other than a stored add that
//     Member signed. The signer fetches the statements and signs again. As an
//     add has one signer, the removes of one machine keep at most MaxAdded
//     entries together, which bounds what a side can store;
//   - ErrTooMany: an add of one key more than MaxAdded.
//
// A machine that receives statements must not drop a remove or block over
// ErrUnknownKeep, ErrUnknownTarget or a stored one by the same signer: the
// relay could withhold the add in question and so keep a removed machine
// alive. It keeps what Valid returns, and Members does the rest.
func Admit(project ID, sides [2]SideRecords, r Record) (stored Record, isNew bool, set Set, err error) {
	st, err := PeekStatement(r)
	if err != nil {
		return Record{}, false, Set{}, err
	}
	if st.Project != project {
		return Record{}, false, Set{}, ErrWrongProject
	}
	trust := func(*statement, ed25519.PublicKey) bool { return true }
	load := func(side Side, sts []*statement) *ledger { return newLedger(sides[side].Root, sts, trust) }
	own := parse(project, st.Side, sides[st.Side].Statements)
	l := load(st.Side, own)
	if l.tooMany {
		return Record{}, false, Set{}, ErrTooMany
	}
	key, ok := l.keys[st.By]
	if !ok {
		return Record{}, false, Set{}, fmt.Errorf("%w: %v", ErrUnknownSigner, st.By)
	}
	if !devicekey.Verify(key, statementDomain, r.Body, r.Sig) {
		return Record{}, false, Set{}, ErrBadSignature
	}

	// admitted is the answer to a new statement.
	admitted := func() (Record, bool, Set, error) {
		s := &statement{Statement: st, id: StatementIDOf(r), rec: r}
		i, _ := slices.BinarySearchFunc(own, s, func(a, b *statement) int { return compareIDs(a.id, b.id) })
		return r, true, load(st.Side, slices.Insert(own, i, s)).set(), nil
	}
	if st.Kind == KindAdd {
		switch via := l.via[st.Member]; {
		case via != nil:
			return via.rec, false, Set{}, nil
		case st.Member == l.root:
			return Record{}, false, Set{}, fmt.Errorf("%w: an add of the root", ErrUnknownTarget)
		case len(l.ever) > MaxAdded:
			return Record{}, false, Set{}, ErrTooMany
		}
		return admitted()
	}
	for _, s := range l.by[st.By] {
		if s.Kind == st.Kind && s.Member == st.Member && l.valid(s) {
			return s.rec, false, Set{}, nil
		}
	}
	target := l
	if st.Kind == KindBlock {
		other := st.Side.Other()
		target = load(other, parse(project, other, sides[other].Statements))
	}
	if _, ok := target.keys[st.Member]; !ok {
		return Record{}, false, Set{}, fmt.Errorf("%w: %v", ErrUnknownTarget, st.Member)
	}
	adds := map[StatementID]bool{}
	for _, s := range l.by[st.Member] {
		if s.Kind == KindAdd && l.valid(s) {
			adds[s.id] = true
		}
	}
	for _, id := range st.Keep {
		if !adds[id] {
			return Record{}, false, Set{}, fmt.Errorf("%w: %x", ErrUnknownKeep, id[:])
		}
	}
	return admitted()
}

// Removal is a remove to sign.
type Removal struct {
	Member MemberID
	Keep   []StatementID
}

// Removals returns every remove the member by has to sign to end the members
// given: theirs, then one for each machine that is out already and that by
// has not removed itself. Without the latter, a stolen machine could remove
// a second one of the thief and keep an add in that remove that nobody has
// seen. That add would then bring in a third once the first two are out. A
// remove of by keeps only what by can see.
//
// Every Keep holds the counting adds the member signed before any of these
// removes, so they cost nobody else their place and can be signed, sent and
// received in any order. A given member that by has removed already is left
// out when another remove would keep the same or would be one more than
// MaxRepeats, and so is one that never was a member.
func Removals(root ed25519.PublicKey, project ID, side Side, recs []Record, by MemberID, members ...MemberID) []Removal {
	return NewLedger(root, project, side, recs, nil).Removals(by, members...)
}

func (l *ledger) removals(by MemberID, members []MemberID) []Removal {
	keeps, _, _ := l.removes()
	reached, own := l.reach(keeps), l.said[by]
	all := func(StatementID) bool { return true }
	var out []Removal
	seen := map[MemberID]bool{}
	for _, m := range members {
		if seen[m] || l.keys[m] == nil {
			continue
		}
		seen[m] = true
		keep, signed := l.keepOf(m, keeps, reached, all), own[subject{KindRemove, m}]
		if len(signed) < MaxRepeats && !slices.ContainsFunc(signed, func(s *statement) bool { return slices.Equal(s.Keep, keep) }) {
			out = append(out, Removal{m, keep})
		}
	}
	for _, m := range slices.SortedFunc(maps.Keys(keeps), func(a, b MemberID) int { return bytes.Compare(a[:], b[:]) }) {
		if !seen[m] && m != by && l.keys[m] != nil && len(own[subject{KindRemove, m}]) == 0 {
			out = append(out, Removal{m, l.keepOf(m, keeps, reached, all)})
		}
	}
	return out
}

// keepOf returns what a remove of member must keep: the counting adds it
// signed, also those of machines removed since, because machines those added
// in turn depend on them. A member that signed several adds for one key gets
// one of them kept, so the list never outgrows a statement. may says which
// adds it can name.
func (l *ledger) keepOf(member MemberID, keeps map[MemberID]map[StatementID]bool, reached map[MemberID]bool, may func(StatementID) bool) []StatementID {
	if !reached[member] {
		return nil
	}
	var out []StatementID
	seen := map[MemberID]bool{l.root: true}
	for _, s := range l.by[member] {
		if !seen[s.Member] && may(s.id) && l.counts(s, keeps) {
			seen[s.Member] = true
			out = append(out, s.id)
		}
	}
	return out
}

// PathTo returns the adds that lead from root to signer, in that order. They
// prove a statement of signer to a machine that never heard of it. It
// reports false when signer was never a member.
func PathTo(root ed25519.PublicKey, project ID, side Side, recs []Record, signer MemberID) ([]Record, bool) {
	return NewLedger(root, project, side, recs, nil).PathTo(signer)
}

// View is the digest a message carries of the statements its sender knows:
// SHA-256(D("falar-project-view-v1", entries)) over the ascending entries for
// both sides' Valid statements. An entry is a statement's ID. More than
// MaxRepeats adds, removes or blocks by one signer of one member have a single
// entry together, which names the signer, the member and the kind, since
// machines may hold different ones of them.
func View(a, b []Record) []byte {
	type group struct {
		project ID
		side    Side
		by      MemberID
		subject
	}
	entries := map[StatementID]bool{}
	repeats := map[group]map[StatementID]bool{}
	for _, r := range slices.Concat(a, b) {
		id := StatementIDOf(r)
		entries[id] = true
		if st, err := PeekStatement(r); err == nil {
			g := group{st.Project, st.Side, st.By, subject{st.Kind, st.Member}}
			if repeats[g] == nil {
				repeats[g] = map[StatementID]bool{}
			}
			repeats[g][id] = true
		}
	}
	for g, ids := range repeats {
		if len(ids) <= MaxRepeats {
			continue
		}
		for id := range ids {
			delete(entries, id)
		}
		entries[sha256.Sum256(wire.Domain(repeatsDomain, g.project[:], []byte{byte(g.side)}, g.by[:], g.member[:], []byte(g.kind)))] = true
	}
	var parts [][]byte
	for _, e := range slices.SortedFunc(maps.Keys(entries), compareIDs) {
		parts = append(parts, e[:])
	}
	h := sha256.Sum256(wire.Domain(viewDomain, parts...))
	return h[:]
}

// statement is a decoded statement whose signature is checked when needed.
type statement struct {
	Statement
	id          StatementID
	rec         Record
	checked, ok bool
	key         ed25519.PublicKey // that it was checked under
}

// parse returns the well-formed statements of one side, each once and in the
// order of their IDs, which rules out any effect of the input's order.
func parse(project ID, side Side, recs []Record) []*statement {
	out := make([]*statement, 0, len(recs))
	seen := make(map[StatementID]bool, len(recs))
	for _, r := range recs {
		if len(r.Body) > MaxStatement || len(r.Sig) != ed25519.SignatureSize {
			continue
		}
		id := StatementIDOf(r)
		if seen[id] {
			continue
		}
		seen[id] = true
		st, err := PeekStatement(r)
		if err != nil || st.Project != project || st.Side != side {
			continue
		}
		out = append(out, &statement{Statement: st, id: id, rec: r})
	}
	slices.SortFunc(out, func(a, b *statement) int { return compareIDs(a.id, b.id) })
	return out
}

func verifyParsed(s *statement, key ed25519.PublicKey) bool {
	return devicekey.Verify(key, statementDomain, s.rec.Body, s.rec.Sig)
}

// ledger holds one side's statements by signer and everyone who was ever a
// member.
type ledger struct {
	root    MemberID
	by      map[MemberID][]*statement
	byID    map[StatementID]*statement
	keys    map[MemberID]ed25519.PublicKey // of everyone in ever
	ever    []MemberID                     // breadth first from root
	via     map[MemberID]*statement        // the add that led to a member
	said    map[MemberID]map[subject][]*statement
	tooMany bool
	verify  func(*statement, ed25519.PublicKey) bool
}

// newLedger takes statements ordered by ID.
func newLedger(root ed25519.PublicKey, sts []*statement, verify func(*statement, ed25519.PublicKey) bool) *ledger {
	l := &ledger{root: MemberIDOf(root), by: map[MemberID][]*statement{}, byID: map[StatementID]*statement{}, keys: map[MemberID]ed25519.PublicKey{},
		via: map[MemberID]*statement{}, said: map[MemberID]map[subject][]*statement{}, verify: verify}
	if !devicekey.ValidSignKey(root) {
		return l
	}
	for _, s := range sts {
		l.by[s.By], l.byID[s.id] = append(l.by[s.By], s), s
	}
	l.keys[l.root] = bytes.Clone(root)
	l.ever = []MemberID{l.root}
	for i := 0; i < len(l.ever); i++ {
		for _, s := range l.by[l.ever[i]] {
			if s.Kind != KindAdd || l.keys[s.Member] != nil || !l.valid(s) {
				continue
			}
			if len(l.ever) > MaxAdded {
				return l.giveUp()
			}
			l.keys[s.Member], l.via[s.Member] = s.Sign, s
			l.ever = append(l.ever, s.Member)
		}
	}
	for _, m := range l.ever {
		if l.said[m] = l.repeats(m); l.said[m] == nil {
			return l.giveUp()
		}
	}
	return l
}

// giveUp empties the ledger: what was found before a limit was passed
// depends on the walk.
func (l *ledger) giveUp() *ledger {
	l.keys, l.ever, l.said, l.tooMany = nil, nil, nil, true
	return l
}

// valid checks a statement of someone in ever, once. The key is compared
// since another ledger may have found another one under the signer's ID.
func (l *ledger) valid(s *statement) bool {
	if key := l.keys[s.By]; !s.checked || !bytes.Equal(s.key, key) {
		s.checked, s.ok, s.key = true, l.verify(s, key), key
	}
	return s.ok
}

// subject is what a statement is about.
type subject struct {
	kind   string
	member MemberID
}

// repeats returns the valid statements of someone in ever by subject, for
// each the MaxRepeats+1 with the lowest IDs at most. It returns nil when
// they remove or block more than MaxTargets members.
func (l *ledger) repeats(by MemberID) map[subject][]*statement {
	out := map[subject][]*statement{}
	targets := map[string]int{}
	for _, s := range l.by[by] {
		k := subject{s.Kind, s.Member}
		if len(out[k]) > MaxRepeats || !l.valid(s) {
			continue
		}
		if out[k] = append(out[k], s); len(out[k]) == 1 {
			targets[s.Kind]++
		}
		if s.Kind != KindAdd && targets[s.Kind] > MaxTargets {
			return nil
		}
	}
	return out
}

// removes returns the adds that every counting remove of a member keeps, for
// each member one names, the members of the other side that are blocked, and
// the signers with more than MaxRepeats statements on one subject.
//
// A block may name a member of the own side and then means nothing here: a
// block that lapsed with an add of its target could be undone by any member.
func (l *ledger) removes() (keeps map[MemberID]map[StatementID]bool, blocks, flooding map[MemberID]bool) {
	keeps, blocks, flooding = map[MemberID]map[StatementID]bool{}, map[MemberID]bool{}, map[MemberID]bool{}
	for _, m := range l.ever {
		for about, repeats := range l.said[m] {
			flood := len(repeats) > MaxRepeats
			if flood {
				flooding[m] = true
			}
			if about.kind == KindBlock {
				blocks[about.member] = true
			}
			if about.kind != KindRemove {
				continue
			}
			for _, s := range repeats {
				old, named := keeps[about.member]
				kept := map[StatementID]bool{}
				for _, id := range s.Keep {
					if !flood && (!named || old[id]) {
						kept[id] = true
					}
				}
				keeps[about.member] = kept
			}
		}
	}
	return keeps, blocks, flooding
}

// counts reports whether an add counts once its signer is reached. The key
// is compared so that no second key can pass under a member's ID.
func (l *ledger) counts(s *statement, keeps map[MemberID]map[StatementID]bool) bool {
	if s.Kind != KindAdd || !bytes.Equal(s.Sign, l.keys[s.Member]) || len(l.said[s.By][subject{KindAdd, s.Member}]) > MaxRepeats {
		return false
	}
	kept, removed := keeps[s.By]
	return (!removed || kept[s.id]) && l.valid(s)
}

// reach returns everyone counting adds lead to.
func (l *ledger) reach(keeps map[MemberID]map[StatementID]bool) map[MemberID]bool {
	reached := map[MemberID]bool{}
	if len(l.ever) == 0 {
		return reached
	}
	reached[l.root] = true
	for queue := []MemberID{l.root}; len(queue) > 0; queue = queue[1:] {
		for _, s := range l.by[queue[0]] {
			if !reached[s.Member] && l.counts(s, keeps) {
				reached[s.Member] = true
				queue = append(queue, s.Member)
			}
		}
	}
	return reached
}

func (l *ledger) set() Set {
	keeps, blocks, flooding := l.removes()
	out := Set{Live: map[MemberID]ed25519.PublicKey{}, Removed: map[MemberID]bool{}, Blocks: blocks, TooMany: l.tooMany, Flooding: flooding}
	for m := range keeps {
		out.Removed[m] = true
	}
	for m := range l.reach(keeps) {
		if !out.Removed[m] {
			out.Live[m] = l.keys[m]
		}
	}
	return out
}
