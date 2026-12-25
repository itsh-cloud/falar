package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
)

func (c *CLI) admin() (adminAPI, error) {
	if c.Admin == nil {
		return nil, errors.New("the daemon is not available")
	}
	return c.Admin()
}

// adminDevice opens the admin socket and returns the device arg names;
// unlisted is as for resolveDevice.
func (c *CLI) adminDevice(ctx context.Context, arg string, unlisted bool) (adminAPI, daemon.DeviceInfo, error) {
	a, err := c.admin()
	if err != nil {
		return nil, daemon.DeviceInfo{}, err
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return nil, daemon.DeviceInfo{}, err
	}
	d, err := resolveDevice(arg, devs, unlisted)
	return a, d, err
}

// openPairings are the pairings waiting for an approval.
func openPairings(ctx context.Context, a adminAPI) ([]api.PairingSummary, error) {
	list, err := a.Pairings(ctx)
	if err != nil {
		return nil, err
	}
	var out []api.PairingSummary
	for _, p := range list {
		if p.State == api.PairingCommitted {
			out = append(out, p)
		}
	}
	return out, nil
}

// deviceName names a device in prose: its quoted name and short ID, or
// the short ID alone for a device not in the list.
func deviceName(d daemon.DeviceInfo) string {
	id := shortID(d.ID.String())
	if d.Name == "" {
		return id
	}
	return quote(d.Name) + " (" + id + ")"
}

// deviceArg is how a command names d: by its name when that names it
// alone, else by its ID at the length n that tells it apart.
func deviceArg(d daemon.DeviceInfo, devs []daemon.DeviceInfo, n int) string {
	if got, err := resolveDevice(d.Name, devs, false); err == nil && got.ID == d.ID {
		return shellArg(d.Name)
	}
	return short(d.ID.String(), n)
}

type deviceJSON struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	ThisDevice     bool     `json:"this_device"`
	CanApprove     bool     `json:"can_approve"`
	AddedAt        jsonTime `json:"added_at"`
	AddedSeq       uint64   `json:"added_seq"`
	KeySinceAt     jsonTime `json:"key_since_at"`
	Rotations      int      `json:"rotations"`
	LastHeardAt    jsonTime `json:"last_heard_at"`
	LastHeardSeq   *uint64  `json:"last_heard_seq"`
	LastAckAt      jsonTime `json:"last_ack_at"`
	MissingRevokes []uint64 `json:"missing_revokes"`
}

type recoveryJSON struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	AddedAt  jsonTime `json:"added_at"`
	AddedSeq uint64   `json:"added_seq"`
}

type waitingJSON struct {
	DeviceID string   `json:"device_id"`
	SinceAt  jsonTime `json:"since_at"`
}

func deviceToJSON(d daemon.DeviceInfo) deviceJSON {
	out := deviceJSON{ID: d.ID.String(), Kind: d.Kind, Name: d.Name, ThisDevice: d.Self, CanApprove: !d.Restricted,
		AddedAt: jsonTime(d.AddedAt), AddedSeq: d.AddedSeq, KeySinceAt: jsonTime(d.KeySince), Rotations: d.Rotations,
		LastHeardAt: jsonTime(d.SeenAt), LastAckAt: jsonTime(d.AckAt), MissingRevokes: []uint64{}}
	if !d.SeenAt.IsZero() {
		seq := d.Seq
		out.LastHeardSeq = &seq
	}
	out.MissingRevokes = append(out.MissingRevokes, d.MissingRevokes...)
	return out
}

func recoveryToJSON(d daemon.DeviceInfo) recoveryJSON {
	return recoveryJSON{ID: d.ID.String(), Kind: d.Kind, AddedAt: jsonTime(d.AddedAt), AddedSeq: d.AddedSeq}
}

func isRecovery(d daemon.DeviceInfo) bool { return d.Kind == string(chain.KindRecovery) }

// listDevices lists the account's devices in chain order, then the
// devices waiting for approval. When the relay cannot list those, the
// devices still show and a warning goes to standard error.
func (c *CLI) listDevices(ctx context.Context, asJSON bool) error {
	a, err := c.admin()
	if err != nil {
		return err
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return err
	}
	pend, perr := openPairings(ctx, a)
	if perr != nil {
		_, _ = fmt.Fprintln(c.Err, c.errStyles().warn("falar: the devices waiting for approval could not be listed: "+escape(perr.Error())))
	}
	var paused []devicekey.ID
	known := false // which devices are paused
	if perr == nil {
		paused, known = pausedMachines(ctx, a)
	}
	type listedJSON struct {
		deviceJSON
		Paused *bool `json:"paused"`
	}
	if asJSON {
		out := struct {
			Devices     []listedJSON  `json:"devices"`
			RecoveryKey *recoveryJSON `json:"recovery_key"`
			Waiting     []waitingJSON `json:"waiting"`
		}{Devices: []listedJSON{}}
		for _, d := range devs {
			if isRecovery(d) {
				rk := recoveryToJSON(d)
				out.RecoveryKey = &rk
				continue
			}
			l := listedJSON{deviceJSON: deviceToJSON(d)}
			if known {
				l.Paused = new(slices.Contains(paused, d.ID))
			}
			out.Devices = append(out.Devices, l)
		}
		if perr == nil {
			out.Waiting = []waitingJSON{}
			for _, p := range pend {
				out.Waiting = append(out.Waiting, waitingJSON{DeviceID: p.JoinerDevice.String(), SinceAt: jsonTime(p.CreatedAt)})
			}
		}
		return c.writeJSON(out)
	}
	st := c.outStyles()
	n := idLenOf(devs, func(d daemon.DeviceInfo) string { return d.ID.String() })
	tb := newTable(column{head: "ID"}, column{head: "NAME"}, column{head: "ADDED"}, column{head: "LAST HEARD"}, column{head: "NOTE"})
	var recovery, missed []string
	for _, d := range devs {
		if isRecovery(d) {
			recovery = append(recovery, fmt.Sprintf("Recovery key %s, set %s.", short(d.ID.String(), n), c.when(d.AddedAt)))
			continue
		}
		heard, note := txt("-"), txt("")
		switch {
		case d.Self:
			note = txt("this device")
		case d.SeenAt.IsZero():
			heard = styledTxt(roleWarn, "never")
		default:
			heard = txt(c.when(d.SeenAt))
		}
		isPaused := slices.Contains(paused, d.ID)
		if isPaused {
			note = styledTxt(roleWarn, "paused")
			if d.Self {
				note = styledTxt(roleWarn, "this device, paused")
			}
		}
		if len(d.MissingRevokes) > 0 {
			note = styledTxt(roleBad, "missed a removal")
			if isPaused {
				note = styledTxt(roleBad, "paused, missed a removal")
			}
			missed = append(missed, fmt.Sprintf("%s has not shown a device removal made over an hour ago: it may be offline or paused, "+
				"or the relay may be holding the removal back. falar devices show %s has the details.", quote(d.Name), escape(deviceArg(d, devs, n))))
		}
		tb.add(styledTxt(roleHi, short(d.ID.String(), n)), txt(d.Name), txt(c.when(d.AddedAt)), heard, note)
	}
	if len(devs) > len(recovery) {
		c.printf("%s", tb.render(st))
	} else {
		c.printf("No devices.\n")
	}
	if len(recovery)+len(missed) > 0 {
		c.printf("\n")
	}
	for _, r := range recovery {
		c.printf("%s\n", r)
	}
	for _, m := range missed {
		c.printf("%s\n", st.style(roleBad, m))
	}
	if len(paused) > 0 {
		c.printf("\n%s\n", st.warn("The account has more machines than its plan allows, so some are paused. falar plan shows what to do."))
	}
	if len(pend) > 0 {
		c.printf("\n")
		c.printPending(pend)
	}
	return nil
}

// printPending lists waiting devices by full ID and time only: their
// names are authenticated only once an approval has started, and approve
// takes their full ID.
func (c *CLI) printPending(pend []api.PairingSummary) {
	if len(pend) == 0 {
		return
	}
	st := c.outStyles()
	tb := newTable(column{head: "ID"}, column{head: "WAITING SINCE"})
	for _, p := range pend {
		tb.add(styledTxt(roleHi, p.JoinerDevice.String()), txt(c.when(p.CreatedAt)))
	}
	c.printf("%s\n%s\n", st.head("Waiting for approval"), tb.render(st))
	if len(pend) > 1 {
		c.printf("%s\n", st.warn("Several devices are waiting. Approve only the device you are setting up, by its ID."))
	} else {
		c.printf("Approve it with falar devices approve %s.\n", pend[0].JoinerDevice.String())
	}
}

// showDevice shows one device with what the list leaves out.
func (c *CLI) showDevice(ctx context.Context, arg string, asJSON bool) error {
	_, d, err := c.adminDevice(ctx, arg, false)
	if err != nil {
		return err
	}
	if asJSON {
		if isRecovery(d) {
			return c.writeJSON(recoveryToJSON(d))
		}
		return c.writeJSON(deviceToJSON(d))
	}
	var b block
	added := txt(fmt.Sprintf("%s, at device list version %d", c.when(d.AddedAt), d.AddedSeq))
	if isRecovery(d) {
		b.add("Recovery key", styledTxt(roleHi, d.ID.String()))
		b.add("Added", added)
		c.printf("%s", b.render(c.outStyles()))
		return nil
	}
	b.add("Device", styledTxt(roleHi, d.Name))
	if d.Self {
		b.add("", txt("this device"))
	}
	b.add("ID", txt(d.ID.String()))
	b.add("Added", added)
	if !d.KeySince.IsZero() {
		b.add("Key since", txt(c.when(d.KeySince)+", "+plural(d.Rotations, "rotation", "rotations")))
	}
	if !d.Self {
		if d.SeenAt.IsZero() {
			b.add("Last heard", styledTxt(roleWarn, "never"))
		} else {
			heard := fmt.Sprintf("%s, at device list version %d", c.when(d.SeenAt), d.Seq)
			if seq, ok := c.chainSeq(ctx); ok {
				heard += fmt.Sprintf("; this device is at version %d", seq)
			}
			b.add("Last heard", txt(heard))
		}
		if !d.AckAt.IsZero() {
			b.add("Acknowledged", txt(c.when(d.AckAt)))
		}
	}
	b.add("Can approve", txt(yesNo(!d.Restricted)))
	for i, seq := range d.MissingRevokes {
		label := ""
		if i == 0 {
			label = "Missed removal"
		}
		b.add(label, styledTxt(roleBad, fmt.Sprintf("device list version %d, made over an hour ago", seq)))
	}
	c.printf("%s", b.render(c.outStyles()))
	return nil
}

// chainSeq is this device's device list version, if the daemon tells it.
func (c *CLI) chainSeq(ctx context.Context) (uint64, bool) {
	d, err := c.daemonClient()
	if err != nil {
		return 0, false
	}
	st, err := d.Status(ctx)
	if err != nil || (st.State != daemon.StateRunning && st.State != daemon.StatePaused) {
		return 0, false
	}
	return st.ChainSeq, true
}

// approve approves the pairing of device id, showing the code before the
// name and asking whether the new device accepted the code. The pairing is
// touched only from the controlling terminal, and only that shows the code.
func (c *CLI) approve(ctx context.Context, id string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	a, err := c.admin()
	if err != nil {
		return err
	}
	pend, err := openPairings(ctx, a)
	if err != nil {
		return err
	}
	var pick api.PairingSummary
	switch {
	case id == "" && len(pend) == 0:
		return errors.New("no device is waiting for approval")
	case id == "" && len(pend) > 1:
		c.printPending(pend)
		return usagef("several devices are waiting; name the one to approve: falar devices approve ID")
	case id == "":
		pick = pend[0]
	default:
		if pick, err = resolvePending(id, pend); err != nil {
			return err
		}
	}
	ap, err := a.Approve(ctx, pick.ID)
	if err != nil {
		return err
	}
	if ap.JoinerID != pick.JoinerDevice {
		_ = a.Abort(ctx, pick.ID)
		return errors.New(daemon.TextOtherJoiner)
	}
	if !askAccepted(ctx, term, ap) {
		return approvalCancelled(a.Abort(context.WithoutCancel(ctx), pick.ID))
	}
	done, err := a.Confirm(ctx, pick.ID, daemon.PairingConfirm{SAS: ap.SAS})
	if err != nil {
		return err
	}
	printAdded(term, ap, done)
	return nil
}

// askAccepted shows what a started approval shows, the code first, and asks
// whether the new device accepted it. No answer is a no.
func askAccepted(ctx context.Context, t terminal, ap daemon.Approving) bool {
	st := termStyles(t)
	t.Printf("Code         %s\n", st.hi(escape(ap.SAS)))
	t.Printf("Device name  \"\u2068%s\u2069\"\n", st.hi(escape(ap.JoinerName)))
	t.Printf("Device ID    %s\n", st.hi(ap.JoinerID.String()))
	if ok, err := confirmOn(ctx, t, "Has the new device accepted the code?"); err == nil && ok {
		return true
	}
	t.Printf("\n")
	return false
}

// approvalCancelled is how an approval ends whose pairing was aborted with
// the result err.
func approvalCancelled(err error) error {
	if err != nil {
		return fmt.Errorf("the approval was cancelled, but the pairing could not be aborted: %w", err)
	}
	return errors.New("the approval was cancelled")
}

func printAdded(t terminal, ap daemon.Approving, done daemon.Approved) {
	t.Printf("%s\n", termStyles(t).ok(fmt.Sprintf("Device %s (%s) was added.", quote(ap.JoinerName), shortID(done.DeviceID.String()))))
}

// revoke asks on the terminal before it revokes a device: a caller
// without a controlling terminal revokes nothing, and a no sends no
// revocation.
func (c *CLI) revoke(ctx context.Context, arg string) error {
	term, err := c.userTerminal(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = term.Close() }()
	a, err := c.admin()
	if err != nil {
		return err
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return err
	}
	d, err := resolveDevice(arg, devs, false)
	if err != nil {
		return err
	}
	named, err := c.askRevoke(ctx, term, devs, d)
	if err != nil {
		return err
	}
	if _, err := a.Revoke(ctx, d.ID); err != nil {
		return err
	}
	printDeviceRevoked(term, named)
	return nil
}

// askRevoke shows what revoking d of devs does and asks for it, with
// errNothingChanged for a no. It returns how the output names d: with the
// ID at the length that tells it apart in the account, so a look-alike name
// cannot pass for another device.
func (c *CLI) askRevoke(ctx context.Context, term terminal, devs []daemon.DeviceInfo, d daemon.DeviceInfo) (string, error) {
	st := termStyles(term)
	n := idLenOf(devs, func(d daemon.DeviceInfo) string { return d.ID.String() })
	name := func(d daemon.DeviceInfo) string {
		return fmt.Sprintf("%s (%s)", quote(d.Name), short(d.ID.String(), n))
	}
	named := name(d)
	term.Printf("Device %s, added %s\n", named, c.stamp(d.AddedAt))
	if d.Self {
		term.Printf("%s\n", st.warn("This is the device you are on: falar stops working here once it is revoked."))
	}
	var enrolled []string
	for _, e := range devs {
		if e.EnrolledBy == d.ID {
			enrolled = append(enrolled, "  "+name(e)+"\n")
		}
	}
	if len(enrolled) > 0 {
		term.Printf("%s\n%s", st.warn("Devices added through its enrollment keys stay active after the revoke:"), strings.Join(enrolled, ""))
	}
	return named, requireYes(ctx, term, "Revoke device "+named+"?")
}

func printDeviceRevoked(t terminal, named string) {
	t.Printf("%s\n", termStyles(t).ok("Device "+named+" was revoked."))
}

// thisDevice returns this device from the list.
func thisDevice(devs []daemon.DeviceInfo) (daemon.DeviceInfo, error) {
	for _, d := range devs {
		if d.Self {
			return d, nil
		}
	}
	return daemon.DeviceInfo{}, errors.New("this device is not in the device list")
}

type rotationJSON struct {
	Seq        uint64   `json:"seq"`
	At         jsonTime `json:"at"`
	LinkHash   string   `json:"link_hash"`
	KeyHash    string   `json:"key_hash"`
	InChain    bool     `json:"in_chain"`
	SignedHere *bool    `json:"signed_here"`
}

// hashGroups writes the first 32 hex digits of a hash in groups of 8.
func hashGroups(hex string) string {
	var g []string
	for i := 0; i+8 <= min(len(hex), 32); i += 8 {
		g = append(g, hex[i:i+8])
	}
	return strings.Join(g, " ")
}

// rotations lists a device's rotate links, to be compared with the same
// listing on another device by device list version and link hash.
func (c *CLI) rotations(ctx context.Context, arg string, asJSON bool) error {
	a, err := c.admin()
	if err != nil {
		return err
	}
	devs, err := a.Devices(ctx)
	if err != nil {
		return err
	}
	self, err := thisDevice(devs)
	if err != nil {
		return err
	}
	d, err := resolveDevice(arg, devs, true)
	if err != nil {
		return err
	}
	rots, err := a.Rotations(ctx, d.ID)
	if err != nil {
		return err
	}
	isSelf := d.ID == self.ID
	if asJSON {
		out := struct {
			DeviceID   string         `json:"device_id"`
			ThisDevice bool           `json:"this_device"`
			Rotations  []rotationJSON `json:"rotations"`
		}{DeviceID: d.ID.String(), ThisDevice: isSelf, Rotations: []rotationJSON{}}
		for _, r := range rots {
			link, _ := r.LinkHash.MarshalText()
			key, _ := r.EncHash.MarshalText()
			rj := rotationJSON{Seq: r.Seq, At: jsonTime(r.Time), LinkHash: string(link), KeyHash: string(key), InChain: !r.NotAccepted}
			if isSelf {
				signed := r.SignedHere
				rj.SignedHere = &signed
			}
			out.Rotations = append(out.Rotations, rj)
		}
		return c.writeJSON(out)
	}
	if len(rots) == 0 {
		c.printf("%s has no key rotations.\n", deviceName(d))
		return nil
	}
	st := c.outStyles()
	head := deviceName(d)
	if isSelf {
		head += ", this device"
	}
	var b block
	b.add("Device", txt(head))
	tb := newTable(column{head: "VERSION", right: true}, column{head: "TIME"}, column{head: "LINK HASH"}, column{head: "NOTE"})
	for _, r := range rots {
		link, _ := r.LinkHash.MarshalText()
		note := txt("")
		switch {
		case r.NotAccepted:
			note = styledTxt(roleWarn, "signed here, not in the device list")
		case isSelf && !r.SignedHere:
			note = styledTxt(roleBad, "NOT signed by this device")
		}
		tb.add(txt(strconv.FormatUint(r.Seq, 10)), txt(c.when(r.Time)), txt(hashGroups(string(link))), note)
	}
	c.printf("%s\n%s\n", b.render(st), tb.render(st))
	c.printf("%s\n", st.dim("Link hashes show their first 32 hex digits; --json gives them in full."))
	c.printf("Compare each version and link hash with falar devices rotations %s run on another device.\n", shortID(d.ID.String()))
	return nil
}

type activityDayJSON struct {
	Day          string `json:"day"`
	SignedTo     int    `json:"signed_to"`
	AcceptedFrom int    `json:"accepted_from"`
	Incomplete   bool   `json:"incomplete"`
}

// activity prints the envelopes this device signed to and accepted from a
// device, per day, or with --entries the block that compare reads.
func (c *CLI) activity(ctx context.Context, p parsed) error {
	req := daemon.ActivityReq{Entries: p.has("--entries")}
	if days, ok := p.flags["--days"]; ok {
		n, err := strconv.Atoi(days)
		switch {
		case !req.Entries:
			return usagef("--days goes only with --entries")
		case err != nil || n < 1 || n > 30:
			return usagef("--days takes 1 to 30")
		}
		req.Days = n
	}
	asJSON := p.has("--json")
	if asJSON && req.Entries {
		return usagef("--json does not go with --entries")
	}
	a, d, err := c.adminDevice(ctx, p.pos[0], true)
	if err != nil {
		return err
	}
	req.Device = d.ID
	rep, err := a.Activity(ctx, req)
	if err != nil {
		return err
	}
	if req.Entries {
		return daemon.WriteActivityBlock(c.Out, rep)
	}
	if asJSON {
		out := struct {
			DeviceID       string            `json:"device_id"`
			CompleteFromAt jsonTime          `json:"complete_from_at"`
			AsOfAt         jsonTime          `json:"as_of_at"`
			Days           []activityDayJSON `json:"days"`
		}{DeviceID: d.ID.String(), CompleteFromAt: jsonTime(rep.SentSince), AsOfAt: jsonTime(rep.AsOf), Days: []activityDayJSON{}}
		for _, day := range rep.Days {
			out.Days = append(out.Days, activityDayJSON{Day: day.Day.UTC().Format(time.DateOnly), SignedTo: day.SignedTo,
				AcceptedFrom: day.AcceptedFrom, Incomplete: day.Incomplete})
		}
		return c.writeJSON(out)
	}
	if len(rep.Days) == 0 {
		c.printf("No envelopes with %s are recorded.\n", deviceName(d))
		return nil
	}
	st := c.outStyles()
	var b block
	b.add("Device", txt(deviceName(d)))
	b.add("Records complete", txt("from "+c.stamp(rep.SentSince)))
	tb := newTable(column{head: "DAY (UTC)"}, column{head: "SIGNED TO IT", right: true}, column{head: "ACCEPTED FROM IT", right: true},
		column{head: "NOTE"})
	incomplete := false
	for _, day := range rep.Days {
		note := txt("")
		if day.Incomplete {
			note, incomplete = styledTxt(roleWarn, "incomplete"), true
		}
		tb.add(txt(day.Day.UTC().Format(time.DateOnly)), txt(strconv.Itoa(day.SignedTo)), txt(strconv.Itoa(day.AcceptedFrom)), note)
	}
	c.printf("%s\n%s", b.render(st), tb.render(st))
	if incomplete {
		c.printf("\n%s\n", st.dim(`"incomplete" marks days on or before the start of this device's records.`))
	}
	return nil
}

// compareActivity compares the block device arg printed for this device,
// read from standard input, with this device's records.
func (c *CLI) compareActivity(ctx context.Context, arg string) error {
	block, err := daemon.ReadActivityBlock(c.In)
	if err != nil {
		return fmt.Errorf("the input was refused, no verdict: %w", err)
	}
	a, d, err := c.adminDevice(ctx, arg, true)
	if err != nil {
		return err
	}
	dev := d.ID
	mine, err := a.Activity(ctx, daemon.ActivityReq{Device: dev, Entries: true, From: block.From})
	if err != nil {
		return err
	}
	cmp, err := daemon.CompareActivity(mine, dev, block)
	if errors.Is(err, daemon.ErrBlockDevices) {
		return fmt.Errorf("the input was refused, no verdict: the block was printed by device %s for device %s, not by device %s for this device",
			shortID(block.Device.String()), shortID(block.Peer.String()), deviceName(d))
	}
	if err != nil {
		return err
	}
	if cmp.Empty() {
		return errors.New("nothing could be compared, no verdict: no time lies both in the block's range and in the range both devices' records cover")
	}
	name := deviceName(d)
	c.printf("Compared the envelopes sent from %s to %s with the block %s printed at %s.\n",
		c.stamp(cmp.From), c.stamp(cmp.To), name, c.stamp(block.AsOf))
	st := c.outStyles()
	c.printf("%s\n", st.warn(daemon.CopyBlockNote))
	c.printf("%s.\n", plural(cmp.Matched, "envelope matches", "envelopes match"))
	c.printEntries(cmp.OwnKeyMisused, roleBad, fmt.Sprintf("Device %s's block lists envelopes as accepted from this device that this device never signed (or signed differently); "+
		"if the block came unaltered from device %s, this device's key signed envelopes this device did not send.", name, name))
	c.printEntries(cmp.PeerKeyMisused, roleBad, fmt.Sprintf("This device accepted envelopes from device %s that its block does not list as signed, or lists with other content: "+
		"the key of device %s is in other hands.", name, name))
	c.printEntries(cmp.NotAcceptedThere, roleWarn, fmt.Sprintf("Envelopes this device signed that device %s has not accepted: dropped, or not delivered yet. "+
		"This says nothing about either key.", name))
	c.printEntries(cmp.NotAcceptedHere, roleWarn, fmt.Sprintf("Envelopes device %s signed that this device has not accepted: dropped, or not delivered yet. "+
		"This says nothing about either key.", name))
	c.printEntries(cmp.Unjudged, roleHead, "Entries outside the compared range, with no verdict:")
	if len(cmp.OwnKeyMisused)+len(cmp.PeerKeyMisused) > 0 {
		return errors.New("the comparison shows a key signing envelopes its device did not send")
	}
	c.printf("%s\n", st.ok("No sign of a misused key in the compared range."))
	return nil
}

// printEntries lists es under title, which r styles.
func (c *CLI) printEntries(es []daemon.ActivityEntry, r role, title string) {
	if len(es) == 0 {
		return
	}
	c.printf("%s\n", c.outStyles().line(r, title))
	for _, e := range es {
		c.printf("  %s %s %s %s %s\n", escape(e.Dir), e.SentAt.Format(time.RFC3339), escape(e.Lane), escape(e.Form), escape(e.ID))
	}
}
