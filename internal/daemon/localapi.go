package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"falar.dev/falar/internal/proctab"
	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/envelope"
)

// Caps for the bodies of the local sockets. A send carries up to
// envelope.MaxText of text, which JSON escapes can grow sixfold, and up to
// envelope.MaxFiles file paths.
const (
	MaxLocalRequest  = 512 << 10
	MaxLocalSmall    = 8 << 10
	MaxLocalResponse = 16 << 20
)

// Daemon states shown by /status.
const (
	StateRunning      = "running"
	StateNotSetUp     = "not set up, run falar login"
	StateTokenRevoked = "the relay no longer accepts this device's token; run falar login in a terminal"
	StatePaused       = "this machine is paused: the account has more machines than its plan allows; falar plan shows which ones are paused and what to do"
)

// TextStopped refuses a send, an approval or a link change in a stop.
const TextStopped = "falar is paused by a security alarm; run falar status in a terminal to see the reason"

// Warning is one combined warning as /status shows it.
type Warning struct {
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Count   int       `json:"count"`
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`
	Detail  string    `json:"detail"`
}

// Status answers daemon GET /status.
type Status struct {
	State      string       `json:"state"`
	Account    string       `json:"account,omitempty"`
	DeviceID   devicekey.ID `json:"device_id,omitzero"`
	DeviceName string       `json:"device_name,omitempty"`
	Transport  string       `json:"transport,omitempty"`
	Connected  bool         `json:"connected"`
	ChainSeq   uint64       `json:"chain_seq"`
	Stops      Stops        `json:"stops"`
	Warnings   []Warning    `json:"warnings"`
	// MoreWarnings counts the stored warnings Warnings leaves out.
	MoreWarnings int    `json:"more_warnings,omitempty"`
	Unread       int    `json:"unread"`
	Version      string `json:"version"`
	// LatestVersion is the latest release when it is newer than Version;
	// like the directories, /status sends it only when asked, with
	// latest=1.
	LatestVersion string             `json:"latest_version,omitempty"`
	Sessions      []LocalSessionInfo `json:"sessions"`
	// Links counts the links that have not ended.
	Links int `json:"links"`
}

// LocalSessionInfo is a live session of this device as /status shows it.
// Wake says how the session is woken: one of the Wake values. Dir is its
// directory, empty while unknown; /status sends it only when asked with
// dirs=1, since a falar mcp of an earlier release refuses fields it does
// not know.
type LocalSessionInfo struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Harness  string    `json:"harness"`
	Status   string    `json:"status"`
	HookSeen time.Time `json:"hook_seen,omitzero"`
	Wake     string    `json:"wake"`
	Dir      string    `json:"dir,omitempty"`
}

// Wake values of LocalSessionInfo.
const (
	WakeInbox      = "inbox"       // through its falar mcp's inbox socket
	WakeCodexQueue = "codex_queue" // through codex queue
	WakePaused     = "paused"      // the wake budget is used up
	WakeBypass     = "bypass"      // its permission mode is bypass or unknown
	WakeNone       = "none"
)

// Routes of daemon.sock for the harness integrations.
const (
	PathHookEvent    = "/hooks/event"
	PathSessionsWake = "/sessions/wake"
)

// Register is daemon POST /sessions/register. The daemon takes the
// processes from the connection: the registering falar mcp is the caller
// and the harness its parent, or the caller itself with SelfBound.
// HarnessPID and MCPPID of the body are only read by earlier releases.
type Register struct {
	HarnessPID       int    `json:"harness_pid"`
	Harness          string `json:"harness"`
	Workdir          string `json:"workdir"`
	HarnessSessionID string `json:"harness_session_id,omitempty"`
	MCPPID           int    `json:"mcp_pid,omitempty"`
	SelfBound        bool   `json:"self_bound,omitempty"`
	HarnessStart     int64  `json:"-"`
	MCPStart         int64  `json:"-"`
	// Projects is set by QueryProjects: the falar mcp knows project
	// messages.
	Projects bool `json:"-"`
}

// HookEvent is daemon POST /hooks/event: one harness hook, as falar hook
// passes it on. Event is one of the Hook values. The daemon replaces
// HarnessPID by the harness it finds above the calling process.
type HookEvent struct {
	Event            string `json:"event"`
	Harness          string `json:"harness"`
	HarnessSessionID string `json:"harness_session_id"`
	HarnessPID       int    `json:"harness_pid"`
	HarnessStart     int64  `json:"-"`
	Workdir          string `json:"workdir"`
	Source           string `json:"source,omitempty"`
	Reason           string `json:"reason,omitempty"`
	PermissionMode   string `json:"permission_mode,omitempty"`
	AgentID          string `json:"agent_id,omitempty"`
	StopHookActive   bool   `json:"stop_hook_active,omitempty"`
	NoticeTurn       bool   `json:"notice_turn,omitempty"`
	CodexHome        string `json:"codex_home,omitempty"`
}

// Hook events.
const (
	HookSessionStart     = "session_start"
	HookUserPromptSubmit = "user_prompt_submit"
	HookPostToolUse      = "post_tool_use"
	HookStop             = "stop"
	HookStopFailure      = "stop_failure"
	HookInterrupt        = "interrupt"
	HookSessionEnd       = "session_end"
)

// HookAnswer answers a hook event: Context to add to the model's context,
// or, for a Codex stop, Block with its Reason.
type HookAnswer struct {
	Context string `json:"context,omitempty"`
	Block   bool   `json:"block,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// WakeWait is daemon POST /sessions/wake.
type WakeWait struct {
	Session string `json:"session"`
}

// WakeAnswer answers a wake wait; Wake is false when it timed out.
type WakeAnswer struct {
	Wake   bool `json:"wake"`
	Unread int  `json:"unread"`
}

// LocalSession answers a register or a rename.
type LocalSession struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Peer is a session of the account. Machine is the device's name in the
// verified chain; Name is what the session's daemon reported. LastSeenAt
// is the relay's last contact; /peers sends it only when asked with
// last_seen=1, since a falar mcp of an earlier release refuses fields it
// does not know.
type Peer struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Machine    string       `json:"machine"`
	DeviceID   devicekey.ID `json:"device_id"`
	Harness    string       `json:"harness"`
	Status     string       `json:"status"`
	Self       bool         `json:"self"`
	LastSeenAt *time.Time   `json:"last_seen_at,omitempty"`
}

// SendReq is daemon POST /send. To is a session ID or a session name;
// Link, instead of To, is the label or ID of a link the sending session
// holds. Project, beside To, is the label or ID of a project the sending
// session is in, and To then a session of the other person by name or ID,
// ProjectToFree or ProjectToAll. Files are absolute paths of files to send
// with the text, at most envelope.MaxFiles; with files the text may be empty.
type SendReq struct {
	FromSession string   `json:"from_session"`
	To          string   `json:"to"`
	Link        string   `json:"link,omitempty"`
	Project     string   `json:"project,omitempty"`
	Text        string   `json:"text"`
	Files       []string `json:"files,omitempty"`
}

// SendRes answers a send. Queued reports that the relay does not hold the
// message yet; Status says why: it waits in the outbox, or for a usable
// key of its recipient. A send with files, and a send queued behind one,
// answers queued at once. SentTo names the sessions a send over a project
// goes to.
type SendRes struct {
	ID     string   `json:"id"`
	Queued bool     `json:"queued"`
	Status string   `json:"status"`
	SentTo []string `json:"sent_to,omitempty"`
}

// Send statuses.
const (
	SendSent   = "sent"   // the relay accepted it
	SendQueued = "queued" // sealed, waiting in the outbox
	SendHeld   = "held"   // not sealed until the recipient's key can be used
)

// ReadReq is daemon POST /read.
type ReadReq struct {
	Session string `json:"session"`
	Limit   int    `json:"limit"`
}

// WaitReq is daemon POST /wait.
type WaitReq struct {
	Session string `json:"session"`
	Seconds int    `json:"seconds"`
}

// ReadRes answers a read or a wait. Unread counts the messages left.
type ReadRes struct {
	Messages []InMessage `json:"messages"`
	Unread   int         `json:"unread"`
}

// InMessage is a received message. FromSession and FromDevice come from the
// signed header, FromMachine from the verified chain, and FromSessionName
// from the session list only when it maps FromSession to FromDevice. A
// message over a link has Link, this side's label for it, and none of the
// From fields. One over a project, sent only when asked with QueryProjects,
// has Project, this side's label for it, How, one of the ProjectHow values,
// and for ProjectHowAll in Others how many other sessions got it; its
// FromSession is the ID made for the project and FromSessionName the other
// side's text.
type InMessage struct {
	ID              string       `json:"id"`
	Link            string       `json:"link,omitempty"`
	Project         string       `json:"project,omitempty"`
	How             string       `json:"how,omitempty"`
	Others          int          `json:"others,omitempty"`
	FromSession     string       `json:"from_session"`
	FromSessionName string       `json:"from_session_name,omitempty"`
	FromDevice      devicekey.ID `json:"from_device,omitzero"`
	FromMachine     string       `json:"from_machine"`
	Text            string       `json:"text"`
	SentAt          time.Time    `json:"sent_at"`
	Files           []InFile     `json:"files,omitempty"`
}

// InFile is a file of a received message. Name is the sender's name for
// it; Path is where it landed, or Error says why it did not.
type InFile struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Path  string `json:"path,omitempty"`
	Error string `json:"error,omitempty"`
}

// SentReq is daemon POST /sent: the text messages Session sent, newest
// first, or only the one ID names.
type SentReq struct {
	Session string `json:"session"`
	ID      string `json:"id,omitempty"`
	Limit   int    `json:"limit"`
}

// SentRes answers a sent listing.
type SentRes struct {
	Messages []SentMessage `json:"messages"`
}

// SentMessage is a text message a session sent. Status is held, queued,
// uploading, sent, delivered, read, expired, refused or failed; Error says
// why a send failed. A send over a link has Link, the link's label, and no
// To fields. One over a project, sent only when asked with QueryProjects, has
// Project, its label, How, and in SentTo the sessions it went to, of which
// Delivered and Read count those that have it and those that read it.
// Status is then that of the copy that got least far.
type SentMessage struct {
	ID          string       `json:"id"`
	Link        string       `json:"link,omitempty"`
	Project     string       `json:"project,omitempty"`
	How         string       `json:"how,omitempty"`
	SentTo      []string     `json:"sent_to,omitempty"`
	Delivered   int          `json:"delivered,omitempty"`
	Read        int          `json:"read,omitempty"`
	ToSession   string       `json:"to_session"`
	ToDevice    devicekey.ID `json:"to_device,omitzero"`
	SentAt      time.Time    `json:"sent_at"`
	Status      string       `json:"status"`
	DeliveredAt time.Time    `json:"delivered_at,omitzero"`
	ReadAt      time.Time    `json:"read_at,omitzero"`
	Error       string       `json:"error,omitempty"`
}

// Link routes. PathLinks lists links on both sockets; the others are
// admin.sock routes, LinkPath naming one link by its ID or label.
const (
	PathLinks        = "/links"
	PathLinkInvite   = "/links/invite"
	PathLinkRedeem   = "/links/redeem"
	PathLinkSessions = "/links/sessions"

	LinkStepAccept = "accept"
	LinkStepScope  = "scope"
	LinkStepRevoke = "revoke"
	// LinkStepFingerprint shows a redeemed link's fingerprint again, and
	// LinkStepInvite an invite nobody redeemed yet.
	LinkStepFingerprint = "fingerprint"
	LinkStepInvite      = "invite"
)

// LinkPath is the admin route of step for the link with ID or label link.
func LinkPath(link, step string) string {
	return PathLinks + "/" + url.PathEscape(link) + "/" + step
}

// Link roles and states of LinkInfo.
const (
	LinkRoleInviter  = "inviter"
	LinkRoleRedeemer = "redeemer"

	LinkInvited   = "invited"
	LinkRedeeming = "redeeming"
	LinkRedeemed  = "redeemed"
	LinkActive    = "active"
	LinkEnded     = "ended"
)

// LinkInfo is a link of this device. Session is the linked session name
// and Holder the live session holding it, if any. FilesIn and Wake are this
// side's inbound scope, FilesOut whether the other side accepts files.
// Ended is the end reason's text. Fingerprint is set only by admin.sock:
// for an active link, and in the answer to a redemption.
type LinkInfo struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	Session     string    `json:"session"`
	Holder      string    `json:"holder,omitempty"`
	Role        string    `json:"role"`
	State       string    `json:"state"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	FilesIn     bool      `json:"files_in"`
	Wake        bool      `json:"wake"`
	FilesOut    bool      `json:"files_out"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Ended       string    `json:"ended,omitempty"`
	// Unread counts the messages the link delivered that are still unread.
	Unread int `json:"unread,omitempty"`
}

// LinkFingerprint answers admin POST /links/{link}/fingerprint.
type LinkFingerprint struct {
	Fingerprint string `json:"fingerprint"`
}

// LinksReq is POST /links on either socket: every link of the device with
// an empty Session, else the links Session holds.
type LinksReq struct {
	Session string `json:"session,omitempty"`
}

// LinkInviteReq is admin POST /links/invite. Dir is the session's
// directory as the terminal showed it; the daemon refuses another.
type LinkInviteReq struct {
	Session string `json:"session"`
	Dir     string `json:"dir"`
	Label   string `json:"label"`
}

// LinkInvite answers an invite. Invite is the invite string, shown only on
// the terminal.
type LinkInvite struct {
	ID        string    `json:"id"`
	Invite    string    `json:"invite"`
	ExpiresAt time.Time `json:"expires_at"`
}

// LinkSession is a live session of this device as admin GET
// /links/sessions lists it, with the directory a link of it binds to.
type LinkSession struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Dir  string `json:"dir"`
}

// LinkRedeemReq is admin POST /links/redeem; Files and Wake are this
// side's inbound scope, and Dir is as for LinkInviteReq.
type LinkRedeemReq struct {
	Session string `json:"session"`
	Dir     string `json:"dir"`
	Invite  string `json:"invite"`
	Label   string `json:"label"`
	Files   bool   `json:"files"`
	Wake    bool   `json:"wake"`
}

// LinkScope is admin POST /links/{link}/scope: this side's inbound scope.
type LinkScope struct {
	Files bool `json:"files"`
	Wake  bool `json:"wake"`
}

// LinkAcceptReq is admin POST /links/{link}/accept. Fingerprint is what
// the person typed; the daemon refuses another link's.
type LinkAcceptReq struct {
	Fingerprint string `json:"fingerprint"`
	Files       bool   `json:"files"`
	Wake        bool   `json:"wake"`
}

// UnreadReq is daemon POST /unread.
type UnreadReq struct {
	Session string `json:"session"`
}

// UnreadRes answers an unread count.
type UnreadRes struct {
	Unread int `json:"unread"`
}

// RenameReq is daemon POST /rename. Name is the label after the device
// name: the session becomes "<device name>/<Name>".
type RenameReq struct {
	Session string `json:"session"`
	Name    string `json:"name"`
}

// DeviceInfo is one entry of admin GET /devices. SeenAt, Seq and AckAt
// are the newest position this device took from the entry's verified
// envelopes; SeenAt is zero when none arrived. MissingRevokes lists the
// revoke links the entry's position is still below an hour after their
// time. EnrolledBy is, for a device an active enrollment key added, the
// entry that created the key.
type DeviceInfo struct {
	ID             devicekey.ID `json:"id"`
	Name           string       `json:"name"`
	Kind           string       `json:"kind"`
	Restricted     bool         `json:"restricted"`
	AddedSeq       uint64       `json:"added_seq"`
	AddedAt        time.Time    `json:"added_at"`
	Self           bool         `json:"self"`
	KeySince       time.Time    `json:"key_since,omitzero"`
	Rotations      int          `json:"rotations"`
	SeenAt         time.Time    `json:"seen_at,omitzero"`
	Seq            uint64       `json:"seq"`
	AckAt          time.Time    `json:"ack_at,omitzero"`
	MissingRevokes []uint64     `json:"missing_revokes,omitempty"`
	EnrolledBy     devicekey.ID `json:"enrolled_by,omitzero"`
}

// RotationsReq is admin POST /devices/rotations.
type RotationsReq struct {
	Device devicekey.ID `json:"device"`
}

// RotationInfo is a rotate link of the device a rotations listing names.
// SignedHere marks, for this device's own listing, a link in its own link
// record; NotAccepted marks an own rotate link the chain does not hold.
type RotationInfo struct {
	Seq         uint64            `json:"seq"`
	Time        time.Time         `json:"time"`
	EncHash     devicekey.EncHash `json:"enc_hash"`
	LinkHash    chain.Hash        `json:"link_hash"`
	SignedHere  bool              `json:"signed_here"`
	NotAccepted bool              `json:"not_accepted"`
}

// ActivityReq is admin POST /devices/activity. Days is the range of the
// entries, 1 to 30, 0 meaning 30; a non-zero From starts it there instead,
// at most 30 days back.
type ActivityReq struct {
	Device  devicekey.ID `json:"device"`
	Entries bool         `json:"entries"`
	Days    int          `json:"days"`
	From    time.Time    `json:"from,omitzero"`
}

// ActivityReport is what this device (Device) recorded signing to and
// accepting from Peer. Its records were read at AsOf and are complete from
// SentSince; Entries start at From.
type ActivityReport struct {
	Device    devicekey.ID    `json:"device"`
	Peer      devicekey.ID    `json:"peer"`
	SentSince time.Time       `json:"sent_since"`
	AsOf      time.Time       `json:"as_of"`
	From      time.Time       `json:"from"`
	Days      []ActivityDay   `json:"days"`
	Entries   []ActivityEntry `json:"entries,omitempty"`
}

// ActivityDay counts one UTC day's envelopes; Incomplete marks a day on
// or before SentSince.
type ActivityDay struct {
	Day          time.Time `json:"day"`
	SignedTo     int       `json:"signed_to"`
	AcceptedFrom int       `json:"accepted_from"`
	Incomplete   bool      `json:"incomplete"`
}

// ActivityEntry is one envelope signed to or accepted from the peer; Dir is
// store.DirSigned or store.DirAccepted.
type ActivityEntry struct {
	Dir     string           `json:"dir"`
	SentAt  time.Time        `json:"sent_at"`
	Lane    string           `json:"lane"`
	Form    string           `json:"form"`
	ID      string           `json:"id"`
	SigHash envelope.SigHash `json:"sig_hash"`
}

// Approving answers admin POST /pairings/{id}/approve.
type Approving struct {
	SAS        string       `json:"sas"`
	JoinerName string       `json:"joiner_name"`
	JoinerID   devicekey.ID `json:"joiner_id"`
}

// PairingConfirm is admin POST /pairings/{id}/confirm: the code of the
// approval the user said yes to.
type PairingConfirm struct {
	SAS string `json:"sas"`
}

// Approved answers admin POST /pairings/{id}/confirm.
type Approved struct {
	DeviceID devicekey.ID `json:"device_id"`
}

// Revoked answers admin POST /devices/{id}/revoke.
type Revoked struct {
	Seq uint64 `json:"seq"`
}

// ErrorBody is the answer of a failed local request. Error is client-side
// text, never relay text.
type ErrorBody struct {
	Error string `json:"error"`
}

// server serves the daemon and admin sockets. core is nil until the device
// is set up; until then only /status answers.
type server struct {
	uid      int
	peerCred func(net.Conn) (Cred, error)
	procs    func(int) (proctab.Proc, error)
	log      *slog.Logger
	core     atomic.Pointer[daemon]
	// loading is closed when the load of the device's state that is under
	// way ends; nil while none is. loadMu keeps it in step with core.
	loadMu  sync.Mutex
	loading chan struct{}
	// shutdown ends the daemon process; nil where nothing may end it.
	shutdown func()
}

func newServer(log *slog.Logger) *server {
	return &server{uid: os.Getuid(), peerCred: PeerCred, procs: proctab.Read, log: log}
}

// listen opens a unix socket at path with mode 0600. Callers hold the
// daemon lock, so a socket file left at path is stale.
func (sv *server) listen(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// peerConn is an accepted connection with the process that opened it and
// that process's start time, or nil when it could not be read.
type peerConn struct {
	net.Conn
	peer  Cred
	start *int64
}

// peerKey is the context key of a request's peerConn.
type peerKey struct{}

// openedBy reports whether p is the process that opened the connection a
// request came over, and not a later one with its PID.
func openedBy(ctx context.Context, p proctab.Proc) bool {
	c, _ := ctx.Value(peerKey{}).(peerConn)
	return c.start != nil && *c.start == p.Start
}

// peerFrom returns the process that opened the connection a request came
// over.
func peerFrom(ctx context.Context) (Cred, bool) {
	c, ok := ctx.Value(peerKey{}).(peerConn)
	return c.peer, ok && c.peer.PID > 0
}

// uidListener accepts only connections from the daemon's own user.
type uidListener struct {
	net.Listener
	sv *server
}

func (l uidListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, err := l.sv.peerCred(c)
		if err == nil && peer.UID == l.sv.uid {
			pc := peerConn{Conn: c, peer: peer}
			if p, err := l.sv.procs(peer.PID); err == nil {
				pc.start = &p.Start
			}
			return pc, nil
		}
		l.sv.log.Warn("refused a local connection from another user", "uid", peer.UID, "err", err)
		_ = c.Close()
	}
}

// serve answers on ln until ctx ends.
func (sv *server) serve(ctx context.Context, ln net.Listener, admin bool) error {
	srv := &http.Server{Handler: sv.handler(admin), ReadHeaderTimeout: 10 * time.Second, ErrorLog: slog.NewLogLogger(sv.log.Handler(), slog.LevelWarn),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(peerConn); ok {
				return context.WithValue(ctx, peerKey{}, pc)
			}
			return ctx
		}}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.Serve(uidListener{Listener: ln, sv: sv})
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// TextLoading answers a request that came during a load that takes too long.
const TextLoading = "the falar daemon is still starting; try again in a moment"

var (
	errNotSetUp = userErr(http.StatusServiceUnavailable, "%s", StateNotSetUp)
	errLoading  = userErr(http.StatusServiceUnavailable, "%s", TextLoading)
)

// adminRoute is a route of admin.sock. It is refused to a caller an agent
// may be running, as terminalCheck decides, unless open says why not.
type adminRoute struct {
	pattern string
	open    string
	handle  http.HandlerFunc
}

// ownOpRoutes are the routes that also let in the falar mcp of the session
// that prepared the operation their path names, as dialogMCP tells it,
// which always runs below its harness. confirmOp then takes only the
// answer to a dialog from it.
var ownOpRoutes = map[string]bool{
	"GET " + PathOps + "/{id}":                   true,
	"POST " + PathOps + "/{id}/" + OpStepConfirm: true,
}

func (sv *server) adminRoutes() []adminRoute {
	return append(sv.projectAdminRoutes(), []adminRoute{
		{"GET /devices", "lists what every device sees", route(sv, func(d *daemon, _ context.Context, _ struct{}) ([]DeviceInfo, error) {
			return d.devices()
		})},
		{"POST /devices/rotations", "lists the public chain", route(sv, (*daemon).rotations)},
		{"POST /devices/activity", "reads this device's own records", route(sv, (*daemon).activity)},
		{"GET /pairings", "lists waiting devices without their codes", route(sv, func(d *daemon, ctx context.Context, _ struct{}) ([]api.PairingSummary, error) {
			return d.pairings(ctx)
		})},
		{"POST /pairings/{id}/approve", "", routeID(sv, (*daemon).approve)},
		{"POST /pairings/{id}/confirm", "", optionalBody(routeLink(sv, (*daemon).confirm))},
		{"POST /pairings/{id}/abort", "", routeID(sv, func(d *daemon, ctx context.Context, id string) (struct{}, error) {
			return struct{}{}, d.abortPairing(ctx, id)
		})},
		{"POST /devices/{id}/revoke", "", routeID(sv, func(d *daemon, ctx context.Context, id string) (Revoked, error) {
			dev, err := devicekey.ParseID(id)
			if err != nil {
				return Revoked{}, userErr(http.StatusBadRequest, "invalid device ID")
			}
			return d.revoke(ctx, dev)
		})},
		{"GET " + PathLinkSessions, "lists the live sessions", route(sv, func(d *daemon, _ context.Context, _ struct{}) ([]LinkSession, error) {
			return d.linkSessions()
		})},
		{"POST " + PathLinks, "lists fingerprints of active links only", route(sv, (*daemon).adminLinks)},
		{"POST " + PathLinks + "/{id}/" + LinkStepFingerprint, "", routeID(sv, (*daemon).linkFingerprint)},
		{"POST " + PathLinkInvite, "", route(sv, (*daemon).inviteLink)},
		{"POST " + PathLinkRedeem, "", route(sv, (*daemon).redeemLink)},
		{"POST " + PathLinks + "/{id}/" + LinkStepAccept, "", routeLink(sv, (*daemon).acceptLink)},
		{"POST " + PathLinks + "/{id}/" + LinkStepScope, "", routeLink(sv, (*daemon).scopeLink)},
		{"POST " + PathLinks + "/{id}/" + LinkStepRevoke, "", routeID(sv, (*daemon).revokeLink)},
		{"GET " + PathLinks + "/{id}/" + LinkStepInvite, "", routeID(sv, func(d *daemon, _ context.Context, id string) (LinkInvite, error) {
			return d.linkInvite(id)
		})},
		{"POST /sessions/{id}/end", "", routeID(sv, (*daemon).endSession)},
		{"POST /sessions/{id}/asking", "", routeID(sv, func(d *daemon, _ context.Context, id string) (struct{}, error) {
			return d.allowAsking(id)
		})},
		{"GET " + PathOps, "", route(sv, func(d *daemon, ctx context.Context, _ struct{}) ([]OpView, error) {
			return d.opViews(ctx)
		})},
		{"GET " + PathOps + "/{id}", "", routeID(sv, (*daemon).opView)},
		{"POST " + PathOps + "/{id}/" + OpStepConfirm, "", routePeerID(sv, (*daemon).confirmOp)},
		{"POST " + PathOps + "/{id}/" + OpStepDecline, "", routeLink(sv, (*daemon).adminDeclineOp)},
		{"GET " + PathAccount, "reads the account", route(sv, func(d *daemon, ctx context.Context, _ struct{}) (api.Account, error) {
			return d.accountInfo(ctx)
		})},
		{"POST " + PathWithdraw, "", route(sv, (*daemon).withdraw)},
		{"GET " + PathPlan, "reads the plan", route(sv, func(d *daemon, ctx context.Context, _ struct{}) (api.Plan, error) {
			return d.plan(ctx)
		})},
		{"POST " + PathPlanCheckout, "", route(sv, (*daemon).planCheckout)},
		{"POST " + PathPlanPortal, "", route(sv, func(d *daemon, ctx context.Context, _ struct{}) (api.PlanPage, error) {
			return d.planPortal(ctx)
		})},
		{"POST " + PathPlanMachines, "", route(sv, func(d *daemon, ctx context.Context, r api.PlanMachines) (struct{}, error) {
			return struct{}{}, d.planMachines(ctx, r)
		})},
		// Served set up or not: every command asks before it confirms.
		{"POST " + PathTerminalCheck, "is the check itself", func(w http.ResponseWriter, r *http.Request) {
			d, ok := sv.loadedCore(r.Context())
			if !ok {
				sv.fail(w, errRefused)
				return
			}
			sv.answer(w, struct{}{}, sv.terminalCheck(r.Context(), d))
		}},
		// Served set up or not.
		{"POST /shutdown", "only stops the daemon, which a login does before it moves the state aside", func(w http.ResponseWriter, _ *http.Request) {
			if sv.shutdown == nil {
				sv.fail(w, userErr(http.StatusNotFound, "this daemon cannot be shut down"))
				return
			}
			writeLocal(w, http.StatusOK, struct{}{})
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			sv.shutdown()
		}},
	}...)
}

// ownMCPKey marks the context of a request userOnly let in only because it
// comes from the operation's own falar mcp.
type ownMCPKey struct{}

// userOnly runs h only for a caller terminalCheck does not refuse or, with
// ownOp, for the falar mcp that prepared the operation the path names.
// Until the device's state is loaded nothing knows the live sessions, so
// nothing runs.
func (sv *server) userOnly(h http.HandlerFunc, ownOp bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, err := sv.ready(r.Context())
		if err != nil {
			sv.fail(w, err)
			return
		}
		if err := sv.terminalCheck(r.Context(), d); err != nil {
			if !ownOp || !sv.fromOwnMCP(r) {
				sv.fail(w, err)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), ownMCPKey{}, true))
		}
		h(w, r)
	}
}

// fromOwnMCP reports whether r comes from the falar mcp of the session
// that prepared the operation its path names. A withdrawal has no dialog,
// so nothing of one is for a falar mcp.
func (sv *server) fromOwnMCP(r *http.Request) bool {
	d := sv.core.Load()
	peer, ok := peerFrom(r.Context())
	if d == nil || !ok {
		return false
	}
	if p, err := sv.procs(peer.PID); err != nil || !openedBy(r.Context(), p) {
		return false
	}
	o, err := d.findOp(r.PathValue("id"))
	return err == nil && o.Kind != OpWithdraw && d.checkOpPeer(o.SessionID, peer, d.dialogMCP) == nil
}

func (sv *server) handler(admin bool) http.Handler {
	mux := http.NewServeMux()
	if admin {
		for _, r := range sv.adminRoutes() {
			h := r.handle
			if r.open == "" {
				h = sv.userOnly(h, ownOpRoutes[r.pattern])
			}
			mux.HandleFunc(r.pattern, h)
		}
		return mux
	}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		st := Status{State: StateNotSetUp, Version: Version, Sessions: []LocalSessionInfo{}}
		d, ok := sv.loadedCore(r.Context())
		if !ok {
			sv.fail(w, errLoading)
			return
		}
		if d != nil {
			st = d.status()
		}
		q := r.URL.Query()
		if q.Get("latest") != "1" {
			st.LatestVersion = ""
		}
		if q.Get("dirs") != "1" {
			for i := range st.Sessions {
				st.Sessions[i].Dir = ""
			}
		}
		writeLocal(w, http.StatusOK, st)
	})
	mux.HandleFunc("POST /sessions/register", mayAskProjects(routePeer(sv, (*daemon).registerPeer)))
	mux.HandleFunc("POST "+PathHookEvent, routePeer(sv, (*daemon).hookPeer))
	mux.HandleFunc("POST "+PathSessionsWake, route(sv, (*daemon).wakeWait))
	mux.HandleFunc("GET /peers", func(w http.ResponseWriter, r *http.Request) {
		seen := r.URL.Query().Get("last_seen") == "1"
		route(sv, func(d *daemon, ctx context.Context, _ struct{}) ([]Peer, error) {
			list, err := d.activePeers(ctx)
			if !seen {
				for i := range list {
					list[i].LastSeenAt = nil
				}
			}
			return list, err
		})(w, r)
	})
	mux.HandleFunc("POST /send", route(sv, (*daemon).send))
	mux.HandleFunc("POST /read", mayAskProjects(route(sv, (*daemon).read)))
	mux.HandleFunc("POST /wait", mayAskProjects(route(sv, (*daemon).wait)))
	mux.HandleFunc("POST /rename", route(sv, (*daemon).rename))
	mux.HandleFunc("POST /unread", mayAskProjects(route(sv, (*daemon).unread)))
	mux.HandleFunc("POST /sent", mayAskProjects(route(sv, (*daemon).sent)))
	mux.HandleFunc("POST "+PathLinks, route(sv, (*daemon).links))
	mux.HandleFunc("POST "+PathProjects, route(sv, (*daemon).sessionProjects))
	mux.HandleFunc("POST "+PathProjectHide, route(sv, (*daemon).hideSession))
	mux.HandleFunc("POST "+PathOps, routePeer(sv, (*daemon).prepareOp))
	mux.HandleFunc("POST "+PathOps+"/{id}/"+OpStepDecline, routePeerID(sv, (*daemon).declineOp))
	mux.HandleFunc("POST "+PathOps+"/{id}/"+OpStepWaiting, routePeerID(sv, (*daemon).opWaits))
	return mux
}

// route decodes a request body into Req (none for GET), calls fn and
// writes its answer.
func route[Req, Res any](sv *server, fn func(*daemon, context.Context, Req) (Res, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, err := sv.ready(r.Context())
		if err != nil {
			sv.fail(w, err)
			return
		}
		var req Req
		if r.Method != http.MethodGet {
			limit := int64(MaxLocalSmall)
			if r.URL.Path == "/send" {
				limit = MaxLocalRequest
			}
			if err := api.Decode(r.Body, limit, &req); err != nil {
				sv.fail(w, userErr(http.StatusBadRequest, "malformed request"))
				return
			}
		}
		res, err := fn(d, r.Context(), req)
		sv.answer(w, res, err)
	}
}

// routePeer is route for a request whose caller matters.
func routePeer[Req, Res any](sv *server, fn func(*daemon, context.Context, Cred, Req) (Res, error)) http.HandlerFunc {
	return route(sv, func(d *daemon, ctx context.Context, req Req) (Res, error) {
		peer, ok := peerFrom(ctx)
		if !ok {
			var none Res
			return none, errors.New("daemon: a local connection without a process")
		}
		return fn(d, ctx, peer, req)
	})
}

func routeID[Res any](sv *server, fn func(*daemon, context.Context, string) (Res, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, err := sv.ready(r.Context())
		if err != nil {
			sv.fail(w, err)
			return
		}
		res, err := fn(d, r.Context(), r.PathValue("id"))
		sv.answer(w, res, err)
	}
}

// routePeerID is routeLink for a request whose caller matters.
func routePeerID[Req, Res any](sv *server, fn func(*daemon, context.Context, Cred, string, Req) (Res, error)) http.HandlerFunc {
	return routeLink(sv, func(d *daemon, ctx context.Context, id string, req Req) (Res, error) {
		peer, ok := peerFrom(ctx)
		if !ok {
			var none Res
			return none, errors.New("daemon: a local connection without a process")
		}
		return fn(d, ctx, peer, id, req)
	})
}

// routeLink is route for a request on the link or operation its path
// names.
func routeLink[Req, Res any](sv *server, fn func(*daemon, context.Context, string, Req) (Res, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, err := sv.ready(r.Context())
		if err != nil {
			sv.fail(w, err)
			return
		}
		var req Req
		if err := api.Decode(r.Body, MaxLocalSmall, &req); err != nil {
			sv.fail(w, userErr(http.StatusBadRequest, "malformed request"))
			return
		}
		res, err := fn(d, r.Context(), r.PathValue("id"), req)
		sv.answer(w, res, err)
	}
}

// optionalBody has h read a request without a body, as an earlier release
// sends it, as one that gives nothing.
func optionalBody(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength == 0 {
			r.Body = io.NopCloser(strings.NewReader("{}"))
		}
		h(w, r)
	}
}

func (sv *server) answer(w http.ResponseWriter, res any, err error) {
	if err != nil {
		sv.fail(w, err)
		return
	}
	writeLocal(w, http.StatusOK, res)
}

func writeLocal(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers with client-side text only: a user error as is, a relay
// error by its code's text, the chain manager's errors by fixed sentences,
// anything else as an internal error that only the log details.
func (sv *server) fail(w http.ResponseWriter, err error) {
	var ue *userError
	var ae *relay.APIError
	status, text := http.StatusInternalServerError, "internal error, see the daemon log"
	switch {
	case errors.As(err, &ue):
		status, text = ue.status, ue.text
	case errors.As(err, &ae):
		status, text = http.StatusBadGateway, ae.Error()
	case errors.Is(err, ErrRotateRefused):
		status, text = http.StatusConflict, ErrRotateRefused.Error()
	case errors.Is(err, ErrRefused):
		status, text = http.StatusConflict, ErrRefused.Error()
	case errors.Is(err, ErrPending):
		status, text = http.StatusAccepted, "the relay has not confirmed this change yet; it is sent again with the next change"
	case errors.Is(err, ErrConflict):
		status, text = http.StatusConflict, "another device changed the device list at the same time; try again"
	case errors.Is(err, ErrStopped):
		status, text = http.StatusConflict, errStopped.Error()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		status, text = http.StatusGatewayTimeout, "the request was cancelled or timed out"
	default:
		sv.log.Error("local request failed", "err", err)
	}
	writeLocal(w, status, ErrorBody{Error: text})
}
