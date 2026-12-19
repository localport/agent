// Package launcher is the privilege boundary between the unprivileged network
// agent and the root session launcher, `localport __launcher`.
//
// The agent connects to the launcher's Unix socket, sends one Request (with
// the session channel's file descriptor attached for a session kind) and
// reads Responses until the connection ends. The launcher authorizes the
// connection by the peer's uid, re-reads the root-owned device config,
// refuses anything that config does not enable, and starts one
// `localport __helper` per session. The helper and the agent then talk
// over the channel descriptor with the frames in frame.go; the launcher never
// sees session bytes.
//
// Every message on the request connection is a 4-byte big-endian length and
// a JSON object. The launcher never parses anything but these typed fields.
package launcher

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/errcode"
)

// Version is the request schema version; any other is refused CodeVersionMismatch.
const Version = 1

// AgentAccount is the system account the network agent runs as: the only
// peer the launcher serves, and never a session login. It is _localport on
// macOS and localport elsewhere.
const AgentAccount = agentaccount.Name

// SessionAccount is the login of every session of a session_account device:
// an account that owns nothing and belongs to no other group.
const SessionAccount = agentaccount.Session

// MaxMessage bounds one request or response body in bytes.
const MaxMessage = 4 << 10

// Kinds a request may carry.
const (
	KindTerminal = "terminal"
	KindExec     = "exec"
	KindSFTP     = "sftp"
	KindProbe    = "probe"
	// KindForward starts one connection's networking helper: the forward server,
	// run as the login, dials and listens for its port forwards (forwardwire.go).
	KindForward = "forward"
	// KindStatus opens the status publication of the process serving the
	// devices (the device service, or a root foreground run's agent child):
	// after the launcher answers Publishing, the connection carries status
	// frames (status.go) until it closes. It takes no helper slot. Over a
	// broker, Server.RunStatus decides whether it is served.
	KindStatus = "status"
	// KindConnect asks a per-run launcher's broker (Server.ServeBroker) for a
	// fresh launcher connection, answered Connected with its agent end
	// attached. Validate refuses it: no launcher socket takes it.
	KindConnect = "connect"
	// KindAck is the child's receipt of a descriptor a broker answer carried:
	// the launcher keeps its copy of that descriptor until the receipt.
	// Validate refuses it.
	KindAck = "ack"
)

// Refusal codes. The agent maps each to a session error code.
const (
	CodeBadRequest         = "bad_request"
	CodeUnsupportedKind    = "unsupported_kind"
	CodeDeviceUnknown      = "device_unknown"
	CodeKindNotEnabled     = "kind_not_enabled"
	CodeLoginNotEnabled    = "login_not_enabled"
	CodeBusy               = "busy"
	CodeAccountUnavailable = "account_unavailable"
	CodeAccountRefused     = "account_refused"
	CodePAMFailed          = "pam_failed"
	CodeSpawnFailed        = "spawn_failed"
	CodeConfigUnreadable   = "config_unreadable"
	CodeInternal           = "internal"
	// CodeHostLoginUnavailable: in the agent-host image the helper cannot run
	// a host build (no build the host's loader loads, a malformed or closed
	// build descriptor set, an invalid host PAM service, or a failed loader
	// exec; the agent-host paragraph of docs/PROTOCOL.md).
	CodeHostLoginUnavailable = "host_login_unavailable"
	// CodeVersionMismatch refuses a request of another Version: the agent
	// and the launcher service come from different releases.
	CodeVersionMismatch = "version_mismatch"
	// CodeFullDiskAccessRequired refuses, on macOS without Full Disk Access, a
	// shell that cannot start as its own responsible process or a files_root
	// inside a protected folder.
	CodeFullDiskAccessRequired = "full_disk_access_required"
	// CodeContextUnknown refuses a helper start whose Context names no
	// admitted open connection of this launcher's monitor.
	CodeContextUnknown = "context_unknown"
	// CodeNotAdmitted refuses a helper start whose kind, login or file access
	// the connection's admitted certificate does not allow.
	CodeNotAdmitted = "not_admitted"
	// CodeBinaryReplaced refuses, on macOS, a helper start after an upgrade
	// replaced the helper's file since the launcher started: the launcher
	// restarts on the new release (the device service's upgrade step, or a
	// foreground run's re-exec), and a retry then succeeds.
	CodeBinaryReplaced = "binary_replaced"
	// CodeRootLoginNotAllowed refuses a root login on a device without
	// allow_root_login: uid 0, or on Windows a token holding Administrators.
	CodeRootLoginNotAllowed = "root_login_not_allowed"
	// CodeStatusElsewhere refuses a brokered KindStatus when the run's
	// launcher serves no status endpoint because a launcher is installed,
	// which owns StatusSocketPath; the publisher goes there instead.
	CodeStatusElsewhere = "status_elsewhere"
	// CodeStatusUnavailable refuses a brokered KindStatus when the run's
	// launcher decided it cannot serve the status endpoint (the status
	// group, the agent account, the service manager or the bind failed), so
	// the run publishes no status; Response.Messages carries the logged cause.
	CodeStatusUnavailable = "status_unavailable"
	// CodeStatusPending refuses a brokered KindStatus while the run's
	// launcher has not decided its status endpoint within requestTimeout;
	// the publisher retries.
	CodeStatusPending = "status_pending"
	// CodePendingLimit refuses a connection past maxPending connections that
	// have not sent their request yet; the client treats it as the launcher
	// being unavailable (ErrUnavailable) and may retry.
	CodePendingLimit = "pending_limit"
	// CodeSessionAccountUnsafe refuses a session-account session when the
	// session account fails its shape check at the start (for example it was
	// added to another group); the launcher logs the failing rule.
	CodeSessionAccountUnsafe = "session_account_unsafe"
	// CodePAMServiceMissing refuses a session that would open PAM when the
	// PAM service it runs (PAMServiceFor) is not defined, so libpam never
	// falls back to its `other` service; the launcher logs AG185.
	CodePAMServiceMissing = "pam_service_missing"
	// CodePAMUnavailable refuses every session on a host with a PAM
	// configuration where libpam does not load, so no session skips the
	// host's PAM policy; the launcher logs AG191.
	CodePAMUnavailable = "pam_unavailable"
	// CodePAMConfigUnreadable refuses every session on a host where the
	// launcher cannot tell whether a PAM configuration exists (a path it
	// checks cannot be read), so no session skips a policy it could not see;
	// the launcher logs AG195.
	CodePAMConfigUnreadable = "pam_config_unreadable"
)

// contextNameLen is the length of an admission's name (AdmitRequest): 16
// random bytes in lowercase hex.
const contextNameLen = 32

// validContextName reports whether s has an admission name's form.
func validContextName(s string) bool {
	if len(s) != contextNameLen {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Full Disk Access states a probe reports.
const (
	FullDiskAccessGranted = "granted"
	FullDiskAccessDenied  = "denied"
	FullDiskAccessUnknown = "unknown"
)

func validFullDiskAccess(s string) bool {
	return s == FullDiskAccessGranted || s == FullDiskAccessDenied || s == FullDiskAccessUnknown
}

// sessionKind reports whether kind is one of the session kinds whose start
// reads Full Disk Access on macOS: terminal, exec, sftp and forward (its
// server refuses unix socket paths in protected folders without a grant).
func sessionKind(kind string) bool {
	return kind == KindTerminal || kind == KindExec || kind == KindSFTP || kind == KindForward
}

// Request is the one message an agent sends per connection.
type Request struct {
	V      int    `json:"v"`
	Kind   string `json:"kind"`
	Device string `json:"device,omitempty"`
	Login  string `json:"login,omitempty"`
	Cols   int    `json:"cols,omitempty"`
	Rows   int    `json:"rows,omitempty"`
	Term   string `json:"term,omitempty"`
	// Command is an exec session's command line, run by the login's shell
	// with -c; empty runs the login shell itself without a terminal. An exec
	// session has a PTY when Cols and Rows are set, else pipes.
	Command string `json:"command,omitempty"`
	// Env holds the client's LANG and LC_* variables (SSH env requests,
	// ValidEnv); the helper sets them after the login's environment.
	Env map[string]string `json:"env,omitempty"`
	// Pipe is the session channel on Windows: the named pipe the agent
	// created for this session (SessionPipePrefix and 32 hex digits). Unix
	// passes the channel as a descriptor and refuses the field.
	Pipe string `json:"pipe,omitempty"`
	// FilesDownload and FilesUpload are an sftp session's access, from the
	// certificate's files@localport.io option: reading file contents and
	// changing the file system. Only an sftp request carries them.
	FilesDownload bool `json:"files_download,omitempty"`
	FilesUpload   bool `json:"files_upload,omitempty"`
	// ClientAddr is the client's `ip:port` as the edge reported it (an IP
	// literal, no zone), empty when unknown. The helper passes it to PAM
	// (PAM_RHOST), SSH_CLIENT, SSH_CONNECTION and utmp.
	ClientAddr string `json:"client_addr,omitempty"`
	// Context names the admitted connection the session belongs to (the
	// name ConnContext.Admit returned); every session kind carries it, and
	// the launcher starts the session only within that admission, with the
	// admission's logon token when it has one (Windows, LogonRequest).
	Context string `json:"context,omitempty"`
}

// Limits a session request's fields must meet.
const (
	maxTerminalSize = 1000
	maxDeviceRef    = 128
	maxLogin        = 256
	// MaxPassword bounds a logon request's password trailer (LogonRequest).
	MaxPassword = 256
	// MaxCommand bounds an exec command line so the request fits MaxMessage.
	MaxCommand = 2 << 10
	// MaxEnvVars, MaxEnvValue and MaxEnvBytes bound a request's environment to
	// 16 variables, 256-byte values and 1 KiB in all, so a request with a full
	// command still fits MaxMessage.
	MaxEnvVars  = 16
	MaxEnvValue = 256
	MaxEnvBytes = 1 << 10
)

// envNamePattern is the allow-list of client environment variables.
var envNamePattern = regexp.MustCompile(`^(LANG|LC_[A-Z]{1,24})$`)

// ValidEnvVar reports whether a client may set name to value: LANG or LC_*,
// a value of at most MaxEnvValue bytes of UTF-8 with no control character.
func ValidEnvVar(name, value string) bool {
	if !envNamePattern.MatchString(name) || len(value) > MaxEnvValue || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ValidEnv reports whether env is within the bounds and every variable valid.
func ValidEnv(env map[string]string) bool {
	if len(env) > MaxEnvVars {
		return false
	}
	total := 0
	for k, v := range env {
		if !ValidEnvVar(k, v) {
			return false
		}
		total += len(k) + len(v)
	}
	return total <= MaxEnvBytes
}

// SessionPipePrefix starts the name of every per-session channel pipe.
const SessionPipePrefix = `\\.\pipe\localport-session-`

var (
	termPattern = regexp.MustCompile(`^[a-zA-Z0-9.+-]{1,32}$`)
	pipePattern = regexp.MustCompile(`^` + regexp.QuoteMeta(SessionPipePrefix) + `[0-9a-f]{32}$`)
)

// Validate checks the fields of a request for its kind, without the config.
// An sftp request carries no terminal and no command.
func (r Request) Validate() error {
	if r.V != Version {
		return Refusal(CodeVersionMismatch)
	}
	if r.Kind != KindSFTP && (r.FilesDownload || r.FilesUpload) {
		return Refusal(CodeBadRequest)
	}
	switch r.Kind {
	case KindProbe, KindStatus, KindMonitor:
		if r.Device != "" || r.Login != "" || r.Cols != 0 || r.Rows != 0 || r.Term != "" || r.Command != "" ||
			r.Pipe != "" || len(r.Env) != 0 || r.ClientAddr != "" || r.Context != "" {
			return Refusal(CodeBadRequest)
		}
		return nil
	case KindTerminal:
		if r.Command != "" {
			return Refusal(CodeBadRequest)
		}
	case KindExec:
		if len(r.Command) > MaxCommand || !utf8.ValidString(r.Command) || strings.ContainsRune(r.Command, 0) {
			return Refusal(CodeBadRequest)
		}
		if r.Cols == 0 && r.Rows == 0 && r.Term == "" {
			// No PTY: the size checks below do not apply.
			return r.validateCommon()
		}
	case KindSFTP, KindForward:
		// The file server and the forward server run on pipes: no terminal,
		// no command; the forward server takes no client environment.
		if r.Cols != 0 || r.Rows != 0 || r.Term != "" || r.Command != "" || (r.Kind == KindForward && len(r.Env) != 0) {
			return Refusal(CodeBadRequest)
		}
		return r.validateCommon()
	default:
		return Refusal(CodeBadRequest)
	}
	switch {
	case r.Cols < 1 || r.Cols > maxTerminalSize,
		r.Rows < 1 || r.Rows > maxTerminalSize,
		!termPattern.MatchString(r.Term):
		return Refusal(CodeBadRequest)
	}
	return r.validateCommon()
}

// validateCommon checks the fields every session kind shares.
func (r Request) validateCommon() error {
	switch {
	case r.Device == "" || len(r.Device) > maxDeviceRef,
		r.Login == "" || len(r.Login) > maxLogin,
		r.Pipe != "" && !pipePattern.MatchString(r.Pipe),
		!ValidEnv(r.Env),
		r.ClientAddr != "" && !ValidClientAddr(r.ClientAddr),
		!validContextName(r.Context):
		return Refusal(CodeBadRequest)
	}
	return nil
}

// OriginEnv is the SSH_CLIENT and SSH_CONNECTION a session with client address
// addr gets, as sshd sets them, none for an empty or invalid addr. A relayed
// session has no local socket, so the server end is 127.0.0.1 port 22; the
// fields are there because parsers expect four.
func OriginEnv(addr string) []string {
	ip, port, ok := SplitClientAddr(addr)
	if !ok {
		return nil
	}
	return []string{
		fmt.Sprintf("SSH_CLIENT=%s %d 22", ip, port),
		fmt.Sprintf("SSH_CONNECTION=%s %d 127.0.0.1 22", ip, port),
	}
}

// SplitClientAddr returns the IP and port of a valid client address.
func SplitClientAddr(addr string) (ip string, port uint16, ok bool) {
	if !ValidClientAddr(addr) {
		return "", 0, false
	}
	ap := netip.MustParseAddrPort(addr)
	return ap.Addr().String(), ap.Port(), true
}

// ValidClientAddr reports whether addr is `ip:port`: an IP literal without
// a zone and a port from 1 to 65535.
func ValidClientAddr(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().Zone() == "" && ap.Port() != 0
}

// Response is one launcher message. Exactly one of Started, Refused, Probe,
// Exit, Publishing, Monitoring and Connected is set; Messages may stand beside
// Started or Refused.
type Response struct {
	Started *Started `json:"started,omitempty"`
	Refused *Refused `json:"refused,omitempty"`
	Probe   *Probe   `json:"probe,omitempty"`
	Exit    *Exit    `json:"exit,omitempty"`
	// Publishing accepts a KindStatus request: status frames follow.
	Publishing bool `json:"publishing,omitempty"`
	// Monitoring accepts a KindMonitor request: monitor messages follow.
	Monitoring bool `json:"monitoring,omitempty"`
	// Connected accepts a KindConnect broker request: the attached descriptor
	// is a launcher connection that takes one request.
	Connected bool `json:"connected,omitempty"`
	// Messages are the session setup's PAM messages for the client, in
	// order (HelperReply.Messages), or beside a CodeStatusUnavailable
	// refusal its cause.
	Messages []string `json:"messages,omitempty"`
	// FullDiskAccess is the launcher's reading for this terminal, exec, sftp
	// or forward request (macOS), beside Started or Refused; empty where the
	// platform has none or a refusal came before the reading.
	FullDiskAccess string `json:"full_disk_access,omitempty"`
}

// maxCodeLen bounds every refusal code, so FitMessages can size a reply
// before its code is known.
const maxCodeLen = 32

// FitMessages cuts msgs so a HelperReply and a Response carrying them, with
// their largest other fields, fit MaxMessage: whole messages drop from the
// end, then the last kept is cut on a rune boundary.
func FitMessages(msgs []string) []string {
	if len(msgs) == 0 || messagesFit(msgs) {
		return msgs
	}
	out := slices.Clone(msgs)
	for len(out) > 0 && !messagesFit(out) {
		out = out[:len(out)-1]
	}
	if len(out) == len(msgs) {
		return out
	}
	// Add the first dropped message back, cut to the longest prefix that fits.
	next := msgs[len(out)]
	lo, hi := 0, len(next)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if messagesFit(append(slices.Clone(out), validPrefix(next, mid))) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if cut := validPrefix(next, lo); cut != "" {
		out = append(out, cut)
	}
	return out
}

// validPrefix is s cut to at most n bytes, on a rune boundary.
func validPrefix(s string, n int) string {
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// messagesFit reports whether msgs fit the largest reply on both hops.
func messagesFit(msgs []string) bool {
	code := strings.Repeat("x", maxCodeLen)
	home := strings.Repeat("x", MaxFilesHome-2) // encodes to MaxFilesHome bytes
	for _, v := range []any{
		HelperReply{Refused: code, Messages: msgs},
		HelperReply{Started: true, Messages: msgs, Confined: true, Home: home, WholeDisk: true},
		Response{Started: &Started{SessionID: strings.Repeat("0", 32), Confined: true, Home: home, WholeDisk: true}, Messages: msgs, FullDiskAccess: FullDiskAccessGranted},
		Response{Refused: &Refused{Code: code}, Messages: msgs, FullDiskAccess: FullDiskAccessGranted},
	} {
		b, err := json.Marshal(v)
		if err != nil || len(b) > MaxMessage {
			return false
		}
	}
	return true
}

// Started reports a helper that passed account and session setup and
// started the login's process. Confined and Home are an sftp session's view:
// Confined when the file server serves one folder as "/", Home the login's
// home relative to that folder (slash separated, "." when equal), present
// only when confined and the home is inside it. WholeDisk, only beside
// Confined, is a served folder that is the file system root "/" (Unix).
type Started struct {
	SessionID string `json:"session_id"`
	Confined  bool   `json:"confined,omitempty"`
	Home      string `json:"home,omitempty"`
	WholeDisk bool   `json:"whole_disk,omitempty"`
}

// MaxFilesHome bounds Started.Home in its JSON-encoded form, quotes included.
const MaxFilesHome = 1024

// ValidFilesHome reports whether home is a well-formed Started.Home:
// relative, clean, slash separated, inside the served folder and at most
// MaxFilesHome bytes JSON-encoded.
func ValidFilesHome(home string) bool {
	if home == "" || path.IsAbs(home) || path.Clean(home) != home || home == ".." || strings.HasPrefix(home, "../") || strings.ContainsRune(home, 0) {
		return false
	}
	b, err := json.Marshal(home)
	return err == nil && len(b) <= MaxFilesHome
}

// validView checks a started reply's sftp view fields.
func (s Started) validView() bool {
	return (s.Home == "" || (s.Confined && ValidFilesHome(s.Home))) && (!s.WholeDisk || s.Confined)
}

// Refused is a typed refusal. Error is set on a CodeStoreRefused monitor
// refusal only: the errcode code of the store's failure.
type Refused struct {
	Code  string `json:"code"`
	Error string `json:"error,omitempty"`
}

// S4U states a Windows probe reports.
const (
	S4ULocal             = "local"
	S4UDomain            = "domain"
	S4UDomainUnreachable = "domain_unreachable"
	S4UUnknown           = "unknown"
)

// Probe reports what the launcher can offer sessions on this host.
type Probe struct {
	PAM            bool   `json:"pam"`
	FullDiskAccess string `json:"full_disk_access"`
	// S4U is the Windows password-less logon's reach, one of the S4U*
	// states; empty off Windows.
	S4U string `json:"s4u,omitempty"`
	// Refusals are what refuse sessions on this host when the probe ran:
	// CodePAMServiceMissing naming the missing service, and
	// CodeSessionAccountUnsafe naming the session account's problem. Empty
	// when nothing does.
	Refusals []ProbeRefusal `json:"refusals,omitempty"`
}

// ProbeRefusal is one refusal a probe found: a Code* refusal code, the
// sessions it refuses (a RefusalScope*) and its detail (the missing PAM
// service, the session account's problem).
type ProbeRefusal struct {
	Code   string `json:"code"`
	Scope  string `json:"scope"`
	Detail string `json:"detail,omitempty"`
}

// The sessions a ProbeRefusal refuses: every session, the sessions of a
// named login, or the session-account sessions.
const (
	RefusalScopeAll            = "all"
	RefusalScopeLogin          = "login"
	RefusalScopeSessionAccount = "session_account"
)

// Exit is the helper's exit as the launcher reaped it.
type Exit struct {
	Status int `json:"status"`
	Signal int `json:"signal,omitempty"`
}

// RefusalError is a refusal carried as an error; errors.As finds it.
// Messages are the PAM messages that came with it, for the client;
// FullDiskAccess is the launcher's reading that came with it (macOS).
type RefusalError struct {
	Code           string
	Messages       []string
	FullDiskAccess string
}

func (e *RefusalError) Error() string { return "launcher refused: " + e.Code }

// Refusal returns a RefusalError for code.
func Refusal(code string) error { return &RefusalError{Code: code} }

// ErrLauncherVersion is the agent's error for a launcher of another
// release; errors.As still finds the RefusalError beside it.
var ErrLauncherVersion = errcode.New(errcode.LauncherVersion)

// ErrBinaryReplaced is the agent's error for a CodeBinaryReplaced refusal;
// errors.As still finds the RefusalError beside it.
var ErrBinaryReplaced = errcode.New(errcode.BinaryReplaced)

// clientRefusal is the error a client returns for a refusal it read.
func clientRefusal(code string, messages []string, fullDiskAccess string) error {
	r := &RefusalError{Code: code, Messages: messages, FullDiskAccess: fullDiskAccess}
	switch code {
	case CodeVersionMismatch:
		return ErrLauncherVersion.With(r, "")
	case CodeBinaryReplaced:
		return ErrBinaryReplaced.With(r, "")
	case CodePendingLimit:
		return fmt.Errorf("%w: %w", ErrUnavailable, r)
	}
	return r
}

// failedSend returns the error for a request whose send failed with sendErr. A
// launcher at its pending cap refuses and closes without reading the request,
// so conn may already hold the refusal.
func failedSend(conn io.Reader, sendErr error) error {
	// A request that did not encode was never sent: no answer is coming.
	if !errors.Is(sendErr, errMessageTooLarge) {
		if resp, err := readResponse(conn); err == nil && resp.Refused != nil {
			return clientRefusal(resp.Refused.Code, resp.Messages, resp.FullDiskAccess)
		}
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, sendErr)
}

// CodeOf returns the refusal code err carries, or CodeInternal.
func CodeOf(err error) string {
	if r, ok := errors.AsType[*RefusalError](err); ok {
		return r.Code
	}
	return CodeInternal
}

// errMessageTooLarge refuses a message over MaxMessage.
var errMessageTooLarge = errors.New("launcher: message too large")

// encode returns v as one length-prefixed message.
func encode(v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxMessage {
		return nil, errMessageTooLarge
	}
	out := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(body)))
	return append(out, body...), nil
}

// writeMessage writes v as one length-prefixed message.
func writeMessage(w io.Writer, v any) error {
	b, err := encode(v)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// readBody reads one length-prefixed body of at most MaxMessage bytes.
func readBody(r io.Reader) ([]byte, error) {
	return readBodyLimit(r, MaxMessage)
}

// readBodyLimit reads one length-prefixed body of 1 to limit bytes.
func readBodyLimit(r io.Reader, limit uint32) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > limit {
		return nil, errMessageTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("launcher: short message: %w", err)
	}
	return body, nil
}

// writeSecret writes secret as a 4-byte big-endian length and the raw bytes,
// in two writes, so no buffer but the caller's holds it.
func writeSecret(w io.Writer, secret []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(secret)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(secret)
	return err
}

// readSecret reads one writeSecret trailer of 1 to MaxPassword bytes into a
// buffer the caller owns and must clear.
func readSecret(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxPassword {
		return nil, Refusal(CodeBadRequest)
	}
	secret := make([]byte, n)
	if _, err := io.ReadFull(r, secret); err != nil {
		clear(secret)
		return nil, err
	}
	return secret, nil
}

// decodeRequest decodes a request body strictly: unknown fields and trailing
// data are refused. The version is read first, so a request of another
// Version, whose fields may differ, is refused as a version mismatch.
func decodeRequest(body []byte) (Request, error) {
	var head struct {
		V int `json:"v"`
	}
	if err := json.Unmarshal(body, &head); err == nil && head.V != Version {
		return Request{}, Refusal(CodeVersionMismatch)
	}
	var req Request
	if err := decodeStrict(body, &req); err != nil {
		return Request{}, Refusal(CodeBadRequest)
	}
	return req, nil
}

func readResponse(r io.Reader) (Response, error) {
	body, err := readBody(r)
	if err != nil {
		return Response{}, err
	}
	var resp Response
	if err := decodeStrict(body, &resp); err != nil {
		return Response{}, fmt.Errorf("launcher: bad response: %w", err)
	}
	set := 0
	for _, p := range []bool{resp.Started != nil, resp.Refused != nil, resp.Probe != nil, resp.Exit != nil, resp.Publishing, resp.Monitoring, resp.Connected} {
		if p {
			set++
		}
	}
	if set != 1 {
		return Response{}, errors.New("launcher: bad response: exactly one field must be set")
	}
	if len(resp.Messages) > 0 && resp.Started == nil && resp.Refused == nil {
		return Response{}, errors.New("launcher: bad response: messages without started or refused")
	}
	if resp.FullDiskAccess != "" && ((resp.Started == nil && resp.Refused == nil) || !validFullDiskAccess(resp.FullDiskAccess)) {
		return Response{}, errors.New("launcher: bad response: full disk access")
	}
	if resp.Started != nil && !resp.Started.validView() {
		return Response{}, errors.New("launcher: bad response: files view")
	}
	return resp, nil
}

// startedSession is the Session for a started reply to req on conn. Only an
// sftp session may carry a view; any other kind with one is a bad response.
func startedSession(conn io.ReadWriteCloser, req Request, resp Response) (*Session, error) {
	st := resp.Started
	if req.Kind != KindSFTP && (st.Confined || st.Home != "" || st.WholeDisk) {
		return nil, errors.New("launcher: bad response: files view for a " + req.Kind + " session")
	}
	return &Session{conn: conn, ID: st.SessionID, Messages: resp.Messages, FullDiskAccess: resp.FullDiskAccess, Confined: st.Confined, Home: st.Home, WholeDisk: st.WholeDisk}, nil
}
