package launcher

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/netdeadline"
)

// orDefaultRequestTimeout is d, or defaultRequestTimeout when d is zero.
func orDefaultRequestTimeout(d time.Duration) time.Duration {
	if d == 0 {
		return defaultRequestTimeout
	}
	return d
}

// readWithin runs read under a deadline on conn and clears the deadline
// after it. The bound covers the request only: a helper may take up to
// helperStartTimeout before the answer, and each reply bounds its own write.
func readWithin(conn interface {
	SetDeadline(time.Time) error
	io.Closer
}, timeout time.Duration, read func() error) error {
	if err := netdeadline.Set(conn, conn.SetDeadline, time.Now().Add(timeout)); err != nil {
		return err
	}
	err := read()
	if clearErr := netdeadline.Set(conn, conn.SetDeadline, time.Time{}); err == nil {
		err = clearErr
	}
	return err
}

const (
	// defaultRequestTimeout bounds reading the one request after accept
	// unless a Server or Broker sets its own (requestTimeout).
	defaultRequestTimeout = 5 * time.Second
	// helperStartTimeout bounds a helper's account lookup, logon, session setup
	// and process start; the launcher then kills it.
	helperStartTimeout = 30 * time.Second
	// profileStartTimeout replaces helperStartTimeout once a Windows helper
	// reports it is loading the login's profile, which can take minutes on
	// a first logon or a roaming profile.
	profileStartTimeout = 120 * time.Second
	// maxHelpers bounds the helpers one launcher runs at once.
	maxHelpers = 64
	// replyTimeout bounds one response write, so an agent that stopped
	// reading never holds a launcher goroutine.
	replyTimeout = 5 * time.Second
	// CodeStartTimeout refuses a helper that did not start in time.
	CodeStartTimeout = "start_timeout"
)

// HelperRequest is what the launcher sends a helper on its control channel:
// the request after the config check, with the decision the config made. The
// helper trusts it; only the launcher writes it.
type HelperRequest struct {
	Kind  string `json:"kind"`
	Login string `json:"login"`
	Cols  int    `json:"cols"`
	Rows  int    `json:"rows"`
	Term  string `json:"term"`
	// Command is an exec session's command line (Request.Command).
	Command string `json:"command,omitempty"`
	// Env is the client's LANG and LC_* variables (Request.Env).
	Env map[string]string `json:"env,omitempty"`
	// Root is the directory an sftp session is confined to, the device's
	// files_root; empty serves the whole file system as the login, with
	// relative paths starting at the login's home.
	Root string `json:"root,omitempty"`
	// FilesDownload and FilesUpload are an sftp session's access, as requested.
	FilesDownload bool `json:"files_download,omitempty"`
	FilesUpload   bool `json:"files_upload,omitempty"`
	// SessionAccount runs the session as the session account (the
	// session_account opt-in): Login is then that account's name, and the
	// helper uses /bin/sh, since the account's own shell is nologin. Unix only.
	SessionAccount bool `json:"session_account,omitempty"`
	// PermitOpen is a forward session's destination policy, the device's
	// permit_open in canonical form (ports.PermitOpen.Strings); empty is
	// the default policy.
	PermitOpen []string `json:"permit_open,omitempty"`
	// AllowRootLogin is whether Login is one of the device's admin_logins.
	// Without it the helper refuses (CodeRootLoginNotAllowed) a login of uid 0
	// or, on Windows, one whose token holds BUILTIN\Administrators.
	AllowRootLogin bool `json:"allow_root_login,omitempty"`
	// ClientAddr is the session client's `ip:port` (Request.ClientAddr),
	// empty when unknown.
	ClientAddr string `json:"client_addr,omitempty"`
	// FullDiskAccess is the launcher's reading for this terminal, exec, sftp
	// or forward request (macOS), empty elsewhere. Unless granted, a shell
	// starts as its own responsible process, a files session runs under the
	// privacy guard and a forward server refuses unix socket paths the guard
	// protects. A granted shell or files session ends when the grant goes
	// (HelperEnd); a forward session does not.
	FullDiskAccess string `json:"full_disk_access,omitempty"`
	// Pipe is the session channel pipe the helper opens (Windows).
	Pipe string `json:"pipe,omitempty"`
	// Token is the handle value of the primary token of the admission's
	// password logon, passed in the helper's explicit inheritance list
	// (Windows); zero logs on with S4U. The helper owns and closes it.
	Token uint64 `json:"token,omitempty"`
}

// HelperReply is the helper's one control message: started, or a refusal
// code, either with the PAM messages for the client (FitMessages). A started
// sftp session also carries its view (Started.Confined, Started.Home).
type HelperReply struct {
	Started   bool     `json:"started,omitempty"`
	Refused   string   `json:"refused,omitempty"`
	Messages  []string `json:"messages,omitempty"`
	Confined  bool     `json:"confined,omitempty"`
	Home      string   `json:"home,omitempty"`
	WholeDisk bool     `json:"whole_disk,omitempty"`
}

// errHelperTimeout is a helper that did not answer within helperStartTimeout.
var errHelperTimeout = errors.New("helper did not start in time")

func startFailureCode(err error) string {
	if errors.Is(err, errHelperTimeout) {
		return CodeStartTimeout
	}
	return CodeSpawnFailed
}

// authorize checks req against the device config load reads now and returns
// what the helper is told. sessionAccount is the login a session_account
// device serves; empty where there is no such account (Windows), which
// refuses every session_account request. No device may name sessionAccount
// as a login of its own. fullDiskAccess is the launcher's reading for
// this request, empty where the platform has none; the helper decides on it.
func authorize(load func() (*config.LocalConfig, error), sessionAccount string, req Request, fullDiskAccess string) (HelperRequest, error) {
	cfg, err := load()
	if err != nil {
		return HelperRequest{}, fmt.Errorf("%w: %w", Refusal(CodeConfigUnreadable), err)
	}
	// A device being removed is served no session, as one gone from the config.
	i := slices.IndexFunc(cfg.Devices, func(d config.LocalDevice) bool { return d.Identity.String() == req.Device && !d.Removing })
	if i < 0 {
		return HelperRequest{}, Refusal(CodeDeviceUnknown)
	}
	d := cfg.Devices[i]
	// A file session needs files, a forward helper needs forwarding, and every
	// other session needs terminal.
	need := config.CapabilityTerminal
	switch req.Kind {
	case KindSFTP:
		need = config.CapabilityFiles
	case KindForward:
		need = config.CapabilityForwarding
	}
	if !slices.Contains(d.Enable, need) {
		return HelperRequest{}, Refusal(CodeKindNotEnabled)
	}
	h := HelperRequest{Kind: req.Kind, Login: req.Login, Cols: req.Cols, Rows: req.Rows, Term: req.Term, Command: req.Command,
		Env: req.Env, ClientAddr: req.ClientAddr, Pipe: req.Pipe, AllowRootLogin: slices.Contains(d.AdminLogins, req.Login)}
	if req.Kind == KindForward {
		h.PermitOpen = d.PermitOpen.Strings()
	}
	if sessionKind(req.Kind) {
		h.FullDiskAccess = fullDiskAccess
	}
	if req.Kind == KindSFTP {
		h.Root, h.FilesDownload, h.FilesUpload = d.FilesRoot, req.FilesDownload, req.FilesUpload
	}
	switch {
	case d.SessionAccount:
		if sessionAccount == "" || req.Login != sessionAccount {
			return HelperRequest{}, Refusal(CodeLoginNotEnabled)
		}
		h.SessionAccount = true
	case req.Login == sessionAccount || !slices.Contains(d.Logins, req.Login):
		return HelperRequest{}, Refusal(CodeLoginNotEnabled)
	}
	return h, nil
}

// WriteHelperRequest writes the launcher's request to a helper's control channel.
func WriteHelperRequest(control io.Writer, req HelperRequest) error {
	return writeMessage(control, req)
}

// ProgressProfile is the one HelperProgress stage: the Windows helper is
// about to load the login's profile.
const ProgressProfile = "profile"

// HelperProgress is the one optional message a Windows helper sends before its reply.
type HelperProgress struct {
	Stage string `json:"progress"`
}

// WriteHelperProgress writes a progress message on the control channel.
func WriteHelperProgress(control io.Writer, stage string) error {
	return writeMessage(control, HelperProgress{Stage: stage})
}

// ReadHelperReply reads a helper's started or refused reply to a request of
// kind. A files view is accepted only on an sftp start and only well formed
// (Started.validView), as the client checks the launcher's reply. With
// onProgress set, one ProgressProfile message may come first and is passed
// to it; otherwise a progress message is refused.
func ReadHelperReply(control io.Reader, kind string, onProgress func(stage string)) (HelperReply, error) {
	progressed := false
	for {
		body, err := readBody(control)
		if err != nil {
			return HelperReply{}, err
		}
		var m struct {
			HelperReply
			Progress string `json:"progress"`
		}
		if err := decodeStrict(body, &m); err != nil {
			return HelperReply{}, errors.New("bad helper reply")
		}
		if m.Progress != "" {
			if onProgress == nil || progressed || m.Progress != ProgressProfile || m.Started || m.Refused != "" || len(m.Messages) > 0 || m.Confined || m.Home != "" || m.WholeDisk {
				return HelperReply{}, errors.New("bad helper progress")
			}
			progressed = true
			onProgress(m.Progress)
			continue
		}
		if m.Started == (m.Refused != "") || (!m.Started && (m.Confined || m.Home != "" || m.WholeDisk)) {
			return HelperReply{}, errors.New("bad helper reply")
		}
		view := Started{Confined: m.Confined, Home: m.Home, WholeDisk: m.WholeDisk}
		if !view.validView() || (kind != KindSFTP && (view.Confined || view.Home != "" || view.WholeDisk)) {
			return HelperReply{}, errors.New("bad helper files view")
		}
		return m.HelperReply, nil
	}
}

// startTimer is the part of *time.Timer a start bound uses.
type startTimer interface {
	Stop() bool
	Reset(time.Duration) bool
}

// startWatch bounds one helper start: helperStartTimeout, re-armed once to
// profileStartTimeout on the profile progress. At the bound it calls kill.
type startWatch struct {
	timer    startTimer
	timedOut atomic.Bool
}

func newStartWatch(after func(time.Duration, func()) startTimer, kill func()) *startWatch {
	w := &startWatch{}
	w.timer = after(helperStartTimeout, func() {
		w.timedOut.Store(true)
		kill()
	})
	return w
}

// progress re-arms the bound to profileStartTimeout. A bound that already
// fired stays fired: the start has timed out.
func (w *startWatch) progress() {
	if w.timer.Stop() {
		w.timer.Reset(profileStartTimeout)
	}
}

// stop ends the bound and reports whether it fired. A timer that fired
// counts even while its callback has not run yet: the kill follows.
func (w *startWatch) stop() bool {
	return !w.timer.Stop() || w.timedOut.Load()
}

// ReadHelperRequest reads the launcher's request from the helper's control channel.
func ReadHelperRequest(control io.Reader) (HelperRequest, error) {
	body, err := readBody(control)
	if err != nil {
		return HelperRequest{}, err
	}
	var req HelperRequest
	if err := decodeStrict(body, &req); err != nil {
		return HelperRequest{}, err
	}
	if !ValidEnv(req.Env) {
		return HelperRequest{}, errors.New("bad helper request environment")
	}
	if req.Root != "" && (req.Kind != KindSFTP || !filepath.IsAbs(req.Root)) {
		return HelperRequest{}, errors.New("bad helper request root")
	}
	if req.ClientAddr != "" && !ValidClientAddr(req.ClientAddr) {
		return HelperRequest{}, errors.New("bad helper request client address")
	}
	if req.FullDiskAccess != "" && (!sessionKind(req.Kind) || !validFullDiskAccess(req.FullDiskAccess)) {
		return HelperRequest{}, errors.New("bad helper request full disk access")
	}
	return req, nil
}

// WriteHelperReply writes the helper's one control reply.
func WriteHelperReply(control io.Writer, reply HelperReply) error {
	return writeMessage(control, reply)
}

// HelperEnd is the launcher's one message on a started helper's control
// channel: end the session with Reason (an End reason, frame.go). Only a
// helper of a granted session reads it.
type HelperEnd struct {
	End string `json:"end"`
}

// WriteHelperEnd tells a started helper to end its session for reason.
func WriteHelperEnd(control io.Writer, reason string) error {
	return writeMessage(control, HelperEnd{End: reason})
}

// ReadHelperEnd waits for the launcher's HelperEnd and returns its reason; it
// fails when the launcher closes the channel (it exited) or sends anything else.
func ReadHelperEnd(control io.Reader) (string, error) {
	body, err := readBody(control)
	if err != nil {
		return "", err
	}
	var m HelperEnd
	if err := decodeStrict(body, &m); err != nil || !validEndReason([]byte(m.End)) {
		return "", errors.New("bad helper end message")
	}
	return m.End, nil
}

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
