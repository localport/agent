package launcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The control endpoint of a foreground run. A privileged run that is not the
// device service (`localport run`, `localport up --foreground`) serves it, so
// `up`, `down` and `set` can make it reload its config as a service manager
// reload does. Only root (Unix) or SYSTEM and elevated Administrators
// (Windows) may connect.
//
// An exchange is one request line and one answer line. Requests:
// controlStatus (whether a run serves; `up` asks before it spends a join
// token), controlReload, and an upgrade, controlUpgradePrefix and the
// installed file's FileID as "<dev>:<ino>\n" (`service upgrade` asks the run
// to stop and re-execute that file). Answers: controlOK once the request is
// queued; controlStarting while the run holds run.lock but has not read the
// config, which then includes the change (and a starting run already runs the
// binary it started from); controlOther for an upgrade naming a file the run
// does not run from; controlRefused when the run cannot read the client's
// peer credentials (Unix).
//
// The run.lock holder serves the endpoint from right after taking the lock
// until it releases the lock. On Unix root takes run.lock, opens the socket and
// answers controlStarting while it enrols, then passes socket and lock to the
// agent-account child. A client that connects during the hand-off waits for
// the child to accept.
const (
	controlStatus        = "status\n"
	controlReload        = "reload\n"
	controlUpgradePrefix = "upgrade "
	controlOK            = "ok\n"
	controlStarting      = "starting\n"
	controlOther         = "other\n"
	controlRefused       = "refused\n"
	// controlNotApplied answers a reload the run did not apply within
	// ControlReloadWait, or whose config it could not read.
	controlNotApplied = "pending\n"
	// controlRequestMax is the longest request, an upgrade's two uint64s.
	controlRequestMax = len(controlUpgradePrefix) + 20 + 1 + 20 + 1
	// controlTimeout bounds the run's side of one exchange.
	controlTimeout = 2 * time.Second
	// ControlReloadWait bounds how long the run applies a reload (ends and
	// starts the changed devices, each device's sessions within 5 s) before
	// it answers controlNotApplied; the reload goes on.
	ControlReloadWait = 30 * time.Second
	// controlReloadAnswerWait is the client's wait for a reload's answer.
	controlReloadAnswerWait = ControlReloadWait + controlTimeout + 3*time.Second
	// controlConcurrency bounds the exchanges a run answers at once, so a
	// pending reload never delays a status request.
	controlConcurrency = 4
)

// ReloadAnswer is a run's answer to a reload request.
type ReloadAnswer int

const (
	// ReloadStarting: the run has not read the config yet; it reads the
	// change with it.
	ReloadStarting ReloadAnswer = iota
	// ReloadApplied: the run read the config and restarted changed devices.
	ReloadApplied
	// ReloadNotApplied: the reload did not finish within ControlReloadWait,
	// or the config failed to read and the run kept its running config.
	ReloadNotApplied
)

// FileID is a file's identity: device and inode on Unix, volume serial
// number and file index on Windows.
type FileID struct{ Dev, Ino uint64 }

// UpgradeAnswer is a run's answer to an upgrade request.
type UpgradeAnswer int

const (
	// UpgradeStarting: the run has not yet read the config.
	UpgradeStarting UpgradeAnswer = iota
	// UpgradeQueued: the run stops and re-executes the named file.
	UpgradeQueued
	// UpgradeOtherBinary: the run keeps running, from a file not named.
	UpgradeOtherBinary
)

// upgradeRequest is the upgrade request naming installed.
func upgradeRequest(installed FileID) string {
	return fmt.Sprintf("%s%d:%d\n", controlUpgradePrefix, installed.Dev, installed.Ino)
}

// parseUpgradeRequest returns the FileID of an upgrade request; ok is false
// for any other line, a malformed one included.
func parseUpgradeRequest(req string) (id FileID, ok bool) {
	rest, found := strings.CutPrefix(req, controlUpgradePrefix)
	if !found {
		return FileID{}, false
	}
	rest, found = strings.CutSuffix(rest, "\n")
	if !found {
		return FileID{}, false
	}
	dev, ino, found := strings.Cut(rest, ":")
	if !found {
		return FileID{}, false
	}
	var err error
	if id.Dev, err = parseDecimal(dev); err != nil {
		return FileID{}, false
	}
	if id.Ino, err = parseDecimal(ino); err != nil {
		return FileID{}, false
	}
	return id, true
}

// parseDecimal parses an unsigned decimal of digits only (no sign, no prefix).
func parseDecimal(s string) (uint64, error) {
	if s == "" || strings.TrimLeft(s, "0123456789") != "" {
		return 0, fmt.Errorf("not a decimal: %q", s)
	}
	return strconv.ParseUint(s, 10, 64)
}

var (
	// ErrNoForegroundRun means no foreground run serves the control endpoint:
	// it does not exist, a run that exited left it behind, or the run exited
	// before it answered.
	ErrNoForegroundRun = errors.New("no foreground run serves the control endpoint")
	// ErrRunStarting means a foreground run holds run.lock but has not yet
	// read the config: the change is in the config it reads, so it applies
	// when the run starts serving the devices.
	ErrRunStarting = errors.New("the foreground run is starting")
	// ErrReloadNotApplied means the foreground run did not apply a reload
	// within ControlReloadWait, or could not read the config and kept its
	// running one. The change is saved; what it removes may still be served.
	ErrReloadNotApplied = errors.New("the foreground run has not applied the change")
	// ErrControlRefused means a foreground run serves the control endpoint but
	// refused the request because it could not read the client's credentials.
	ErrControlRefused = errors.New("the foreground run refused the control request")
	// ErrControlUntrusted refuses a control endpoint that is not a foreground
	// run's: on Unix a link or non-socket, a socket not owned by root or open
	// to group or others, or a directory root does not own or group or others
	// may write; on Windows a pipe not owned by SYSTEM or Administrators, or one
	// whose DACL admits anyone else.
	ErrControlUntrusted = errors.New("the control endpoint is not a foreground run's")
	// ErrControlBusy means another process serves the control endpoint.
	ErrControlBusy = errors.New("another process serves the control endpoint")
	// ErrOtherBinary means the foreground run does not run from the file an
	// upgrade request named, or does not restart on upgrades (Windows): it
	// keeps running on its own release.
	ErrOtherBinary = errors.New("the foreground run runs another binary")
)

// deadlineConn is a connection with deadlines: a Unix socket or a pollable pipe.
type deadlineConn interface {
	io.ReadWriter
	SetDeadline(time.Time) error
}

// ControlRequests are a run's control request handlers, called concurrently;
// a nil one refuses its request. Status reports whether the run has read the
// config, with no other effect. Reload applies the config change and answers
// once it is applied, within ControlReloadWait; it returns ReloadNotApplied
// once ctx, Serve's context, ends. Upgrade decides an upgrade request naming
// the installed file.
type ControlRequests struct {
	Status  func() bool
	Reload  func(ctx context.Context) ReloadAnswer
	Upgrade func(installed FileID) UpgradeAnswer
}

// serveControlConns accepts connections until accept returns net.ErrClosed or
// ctx ends, and serves each on its own goroutine, at most controlConcurrency
// at once: a further client waits for its accept. Other accept errors (EMFILE
// and the like) are retried with a backoff. It returns once every connection's
// goroutine ended; serve closes its connection.
func serveControlConns[C any](ctx context.Context, accept func() (C, error), serve func(C), logf func(format string, args ...any)) {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, controlConcurrency)
	var delay time.Duration
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, err := accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			<-slots
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			logf("control endpoint: accept: %v; retrying in %v", err, delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			continue
		}
		delay = 0
		wg.Go(func() {
			defer func() { <-slots }()
			serve(conn)
		})
	}
}

// answerControl reads one request from an authorized client, calls its handler
// in reqs with ctx and writes the answer. An unknown or malformed request, or
// one without a handler, is refused by closing without an answer.
func answerControl(ctx context.Context, conn deadlineConn, reqs ControlRequests) error {
	if err := conn.SetDeadline(time.Now().Add(controlTimeout)); err != nil {
		return err
	}
	req, err := readLine(conn, controlRequestMax)
	if err != nil {
		return err
	}
	answer := ""
	if installed, ok := parseUpgradeRequest(req); ok && reqs.Upgrade != nil {
		switch reqs.Upgrade(installed) {
		case UpgradeQueued:
			answer = controlOK
		case UpgradeOtherBinary:
			answer = controlOther
		default:
			answer = controlStarting
		}
	} else if req == controlStatus && reqs.Status != nil {
		answer = controlStarting
		if reqs.Status() {
			answer = controlOK
		}
	} else if req == controlReload && reqs.Reload != nil {
		// Answered once applied, which may take ControlReloadWait.
		if err := conn.SetDeadline(time.Now().Add(ControlReloadWait + controlTimeout)); err != nil {
			return err
		}
		switch reqs.Reload(ctx) {
		case ReloadApplied:
			answer = controlOK
		case ReloadNotApplied:
			answer = controlNotApplied
		default:
			answer = controlStarting
		}
	}
	if answer == "" {
		return fmt.Errorf("unknown control request %q", req)
	}
	_, err = io.WriteString(conn, answer)
	return err
}

// askControl sends req on conn and waits up to wait for the answer, returning
// nil for controlOK, else ErrRunStarting, ErrOtherBinary, ErrControlRefused
// or ErrReloadNotApplied for the matching answer.
func askControl(conn deadlineConn, req string, wait time.Duration) error {
	if req == controlReload {
		// The run answers a reload once it applied it.
		wait = max(wait, controlReloadAnswerWait)
	}
	if err := conn.SetDeadline(time.Now().Add(wait)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	ans, err := readLine(conn, len(controlStarting))
	if err != nil {
		return fmt.Errorf("read the control answer: %w", err)
	}
	switch ans {
	case controlOK:
		return nil
	case controlStarting:
		return ErrRunStarting
	case controlOther:
		return ErrOtherBinary
	case controlRefused:
		return ErrControlRefused
	case controlNotApplied:
		return ErrReloadNotApplied
	}
	return fmt.Errorf("unexpected control answer %q", ans)
}

// readLine reads one newline-terminated request or answer of at most max
// bytes; a close before the newline is io.EOF or io.ErrUnexpectedEOF.
func readLine(r io.Reader, max int) (string, error) {
	buf := make([]byte, 0, max)
	b := make([]byte, 1)
	for len(buf) < cap(buf) {
		if _, err := io.ReadFull(r, b); err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		buf = append(buf, b[0])
		if b[0] == '\n' {
			return string(buf), nil
		}
	}
	return "", fmt.Errorf("control message %q is too long", buf)
}
