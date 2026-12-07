package status

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/netdeadline"
)

// Publisher retry bounds after a failure to reach the launcher.
const (
	publishRetryMin = time.Second
	publishRetryMax = time.Minute
	// publishWriteTimeout bounds one frame write, so a stalled launcher only
	// delays the next document, never the board's writers.
	publishWriteTimeout = 5 * time.Second
)

// Opener opens a publishing connection to the launcher
// (launcher.Client.OpenStatus). The launcher never writes on it, so a read
// returns only when the launcher closes it.
type Opener func(context.Context) (io.ReadWriteCloser, error)

// ErrEndpointUnavailable is an Opener's error when the run's own launcher
// decided it cannot serve the status endpoint; its text carries the cause.
// Publish stops on it, since no retry can change that decision for the run.
var ErrEndpointUnavailable = errors.New("the run's session launcher serves no status endpoint")

// ErrEndpointPending is an Opener's error while the run's own launcher is
// still deciding where status is served; Publish retries it as an outage.
var ErrEndpointPending = errors.New("the run's session launcher is still deciding where status is served")

// Publish sends b's latest document to the launcher, then each newer one as
// the board changes, until ctx ends. Changes made during a write coalesce into
// the newest document. A failure to reach the launcher, ErrEndpointPending
// included, is retried with jittered backoff and logged once per outage, since
// a run without the device service has no launcher. ErrEndpointUnavailable is
// logged and ends Publish. Publishing never affects the devices.
func Publish(ctx context.Context, b *Board, open Opener, logf func(format string, args ...any)) {
	backoff := publishRetryMin
	unreachable := false
	for ctx.Err() == nil {
		conn, err := open(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, ErrEndpointUnavailable) {
				logf("status: not published for this run: %s", errcode.Line(err))
				return
			}
			if !unreachable {
				if errors.Is(err, ErrEndpointPending) {
					logf("status: the session launcher has not decided where to serve status; localport status shows the config only, retrying")
				} else {
					logf("status: cannot reach the session launcher; localport status shows the config only, retrying: %s", errcode.Line(err))
				}
				unreachable = true
			}
			if !sleep(ctx, backoff/2+rand.N(backoff/2+1)) {
				return
			}
			backoff = min(2*backoff, publishRetryMax)
			continue
		}
		if unreachable {
			logf("status: publishing to the session launcher")
			unreachable = false
		}
		backoff = publishRetryMin
		err = publishOn(ctx, b, conn)
		_ = conn.Close()
		if err != nil && ctx.Err() == nil {
			// One short jittered pause, so a launcher that accepts and then
			// closes at once is not redialled in a tight loop.
			wait := publishRetryMin/2 + rand.N(publishRetryMin/2+1)
			logf("status: the session launcher connection ended, reconnecting in %s: %v", wait.Round(time.Millisecond), err)
			if !sleep(ctx, wait) {
				return
			}
		}
	}
}

// errLauncherClosed is a publishing connection the launcher closed, as a
// restarted launcher does; Publish reconnects so the new one gets the
// document without waiting for a board change.
var errLauncherClosed = errors.New("the session launcher closed the status connection")

// publishOn writes the latest document, then each newer one, until ctx ends,
// a write fails or the launcher closes the connection.
func publishOn(ctx context.Context, b *Board, conn io.ReadWriteCloser) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		var one [1]byte
		_, _ = conn.Read(one[:])
	}()
	deadline, _ := conn.(interface{ SetWriteDeadline(time.Time) error })
	for {
		doc := b.Latest()
		if deadline != nil {
			if err := netdeadline.Set(conn, deadline.SetWriteDeadline, time.Now().Add(publishWriteTimeout)); err != nil {
				return err
			}
		}
		// A full board fits a frame (config.MaxDevices, TestFullBoardFitsAFrame).
		if err := launcher.WriteStatusFrame(conn, doc); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-closed:
			return errLauncherClosed
		case <-b.Changed():
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ErrNoDocument means the launcher holds no document: the device service is
// not running, or this account may not read the status endpoint.
var ErrNoDocument = errors.New("no status document")

// Reply is one reading of the launcher's status endpoint: the decoded
// document, nil when the launcher holds none, and the launcher's facts, nil
// for a reader without the right to them.
type Reply struct {
	Document *Document
	Facts    *launcher.StatusFacts
}

// ReadReply reads the status endpoint and decodes its document. Errors wrap
// ErrInvalid or one of launcher's ErrUnavailable (launcher not running),
// ErrStatusUntrusted, ErrStatusDenied, ErrStatusVersion and ErrStatusFrame.
// With ErrInvalid the facts are still returned.
func ReadReply(ctx context.Context) (Reply, error) {
	r, err := readStatus(ctx)
	if err != nil {
		return Reply{}, err
	}
	reply := Reply{Facts: r.Facts}
	if r.Document != nil {
		if reply.Document, err = Decode(r.Document); err != nil {
			return reply, err
		}
	}
	return reply, nil
}

// Read is ReadReply's document; ErrNoDocument when the launcher holds none.
func Read(ctx context.Context) (*Document, error) {
	reply, err := ReadReply(ctx)
	if err != nil {
		return nil, err
	}
	if reply.Document == nil {
		return nil, ErrNoDocument
	}
	return reply.Document, nil
}

// readStatus is launcher.ReadStatus; tests replace it.
var readStatus = launcher.ReadStatus
