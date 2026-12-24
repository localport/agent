// Package elevate reruns localport as root or an elevated Administrator
// through sudo, doas, run0 or su, or UAC on Windows. A join token goes to the
// elevated child over a local socket or named pipe, never through argv, the
// environment or disk. Each side checks the other's identity with the kernel.
//
// A frame is a type byte, a big-endian uint32 length and up to 64 KiB of
// payload:
//
//	Login, Crash    parent to child, first; Windows only
//	Output, Error   child to parent; Windows only
//	Ready           child to parent, when it can enrol the device
//	Token           parent to child, the answer to Ready; sent once
package elevate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/localport/agent/internal/errcode"
)

// Command is the elevated child's hidden command:
//
//	localport __elevated <channel> <parent> <command>...
//
// channel is a socket path or pipe name, or "-" for none (Unix only). parent
// is "<uid>/<tool>" on Unix and "<pid>" or "<pid>/token" on Windows.
const Command = "__elevated"

const (
	frameReady  byte = 'R'
	frameOutput byte = 'O' // stdout
	frameError  byte = 'E' // stderr and the log
	frameToken  byte = 'T'
	frameLogin  byte = 'L'
	frameCrash  byte = 'C' // the crash pipe's name
)

const maxFrame = 64 << 10

// MaxToken is the longest join token, in bytes, the channel carries.
const MaxToken = 4 << 10

const (
	// StatusUnavailable is the exit status without a terminal or an
	// elevation tool: EX_NOPERM of sysexits.h.
	StatusUnavailable = 77
	// StatusCancelled is the exit status of a run a signal cancelled.
	StatusCancelled = 130
)

// Request is one elevation.
type Request struct {
	// Command is the localport command to run, without the join token.
	Command []string
	// Token is the join token, empty for a command without one.
	Token string
	// Login is the caller's default login, on Windows. Unix asks the kernel.
	Login string
}

// ExitStatus is the exit status of a failed or cancelled child. Err is nil when
// the child printed its own error.
type ExitStatus struct {
	Code int
	Err  error
}

func (e *ExitStatus) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("the elevated localport exited with status %d", e.Code)
}

func (e *ExitStatus) Unwrap() error { return e.Err }

var (
	errCancelled  = errors.New("cancelled; the join token was not used")
	errNotStarted = errors.New("cancelled; nothing was changed")

	errUnavailable = errcode.New(errcode.ElevationUnavailable)
	errFailed      = errcode.New(errcode.ElevationFailed)
	errChannel     = errcode.New(errcode.ElevationChannel)
)

// writeFrame writes one frame in a single Write.
func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxFrame {
		return errChannel.With(nil, fmt.Sprintf("frame of %d bytes", len(payload)))
	}
	buf := make([]byte, 5+len(payload))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[5:], payload)
	if _, err := w.Write(buf); err != nil {
		return errChannel.With(err, "write")
	}
	return nil
}

// relayPipe sends r to conn as frames of typ and closes the returned channel
// at the end of r. After a failed send it drains r, so writers never block.
// Relays may share a conn whose Write is serialized.
func relayPipe(conn io.Writer, typ byte, r io.Reader) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Read(buf)
			if n > 0 && writeFrame(conn, typ, buf[:n]) != nil {
				_, _ = io.Copy(io.Discard, r)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return done
}

// readFrame reads one frame. It returns io.EOF at a clean end and AG200 for an
// oversized or truncated frame.
func readFrame(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, io.EOF
		}
		return 0, nil, errChannel.With(err, "read")
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n > maxFrame {
		return 0, nil, errChannel.With(nil, fmt.Sprintf("frame of %d bytes", n))
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF // callers take io.EOF as a clean end
		}
		return 0, nil, errChannel.With(err, "read")
	}
	return head[0], payload, nil
}

// expectFrame returns the payload of the next frame, which must be of type want.
func expectFrame(r io.Reader, want byte) ([]byte, error) {
	typ, payload, err := readFrame(r)
	switch {
	case errors.Is(err, io.EOF):
		return nil, errChannel.With(nil, "the unelevated localport closed the channel")
	case err != nil:
		return nil, err
	case typ != want:
		return nil, errChannel.With(nil, fmt.Sprintf("unexpected frame %q", typ))
	}
	return payload, nil
}

// handoff settles a cancel against the token send: whichever takes the lock
// first wins and the other has no effect.
type handoff struct {
	mu        sync.Mutex
	cancelled bool
	sent      bool
}

// cancel reports false once the token was sent.
func (h *handoff) cancel() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sent {
		return false
	}
	h.cancelled = true
	return true
}

// send runs write once, and never after a cancel.
func (h *handoff) send(write func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cancelled {
		return errCancelled
	}
	if h.sent {
		return errChannel.With(nil, "second token request")
	}
	h.sent = true
	return write()
}

// exitResult is the exit of the elevation tool, or on Windows of the child.
type exitResult struct {
	status int
	err    error
}

// launched is a started elevation, filled in per platform.
type launched struct {
	// accept returns the child's connection once its peer is verified; nil
	// without a channel.
	accept func() (io.ReadWriteCloser, error)
	// stopAccept ends a pending accept and refuses further clients.
	stopAccept func()
	wait       func() exitResult
	// interrupt signals the elevation tool, as at its password prompt. Nil on
	// Windows.
	interrupt func(os.Signal)
	// beforeFrames, if set, writes the parent's first frames.
	beforeFrames func(io.Writer) error
	// output and errOutput take the child's output frames; nil refuses them.
	output, errOutput io.Writer
}

// drive serves the channel and returns the child's status. A signal cancels
// the run until the token is sent or, without a token, until the child
// connects. Later signals are ignored.
func drive(l launched, token string, signals <-chan os.Signal) error {
	h := &handoff{}
	exited := make(chan exitResult, 1)
	go func() { exited <- l.wait() }()

	if l.accept == nil {
		for {
			select {
			case r := <-exited:
				return statusOf(r)
			case <-signals:
			}
		}
	}

	type accepted struct {
		conn io.ReadWriteCloser
		err  error
	}
	conns := make(chan accepted, 1)
	go func() {
		c, err := l.accept()
		conns <- accepted{c, err}
	}()

	var conn io.ReadWriteCloser
	for conn == nil {
		select {
		case a := <-conns:
			l.stopAccept()
			if a.err != nil {
				<-exited
				return a.err
			}
			conn = a.conn
		case r := <-exited:
			// The child may have connected and exited before accept returned.
			l.stopAccept()
			if a := <-conns; a.err == nil {
				served := serveFrames(a.conn, l, token, h)
				_ = a.conn.Close()
				if served != nil && !errors.Is(served, errCancelled) && r.status == 0 {
					return served
				}
				return statusOf(r)
			}
			if r.err != nil {
				return errFailed.With(r.err, "")
			}
			return errFailed.With(nil, fmt.Sprintf("the elevation tool exited with status %d before localport connected", r.status))
		case sig := <-signals:
			if token != "" {
				h.cancel()
			}
			l.stopAccept()
			a := <-conns
			if a.err == nil && token == "" {
				conn = a.conn // connected before the signal: too late to cancel
				continue
			}
			if a.err == nil {
				_ = a.conn.Close()
			}
			if l.interrupt != nil {
				l.interrupt(sig)
			}
			<-exited
			if token == "" {
				return &ExitStatus{Code: StatusCancelled, Err: errNotStarted}
			}
			return &ExitStatus{Code: StatusCancelled, Err: errCancelled}
		}
	}

	served := make(chan error, 1)
	go func() { served <- serveFrames(conn, l, token, h) }()
	var frameErr error
	framesDone := false
	for {
		select {
		case err := <-served:
			frameErr, framesDone = err, true
			if err != nil {
				_ = conn.Close() // the child reads EOF and gives up
			}
		case r := <-exited:
			// Relay the child's last output before closing our end.
			if !framesDone {
				frameErr = <-served
			}
			_ = conn.Close()
			switch {
			case errors.Is(frameErr, errCancelled), h.cancelledBeforeSend():
				return &ExitStatus{Code: StatusCancelled, Err: errCancelled}
			case frameErr != nil && r.status == 0:
				return frameErr
			}
			return statusOf(r)
		case <-signals:
			if token != "" && h.cancel() {
				_ = conn.Close()
			}
		}
	}
}

func (h *handoff) cancelledBeforeSend() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cancelled
}

// serveFrames relays the child's output and answers Ready with the token until
// the child closes the channel.
func serveFrames(conn io.ReadWriter, l launched, token string, h *handoff) error {
	if l.beforeFrames != nil {
		if err := l.beforeFrames(conn); err != nil {
			return err
		}
	}
	for {
		typ, payload, err := readFrame(conn)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case typ == frameOutput && l.output != nil:
			if _, err := l.output.Write(payload); err != nil {
				return errChannel.With(err, "relay output")
			}
		case typ == frameError && l.errOutput != nil:
			if _, err := l.errOutput.Write(payload); err != nil {
				return errChannel.With(err, "relay error output")
			}
		case typ == frameReady && token != "" && len(payload) == 0:
			if err := h.send(func() error { return writeFrame(conn, frameToken, []byte(token)) }); err != nil {
				return err
			}
		default:
			return errChannel.With(nil, fmt.Sprintf("unexpected frame %q", typ))
		}
	}
}

func statusOf(r exitResult) error {
	switch {
	case r.err != nil:
		return errFailed.With(r.err, "")
	case r.status != 0:
		return &ExitStatus{Code: r.status}
	}
	return nil
}
