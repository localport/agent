//go:build linux || darwin

package launcher

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// answeredClient is a Client whose launcher sent answer, unless nil, and closed.
// Every send on it fails.
func answeredClient(t *testing.T, answer *Response) Client {
	t.Helper()
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	launcher, err := unixConnOf(ours)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := unixConnOf(theirs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if answer != nil {
		if err := sendMessage(launcher, *answer, nil); err != nil {
			t.Fatal(err)
		}
	}
	_ = launcher.Close()
	return Client{connect: func(context.Context) (*net.UnixConn, error) { return conn, nil }}
}

// A launcher at its pending limit refuses and closes without reading the request.
// The client reports the refusal, and the failed send for any other answer.
func TestClientRequestsReadARefusalAfterAFailedSend(t *testing.T) {
	requests := map[string]func(Client) error{
		"probe":   func(c Client) error { _, err := c.Probe(ctx(t)); return err },
		"monitor": func(c Client) error { _, err := c.OpenMonitor(ctx(t)); return err },
		"status":  func(c Client) error { _, err := c.OpenStatus(ctx(t)); return err },
		"start": func(c Client) error {
			ours, theirs, err := SocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer ours.Close()
			defer theirs.Close()
			_, err = c.Start(ctx(t), terminalRequest("pi"), theirs)
			return err
		},
	}
	for name, request := range requests {
		t.Run(name, func(t *testing.T) {
			err := request(answeredClient(t, &Response{Refused: &Refused{Code: CodePendingLimit}}))
			wantPendingLimit(t, "refused before the send", err)
			for what, answer := range map[string]*Response{"no answer": nil, "another answer": {Probe: &Probe{PAM: true}}} {
				if err := request(answeredClient(t, answer)); !errors.Is(err, ErrUnavailable) || !errors.Is(err, syscall.EPIPE) {
					t.Fatalf("%s before a failed send: %v, want ErrUnavailable wrapping EPIPE", what, err)
				}
			}
		})
	}
}

// A send failing for a local reason returns its error without a read.
func TestClientReturnsALocalSendErrorWithoutReading(t *testing.T) {
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	conn, err := unixConnOf(theirs)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, sendErr := range []error{errMessageTooLarge, syscall.EBADF, syscall.ETOOMANYREFS} {
		start := time.Now()
		if err := failedSend(conn, sendErr); !errors.Is(err, sendErr) || time.Since(start) > 5*time.Second {
			t.Fatalf("failedSend for %v = %v after %v, want it at once", sendErr, err, time.Since(start))
		}
	}
}
