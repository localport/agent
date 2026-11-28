//go:build windows

package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Client reaches the launcher at Path, a pipe that must be owned by SYSTEM.
type Client struct {
	Path string
	// owner replaces SYSTEM as the pipe owner the client requires; tests set
	// it to the account they run as.
	owner *windows.SID
}

// DefaultClient is the launcher at PipePath.
func DefaultClient() Client { return Client{Path: PipePath} }

func (c Client) dial(ctx context.Context) (*os.File, error) {
	owner := c.owner
	if owner == nil {
		system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			return nil, err
		}
		owner = system
	}
	conn, err := dialPipe(ctx, c.Path, owner)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return conn, nil
}

// Probe asks the launcher what it offers sessions on this host.
func (c Client) Probe(ctx context.Context) (Probe, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return Probe{}, err
	}
	defer conn.Close()
	if err := writeMessage(conn, Request{V: Version, Kind: KindProbe}); err != nil {
		return Probe{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	resp, err := readResponse(conn)
	if err != nil {
		return Probe{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	switch {
	case resp.Probe != nil:
		return *resp.Probe, nil
	case resp.Refused != nil:
		return Probe{}, clientRefusal(resp.Refused.Code, nil, "")
	}
	return Probe{}, errors.New("launcher: unexpected response to probe")
}

// OpenMonitor opens a monitor connection to the launcher. A refusal (the
// connection limit, a launcher without keys) is a *RefusalError.
func (c Client) OpenMonitor(ctx context.Context) (*Monitor, error) {
	ctx, cancel := context.WithTimeout(ctx, StartTimeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeMessage(conn, Request{V: Version, Kind: KindMonitor}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	resp, err := readResponse(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	switch {
	case resp.Monitoring:
		_ = conn.SetDeadline(time.Time{})
		return newMonitor(conn), nil
	case resp.Refused != nil:
		conn.Close()
		return nil, clientRefusal(resp.Refused.Code, nil, "")
	}
	conn.Close()
	return nil, errors.New("launcher: unexpected response to a monitor request")
}

// Start sends a session request naming the session channel pipe (req.Pipe,
// from NewSessionChannel) and waits for the launcher's started or refused
// answer. channel must be nil: Windows passes the channel by name. A refusal
// is a *RefusalError.
func (c Client) Start(ctx context.Context, req Request, channel *os.File) (*Session, error) {
	defer clear(req.Password)
	if channel != nil {
		return nil, errors.New("launcher: Windows passes the session channel by pipe name")
	}
	req.V = Version
	req.HasPassword = len(req.Password) > 0
	if req.Kind != KindProbe && req.Pipe == "" {
		return nil, Refusal(CodeBadRequest)
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, StartTimeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	err = writeMessage(conn, req)
	if err == nil && req.HasPassword {
		err = writeSecret(conn, req.Password)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	resp, err := readResponse(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	switch {
	case resp.Started != nil:
		s, err := startedSession(conn, req, resp)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		_ = conn.SetDeadline(time.Time{})
		return s, nil
	case resp.Refused != nil:
		conn.Close()
		return nil, clientRefusal(resp.Refused.Code, resp.Messages, "")
	}
	conn.Close()
	return nil, errors.New("launcher: unexpected response to a session request")
}
