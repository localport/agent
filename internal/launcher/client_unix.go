//go:build linux || darwin

package launcher

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/localport/agent/internal/netdeadline"
)

// Client reaches the launcher at Path, or through a per-run launcher's broker.
type Client struct {
	Path string
	// connect, when set, opens each connection through a broker, not Path.
	connect func(context.Context) (*net.UnixConn, error)
}

// DefaultClient is the launcher at SocketPath.
func DefaultClient() Client { return Client{Path: SocketPath} }

func (c Client) dial(ctx context.Context) (*net.UnixConn, error) {
	var uc *net.UnixConn
	if c.connect != nil {
		conn, err := c.connect(ctx)
		if err != nil {
			return nil, err
		}
		uc = conn
	} else {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "unix", c.Path)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		uc = conn.(*net.UnixConn)
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := netdeadline.Set(uc, uc.SetDeadline, deadline); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
	}
	return uc, nil
}

// Probe asks the launcher what it offers sessions on this host.
func (c Client) Probe(ctx context.Context) (Probe, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return Probe{}, err
	}
	defer conn.Close()
	if err := sendMessage(conn, Request{V: Version, Kind: KindProbe}, nil); err != nil {
		return Probe{}, failedSend(conn, err)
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
	if err := sendMessage(conn, Request{V: Version, Kind: KindMonitor}, nil); err != nil {
		defer conn.Close()
		return nil, failedSend(conn, err)
	}
	resp, err := readResponse(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	switch {
	case resp.Monitoring:
		if err := netdeadline.Set(conn, conn.SetDeadline, time.Time{}); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return newMonitor(conn), nil
	case resp.Refused != nil:
		conn.Close()
		return nil, clientRefusal(resp.Refused.Code, nil, "")
	}
	conn.Close()
	return nil, errors.New("launcher: unexpected response to a monitor request")
}

// Start sends a session request with channel attached and waits for the
// launcher's started or refused answer. channel is the helper's end of the
// session channel; the caller closes its copy after Start returns. A refusal
// is a *RefusalError.
func (c Client) Start(ctx context.Context, req Request, channel *os.File) (*Session, error) {
	req.V = Version
	if err := req.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, StartTimeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := sendMessage(conn, req, channel); err != nil {
		defer conn.Close()
		return nil, failedSend(conn, err)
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
		if err := netdeadline.Set(conn, conn.SetDeadline, time.Time{}); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return s, nil
	case resp.Refused != nil:
		conn.Close()
		return nil, clientRefusal(resp.Refused.Code, resp.Messages, resp.FullDiskAccess)
	}
	conn.Close()
	return nil, errors.New("launcher: unexpected response to a session request")
}

// peerClosed reports whether a send failed because the other end had closed.
func peerClosed(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}
