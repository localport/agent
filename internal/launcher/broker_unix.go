//go:build linux || darwin

package launcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// errNotBrokerSocket refuses a broker descriptor that is no Unix stream socket.
var errNotBrokerSocket = errors.New("launcher: the monitor broker descriptor is not a Unix stream socket")

// NewBrokerPair returns the two ends of a monitor broker (SocketPair):
// parent stays in the process that holds the store (InProcess.ServeBroker),
// child is passed to the process whose monitor connections it opens
// (BrokerOpenerOn) as an ExtraFiles entry.
func NewBrokerPair() (parent, child *os.File, err error) {
	parent, child, err = SocketPair()
	if err != nil {
		return nil, nil, fmt.Errorf("monitor broker: %w", err)
	}
	return parent, child, nil
}

// ServeBroker answers monitor connection requests on sock, the parent end
// of a broker pair, until sock or p closes: each KindMonitor request takes a
// slot of p's maxMonitors as Open does and is answered Monitoring with the
// agent end of a fresh connection attached, or with the typed refusal and
// no descriptor. A malformed request ends the broker. sock is closed on
// return.
func (p *InProcess) ServeBroker(sock *os.File) error {
	conn, err := unixConnOf(sock)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	for {
		req, fd, err := recvRequest(conn)
		if fd != nil {
			_ = fd.Close()
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || p.ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("monitor broker: %w", err)
		}
		if req.V != Version || req.Kind != KindMonitor || fd != nil {
			_ = sendMessage(conn, Response{Refused: &Refused{Code: CodeBadRequest}}, nil)
			return fmt.Errorf("monitor broker: %w", Refusal(CodeBadRequest))
		}
		if err := p.broker(conn); err != nil {
			return err
		}
	}
}

// broker opens one monitor connection and sends its agent end on conn.
func (p *InProcess) broker(conn *net.UnixConn) error {
	served, agent, err := NewBrokerPair()
	if err != nil {
		return err
	}
	defer agent.Close()
	servedConn, err := unixConnOf(served)
	if err != nil {
		return err
	}
	ok, open := p.svc.enter(servedConn)
	if !ok {
		servedConn.Close()
		if !open {
			// The holder is closing: the broker ends with it.
			return ErrMonitorClosed
		}
		return sendMessage(conn, Response{Refused: &Refused{Code: CodeMonitorLimit}}, nil)
	}
	p.wg.Go(func() {
		defer p.svc.leave(servedConn)
		p.svc.serve(p.ctx, servedConn)
	})
	return sendMessage(conn, Response{Monitoring: true}, agent)
}

// BrokerOpenerOn is the MonitorOpener over f, the child end of a broker
// pair: each call asks the broker for a connection and returns a Monitor on
// the descriptor it answers with. Calls are serialized; f is owned by the
// opener for the life of the process.
func BrokerOpenerOn(f *os.File) (MonitorOpener, error) {
	conn, err := unixConnOf(f)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	return func(context.Context) (*Monitor, error) {
		mu.Lock()
		defer mu.Unlock()
		if err := sendMessage(conn, Request{V: Version, Kind: KindMonitor}, nil); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		resp, fd, err := recvResponse(conn)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		switch {
		case resp.Monitoring && fd != nil:
			mc, err := unixConnOf(fd)
			if err != nil {
				return nil, err
			}
			return newMonitor(mc), nil
		case resp.Refused != nil && fd == nil:
			return nil, clientRefusal(resp.Refused.Code, nil, "")
		}
		if fd != nil {
			_ = fd.Close()
		}
		return nil, errors.New("launcher: unexpected answer from the monitor broker")
	}, nil
}

// recvResponse reads one response and the descriptor attached to its first
// byte, if any; more than one descriptor is an error and all are closed.
func recvResponse(conn *net.UnixConn) (Response, *os.File, error) {
	buf := make([]byte, 4+MaxMessage)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, err := recvmsgCloexec(conn, buf, oob)
	if err != nil {
		return Response{}, nil, err
	}
	fds, err := parseRights(oob[:oobn])
	if err != nil {
		return Response{}, nil, err
	}
	if len(fds) > 1 {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return Response{}, nil, errors.New("launcher: more than one descriptor in a broker answer")
	}
	var f *os.File
	if len(fds) == 1 {
		f = os.NewFile(uintptr(fds[0]), "monitor-connection")
	}
	resp, err := readResponse(io.MultiReader(bytes.NewReader(buf[:n]), conn))
	if err != nil {
		if f != nil {
			_ = f.Close()
		}
		return Response{}, nil, err
	}
	return resp, f, nil
}

// unixConnOf is f as a Unix stream connection; f is closed either way.
func unixConnOf(f *os.File) (*net.UnixConn, error) {
	defer f.Close()
	if typ, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, unix.SO_TYPE); err != nil || typ != unix.SOCK_STREAM {
		return nil, errNotBrokerSocket
	}
	c, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotBrokerSocket, err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, errNotBrokerSocket
	}
	return uc, nil
}
