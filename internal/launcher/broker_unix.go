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
	"time"

	"golang.org/x/sys/unix"
)

// errNotBrokerSocket refuses a broker descriptor that is no Unix stream socket.
var errNotBrokerSocket = errors.New("launcher: the monitor broker descriptor is not a Unix stream socket")

// NewBrokerPair returns the two ends of a broker (SocketPair): parent goes to
// the per-run launcher that serves it (Server.ServeBroker), child to the
// agent process that opens connections through it (BrokerOn), each as an
// ExtraFiles entry or kept in process.
func NewBrokerPair() (parent, child *os.File, err error) {
	parent, child, err = SocketPair()
	if err != nil {
		return nil, nil, fmt.Errorf("monitor broker: %w", err)
	}
	return parent, child, nil
}

// ServeBroker serves a per-run launcher's broker on sock, the parent end of a
// broker pair whose child end the agent holds, until sock closes or ctx ends.
// The inherited socket is the trust; there is no peer check. KindMonitor takes
// a monitor slot and is answered Monitoring with the agent end of a new
// monitor connection; KindConnect is answered Connected with the agent end of
// a connection that serves one launcher request. The child acknowledges each
// descriptor (sendUntilReceived); a refusal carries none. A malformed request
// or receipt ends the broker. On return the monitor has stopped, ending every
// context, and sock is closed; started helpers keep running.
func (s *Server) ServeBroker(ctx context.Context, sock *os.File) error {
	conn, err := unixConnOf(sock)
	if err != nil {
		return err
	}
	defer conn.Close()
	defer s.begin(ctx)()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	err = s.serveBrokerRequests(ctx, conn)
	if ctx.Err() != nil {
		// The close above fails whatever step was running.
		return nil
	}
	return err
}

// serveBrokerRequests answers requests on conn until it closes or one fails.
func (s *Server) serveBrokerRequests(ctx context.Context, conn *net.UnixConn) error {
	for {
		req, fd, err := recvRequest(conn)
		if fd != nil {
			_ = fd.Close()
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("monitor broker: %w", err)
		}
		switch {
		case req.V != Version || fd != nil || (req.Kind != KindMonitor && req.Kind != KindConnect):
			_ = sendMessage(conn, Response{Refused: &Refused{Code: CodeBadRequest}}, nil)
			return fmt.Errorf("monitor broker: %w", Refusal(CodeBadRequest))
		case req.Kind == KindMonitor:
			err = s.brokerMonitor(ctx, conn)
		default:
			err = s.brokerConnect(ctx, conn)
		}
		if err != nil {
			return err
		}
	}
}

// brokerMonitor opens one monitor connection and sends its agent end on conn.
func (s *Server) brokerMonitor(ctx context.Context, conn *net.UnixConn) error {
	if s.monitor == nil {
		return sendMessage(conn, Response{Refused: &Refused{Code: CodeUnsupportedKind}}, nil)
	}
	served, agent, err := s.brokerPair()
	if err != nil {
		return s.refusePair(conn, "monitor", err)
	}
	ok, open := s.monitor.enter(served)
	if !ok {
		agent.Close()
		served.Close()
		if !open {
			// The monitor is stopping: the broker ends with it.
			return ErrMonitorClosed
		}
		s.Log("launcher: refused a monitor connection: %d open", maxMonitors)
		return sendMessage(conn, Response{Refused: &Refused{Code: CodeMonitorLimit}}, nil)
	}
	// The monitor's stop closes served and waits for this goroutine's leave.
	go func() {
		defer s.monitor.leave(served)
		s.monitor.serve(ctx, served)
	}()
	return s.sendUntilReceived(conn, Response{Monitoring: true}, agent)
}

// brokerConnect opens one launcher connection, serves its request on its own
// goroutine and sends its agent end on conn. Past maxPending connections
// waiting for their request it answers CodePendingLimit instead, and the
// broker keeps serving. A started helper keeps its connection until it
// exits, so these goroutines are not waited for.
func (s *Server) brokerConnect(ctx context.Context, conn *net.UnixConn) error {
	if !s.pending.enter() {
		s.Log("launcher: refused a brokered connection: %v", pendingLimit())
		return sendMessage(conn, Response{Refused: &Refused{Code: CodePendingLimit}}, nil)
	}
	served, agent, err := s.brokerPair()
	if err != nil {
		s.pending.leave()
		return s.refusePair(conn, "launcher", err)
	}
	s.wg.Go(func() {
		defer served.Close()
		s.serveRequest(ctx, served, true, s.pending.leave)
	})
	return s.sendUntilReceived(conn, Response{Connected: true}, agent)
}

// sendUntilReceived sends resp with agent attached on conn and closes agent
// once the child's KindAck arrives, within s's request timeout. Closing it
// earlier leaves the socket's only references in flight, and XNU's Unix
// socket garbage collector flushes such a socket's receive buffer. A missing
// or malformed receipt is an error, which ends the broker.
func (s *Server) sendUntilReceived(conn *net.UnixConn, resp Response, agent *os.File) error {
	defer agent.Close()
	if err := sendMessage(conn, resp, agent); err != nil {
		return err
	}
	// The child sends its next request right after the receipt, so the
	// receipt is read by its exact length, unlike recvRequest's one read.
	var ack Request
	err := readWithin(conn, orDefaultRequestTimeout(s.requestTimeout), func() error {
		body, err := readBody(conn)
		if err == nil {
			ack, err = decodeRequest(body)
		}
		return err
	})
	switch {
	case err != nil:
		return fmt.Errorf("monitor broker: receipt: %w", err)
	case ack.Kind != KindAck:
		return fmt.Errorf("monitor broker: receipt: %w", Refusal(CodeBadRequest))
	}
	return nil
}

// refusePair answers a request whose connection could not be made (a
// descriptor limit, memory) CodeInternal and keeps the broker serving, as
// the limit refusals do; only the answer's write failing ends it.
func (s *Server) refusePair(conn *net.UnixConn, kind string, err error) error {
	s.Log("launcher: cannot open a brokered %s connection: %v", kind, err)
	return sendMessage(conn, Response{Refused: &Refused{Code: CodeInternal}}, nil)
}

// brokerPair is a fresh socketpair: served stays here as a connection, agent
// is sent to the child.
func (s *Server) brokerPair() (served *net.UnixConn, agent *os.File, err error) {
	newPair := NewBrokerPair
	if s.newPair != nil {
		newPair = s.newPair
	}
	ours, agent, err := newPair()
	if err != nil {
		return nil, nil, err
	}
	served, err = unixConnOf(ours)
	if err != nil {
		agent.Close()
		return nil, nil, err
	}
	return served, agent, nil
}

// Broker is the child end of a broker pair: it opens monitor connections
// (Open, a MonitorOpener) and launcher connections (Client) through the
// per-run launcher that serves the other end. Requests on it are serialized.
type Broker struct {
	mu   sync.Mutex
	conn *net.UnixConn
	// timeout bounds one exchange; zero is defaultRequestTimeout.
	timeout time.Duration
}

// BrokerOn is the Broker over f, the child end of a broker pair, which it
// owns for the life of the process. f must be a connected Unix stream socket.
func BrokerOn(f *os.File) (*Broker, error) {
	conn, err := unixConnOf(f)
	if err != nil {
		return nil, err
	}
	return &Broker{conn: conn}, nil
}

// Open asks the broker for a monitor connection.
func (b *Broker) Open(context.Context) (*Monitor, error) {
	conn, err := b.request(KindMonitor)
	if err != nil {
		return nil, err
	}
	return newMonitor(conn), nil
}

// Client is the launcher client whose Start and Probe connect through b.
func (b *Broker) Client() Client {
	return Client{connect: func(context.Context) (*net.UnixConn, error) { return b.request(KindConnect) }}
}

// request sends one broker request of kind and returns the connection its
// answer carries, after acknowledging it (KindAck). The launcher answers at
// once, so b's timeout bounds the exchange. A failed or timed-out exchange
// leaves the stream at an unknown position, so it closes the broker, which
// ends the per-run launcher and the run (AG172 in the CLI parent). A refusal
// is a *RefusalError; a broken or closed broker is ErrUnavailable.
func (b *Broker) request(kind string) (*net.UnixConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	broken := func(err error) error {
		_ = b.conn.Close()
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err := b.conn.SetDeadline(time.Now().Add(orDefaultRequestTimeout(b.timeout))); err != nil {
		return nil, broken(err)
	}
	if err := sendMessage(b.conn, Request{V: Version, Kind: kind}, nil); err != nil {
		return nil, broken(err)
	}
	resp, fd, err := recvResponse(b.conn)
	if err != nil {
		return nil, broken(err)
	}
	accepted := resp.Monitoring
	if kind == KindConnect {
		accepted = resp.Connected
	}
	if accepted && fd != nil {
		err = sendMessage(b.conn, Request{V: Version, Kind: KindAck}, nil)
	}
	if err == nil {
		err = b.conn.SetDeadline(time.Time{})
	}
	if err != nil {
		if fd != nil {
			_ = fd.Close()
		}
		return nil, broken(err)
	}
	switch {
	case accepted && fd != nil:
		return unixConnOf(fd)
	case resp.Refused != nil && fd == nil:
		return nil, clientRefusal(resp.Refused.Code, nil, "")
	}
	if fd != nil {
		_ = fd.Close()
	}
	return nil, errors.New("launcher: unexpected answer from the broker")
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
		f = os.NewFile(uintptr(fds[0]), "broker-connection")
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
