package access

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// connectTimeout bounds one dial and TLS handshake, so an unreachable device
// cannot hold the session lock indefinitely. Tests override it.
var connectTimeout = 20 * time.Second

const (
	// h2ReadIdleTimeout is the idle time before the transport sends a ping.
	// h2PingTimeout is the time a ping may go unanswered before the
	// connection is closed.
	h2ReadIdleTimeout = 30 * time.Second
	h2PingTimeout     = 15 * time.Second
)

// Session carries all forwards to a device over one HTTP/2 connection to the
// edge, with one CONNECT stream per accepted local connection. A dropped
// connection is dialed again by the next forward.
type Session struct {
	// Device is the device host, used as TLS server name and CONNECT authority.
	Device string
	// Addr is the host:port to dial.
	Addr string
	// TLSConfig carries the client certificate and the server name.
	TLSConfig *tls.Config

	mu        sync.Mutex
	transport *http.Transport
	conn      *http.ClientConn
	// tlsConn is the connection under conn. It keeps the first read error,
	// which the HTTP/2 client replaces with a generic one.
	tlsConn *readErrConn
	// dialed is the connection the last dial returned. Guarded by mu.
	dialed *readErrConn
}

// Open returns a byte stream to one port on the device.
func (s *Session) Open(ctx context.Context, port uint16) (net.Conn, error) {
	conn, err := s.clientConn(ctx)
	if err != nil {
		return nil, err
	}

	pr, pw := io.Pipe()
	authority := net.JoinHostPort(s.Device, strconv.Itoa(int(port)))
	req := (&http.Request{
		Method:        http.MethodConnect,
		URL:           &url.URL{Scheme: "https", Host: authority},
		Host:          authority,
		Header:        make(http.Header),
		Body:          pr,
		ContentLength: -1,
	}).WithContext(ctx)

	resp, err := conn.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		// Under TLS 1.3 a refused client certificate arrives here, on the
		// first read after the handshake.
		tlsConn := s.drop(conn)
		if ctx.Err() == nil {
			if cause := tlsConn.firstReadError(readErrorWait); cause != nil {
				err = cause
			}
		}
		return nil, streamError(s.Device, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, statusError(port, resp.StatusCode)
	}
	return &streamConn{w: pw, r: resp.Body, local: s.Addr, remote: authority}, nil
}

// Close ends the connection to the edge.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

// clientConn returns the live connection, dialing one when there is none.
func (s *Session) clientConn(ctx context.Context) (*http.ClientConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conn != nil && s.conn.Err() != nil {
		s.conn = nil
	}
	if s.conn != nil {
		return s.conn, nil
	}

	if s.TLSConfig == nil {
		return nil, errcode.New(errcode.ClientCertUnusable).With(nil, "no certificate to present")
	}
	if s.transport == nil {
		var protocols http.Protocols
		protocols.SetHTTP2(true)
		s.transport = &http.Transport{
			Protocols:      &protocols,
			DialTLSContext: s.dialTLS,
			// Pings detect a connection lost to a network switch before the
			// next forward uses it.
			HTTP2: &http.HTTP2Config{
				SendPingTimeout: h2ReadIdleTimeout,
				PingTimeout:     h2PingTimeout,
			},
		}
	}

	// ctx lives as long as the process; the dial holds s.mu, so bound it here.
	dialCtx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	s.dialed = nil
	conn, err := s.transport.NewClientConn(dialCtx, "https", s.Addr)
	if err != nil {
		if s.dialed != nil {
			_ = s.dialed.Close()
		}
		return nil, err
	}
	s.conn = conn
	s.tlsConn = s.dialed
	return conn, nil
}

// dialTLS connects to the edge and completes the handshake. It runs inside
// NewClientConn, with s.mu held.
func (s *Session) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	cfg := s.TLSConfig.Clone()
	// The edge refuses a CONNECT whose authority differs from the SNI.
	cfg.ServerName = s.Device
	cfg.NextProtos = []string{"h2"}

	dialer := &net.Dialer{}
	raw, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, dialError(s.Device, err)
	}
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, handshakeError(s.Device, err)
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		_ = tlsConn.Close()
		return nil, errcode.New(errcode.DeviceUnreachable).With(nil, s.Device+" is not answering as a Localport edge: it did not accept HTTP/2")
	}
	s.dialed = newReadErrConn(tlsConn)
	return s.dialed, nil
}

// drop discards a failed connection so the next forward dials a new one. It
// returns the connection's TLS layer, or nil when conn was already replaced.
func (s *Session) drop(conn *http.ClientConn) *readErrConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != conn {
		return nil
	}
	s.conn = nil
	return s.tlsConn
}

// readErrorWait bounds how long a failed write or request waits for the
// connection's read error. A write can fail, such as on a broken pipe, before
// the reader has received the alert that explains it.
const readErrorWait = time.Second

// readErrConn records the first read error of the TLS connection, such as the
// alert for a refused client certificate.
type readErrConn struct {
	*tls.Conn
	once    sync.Once
	failed  chan struct{}
	readErr error
}

func newReadErrConn(c *tls.Conn) *readErrConn {
	return &readErrConn{Conn: c, failed: make(chan struct{})}
}

func (c *readErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.once.Do(func() {
			c.readErr = err
			close(c.failed)
		})
	}
	return n, err
}

// Write returns a write error only after the reader has failed or readErrorWait
// has passed: the HTTP/2 client closes the connection on a write error, which
// would discard an unread alert.
func (c *readErrConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		_ = c.firstReadError(readErrorWait)
	}
	return n, err
}

// firstReadError returns the first read error, waiting up to d for one. It
// returns nil on a nil receiver or when no read fails in time.
func (c *readErrConn) firstReadError(d time.Duration) error {
	if c == nil {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-c.failed:
		return c.readErr
	case <-timer.C:
		return nil
	}
}

// streamConn is a net.Conn view of one CONNECT stream.
type streamConn struct {
	w      *io.PipeWriter
	r      io.ReadCloser
	local  string
	remote string
	once   sync.Once
}

func (c *streamConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *streamConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *streamConn) Close() error {
	c.once.Do(func() {
		_ = c.w.Close()
		_ = c.r.Close()
	})
	return nil
}

// CloseWrite ends the request body so a service waiting for EOF can reply.
func (c *streamConn) CloseWrite() error { return c.w.Close() }

func (c *streamConn) LocalAddr() net.Addr  { return streamAddr(c.local) }
func (c *streamConn) RemoteAddr() net.Addr { return streamAddr(c.remote) }

// Deadlines are no-ops. The HTTP/2 layer manages stream lifetime.
func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }

type streamAddr string

func (a streamAddr) Network() string { return "tcp" }
func (a streamAddr) String() string  { return string(a) }

// statusError maps an edge refusal status to an actionable error.
func statusError(port uint16, status int) error {
	switch status {
	case http.StatusForbidden:
		return errcode.New(errcode.DeviceRefused).With(nil, fmt.Sprintf("not allowed: check this identity's access to the device, and that port %d is allowed on it", port))
	case http.StatusMisdirectedRequest:
		return errcode.New(errcode.DeviceRefused).With(nil, "the address does not match the device")
	case http.StatusMethodNotAllowed:
		return errcode.New(errcode.DeviceRefused).With(nil, "not a fleet device address")
	case http.StatusBadGateway:
		return errcode.New(errcode.DeviceRefused).With(nil, fmt.Sprintf("nothing is listening on port %d on the device", port))
	case http.StatusServiceUnavailable:
		return errcode.New(errcode.DeviceRefused).With(nil, "the device is busy, retry")
	default:
		// An unmapped status is transport detail: the cause, for --verbose.
		return errcode.New(errcode.DeviceRefused).With(fmt.Errorf("the edge answered HTTP %d", status), "the edge refused the stream")
	}
}
