package launcher

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/recording"
)

// ErrMonitorClosed is every call on a Monitor after its connection ended:
// closed by the caller, by the launcher, or by a failed or malformed exchange.
var ErrMonitorClosed = errors.New("launcher monitor: connection closed")

// errDigestSigning refuses a signature over a caller's digest: the launcher
// signs only inputs whose framing it checks.
var errDigestSigning = errors.New("launcher monitor: the device key signs TLS 1.3 handshake content only")

// monitorCallTimeout bounds one request and its reply.
const monitorCallTimeout = 5 * time.Second

// monitorTransport is the agent's end of a monitor connection.
type monitorTransport interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// Monitor is the agent's end of one monitor connection. Requests go in
// lockstep, one at a time; it is safe for concurrent use. A refusal is a
// *RefusalError and leaves the connection open; any other failure closes it.
type Monitor struct {
	mu   sync.Mutex
	conn monitorTransport
	// err is set once the connection ended; every later call returns it.
	err error
}

func newMonitor(conn monitorTransport) *Monitor { return &Monitor{conn: conn} }

// Close ends the connection and with it every context opened on it.
func (m *Monitor) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil
	}
	m.err = ErrMonitorClosed
	return m.conn.Close()
}

// fail ends the connection after err. Call with m.mu held.
func (m *Monitor) fail(err error) error {
	m.err = fmt.Errorf("%w: %w", ErrMonitorClosed, err)
	_ = m.conn.Close()
	return m.err
}

// call sends req and returns its reply after check accepts it. A refusal is
// returned as a *RefusalError; a version mismatch also closes the
// connection and returns ErrLauncherVersion.
func (m *Monitor) call(req MonitorRequest, check func(MonitorReply) bool) (MonitorReply, error) {
	req.V = MonitorVersion
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return MonitorReply{}, m.err
	}
	_ = m.conn.SetDeadline(time.Now().Add(monitorCallTimeout))
	if err := writeMonitorMessage(m.conn, req); err != nil {
		return MonitorReply{}, m.fail(err)
	}
	reply, err := readMonitorReply(m.conn)
	if err != nil {
		return MonitorReply{}, m.fail(err)
	}
	if r := reply.Refused; r != nil {
		if reply.Context != 0 || reply.Signature != nil || reply.CSR != nil || reply.Issued != 0 {
			return MonitorReply{}, m.fail(errors.New("launcher monitor: bad reply: refusal with a result"))
		}
		err := clientRefusal(r.Code, nil, "")
		if r.Code == CodeVersionMismatch {
			_ = m.fail(err)
		}
		return MonitorReply{}, err
	}
	if !check(reply) {
		return MonitorReply{}, m.fail(errors.New("launcher monitor: bad reply"))
	}
	return reply, nil
}

// signature sends a signing request and returns the reply's signature.
func (m *Monitor) signature(req MonitorRequest) ([]byte, error) {
	reply, err := m.call(req, func(r MonitorReply) bool {
		return len(r.Signature) > 0 && r.Context == 0 && r.CSR == nil && r.Issued == 0
	})
	return reply.Signature, err
}

// TLSSigner returns the signer of leaf's key for a TLS 1.3 client handshake.
// It implements crypto.MessageSigner, so crypto/tls passes it the full
// CertificateVerify content; Sign over a digest is refused.
func (m *Monitor) TLSSigner(leaf *x509.Certificate) crypto.Signer {
	return &tlsSigner{m: m, key: SPKIHash(leaf), pub: leaf.PublicKey}
}

type tlsSigner struct {
	m   *Monitor
	key []byte
	pub crypto.PublicKey
}

func (s *tlsSigner) Public() crypto.PublicKey { return s.pub }

func (s *tlsSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errDigestSigning
}

func (s *tlsSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.m.signature(MonitorRequest{TLS: &TLSSign{Key: s.key, Content: msg, Hash: uint(opts.HashFunc())}})
}

// ConnContext is one SSH connection's context on the launcher: its host
// signatures and prelude replies are made on it.
type ConnContext struct {
	m   *Monitor
	id  uint32
	pub ssh.PublicKey
}

// OpenContext opens a context for an SSH connection served with leaf's key
// as its host key; open it right before the first signature. A context the
// launcher ended (no signature request within its idle timeout) refuses each
// request with CodeContextEnded and still counts toward the connection's
// context cap until End.
func (m *Monitor) OpenContext(leaf *x509.Certificate) (*ConnContext, error) {
	pub, err := ssh.NewPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("launcher monitor: host key: %w", err)
	}
	reply, err := m.call(MonitorRequest{OpenContext: &OpenContext{Key: SPKIHash(leaf)}}, func(r MonitorReply) bool {
		return r.Context != 0 && r.Signature == nil && r.CSR == nil && r.Issued == 0
	})
	if err != nil {
		return nil, err
	}
	return &ConnContext{m: m, id: reply.Context, pub: pub}, nil
}

// End reports the context's end to the launcher, or acknowledges its expiry.
// Every opened context is ended exactly once; a second End closes the
// connection.
func (c *ConnContext) End() error {
	_, err := c.m.call(MonitorRequest{EndContext: &EndContext{Context: c.id}}, func(r MonitorReply) bool {
		return r.Context == 0 && r.Signature == nil && r.CSR == nil && r.Issued == 0
	})
	return err
}

// HostSigner returns the connection's SSH host key signer. x/crypto passes
// it the exchange hash H itself (ssh.Signer, not a wrapped crypto.Signer).
func (c *ConnContext) HostSigner() ssh.Signer { return hostSigner{c} }

type hostSigner struct{ c *ConnContext }

func (h hostSigner) PublicKey() ssh.PublicKey { return h.c.pub }

func (h hostSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	raw, err := h.c.m.signature(MonitorRequest{Host: &HostSign{Context: h.c.id, Data: data}})
	if err != nil {
		return nil, err
	}
	return h.c.parseSignature(raw)
}

// parseSignature decodes an SSH signature of the host key's algorithm.
func (c *ConnContext) parseSignature(raw []byte) (*ssh.Signature, error) {
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil || sig.Format != c.pub.Type() {
		return nil, errors.New("launcher monitor: bad host signature")
	}
	return &sig, nil
}

// SignHelloReply returns the hello reply's signature in SSH wire form for
// client, the raw client hello, and the reply's agentKey and handle.
func (c *ConnContext) SignHelloReply(client, agentKey, handle []byte) ([]byte, error) {
	return c.preludeSignature(MonitorRequest{HelloReply: &HelloReplySign{Context: c.id, Client: client, AgentKey: agentKey, Handle: handle}})
}

// SignResumeReply returns a resume reply's signature in SSH wire form for
// client, the raw client resume, and the reply's agentKey and position.
func (c *ConnContext) SignResumeReply(client, agentKey []byte, position uint64) ([]byte, error) {
	return c.preludeSignature(MonitorRequest{ResumeReply: &ResumeReplySign{Context: c.id, Client: client, AgentKey: agentKey, Position: position}})
}

func (c *ConnContext) preludeSignature(req MonitorRequest) ([]byte, error) {
	raw, err := c.m.signature(req)
	if err != nil {
		return nil, err
	}
	if _, err := c.parseSignature(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// SignKeyFetch returns the key fetch proof of leaf's key over nonce.
func (m *Monitor) SignKeyFetch(leaf *x509.Certificate, nonce []byte) ([]byte, error) {
	return m.signature(MonitorRequest{KeyFetch: &KeyFetchSign{Key: SPKIHash(leaf), Nonce: nonce}})
}

// BeginRenewal has the launcher generate the next key of a renewal of leaf's
// credential and returns the DER certificate request over it.
func (m *Monitor) BeginRenewal(leaf *x509.Certificate) ([]byte, error) {
	reply, err := m.call(MonitorRequest{RenewalBegin: &RenewalBegin{Key: SPKIHash(leaf)}}, func(r MonitorReply) bool {
		if len(r.CSR) == 0 || r.Context != 0 || r.Signature != nil || r.Issued != 0 {
			return false
		}
		csr, err := x509.ParseCertificateRequest(r.CSR)
		return err == nil && csr.CheckSignature() == nil
	})
	return reply.CSR, err
}

// SignRenewal returns the renewal proof of leaf's key over csr, the request
// BeginRenewal returned, for the launcher's current minute.
func (m *Monitor) SignRenewal(leaf *x509.Certificate, csr []byte) ([]byte, error) {
	return m.signature(MonitorRequest{RenewalProof: &RenewalProof{Key: SPKIHash(leaf), CSR: csr}})
}

// SignRecordingOpen returns leaf's key's signature of an open, setting r.Key.
func (m *Monitor) SignRecordingOpen(leaf *x509.Certificate, r RecordingOpenSign) ([]byte, error) {
	r.Key = SPKIHash(leaf)
	return m.signature(MonitorRequest{RecordingOpen: &r})
}

// SignRecordingOpenFailed is SignRecordingOpen for a failed open.
func (m *Monitor) SignRecordingOpenFailed(leaf *x509.Certificate, r RecordingOpenFailedSign) ([]byte, error) {
	r.Key = SPKIHash(leaf)
	return m.signature(MonitorRequest{RecordingOpenFailed: &r})
}

// SignRecordingComplete is SignRecordingOpen for a complete.
func (m *Monitor) SignRecordingComplete(leaf *x509.Certificate, r RecordingCompleteSign) ([]byte, error) {
	r.Key = SPKIHash(leaf)
	return m.signature(MonitorRequest{RecordingComplete: &r})
}

// SignRecordingRequest returns leaf's key's request proof of r, issued at the
// launcher's current second; r.Key is set from leaf.
func (m *Monitor) SignRecordingRequest(leaf *x509.Certificate, r RecordingRequestSign) (recording.RequestProof, error) {
	r.Key = SPKIHash(leaf)
	reply, err := m.call(MonitorRequest{RecordingRequest: &r}, func(r MonitorReply) bool {
		return len(r.Signature) > 0 && r.Issued > 0 && r.Context == 0 && r.CSR == nil
	})
	if err != nil {
		return recording.RequestProof{}, err
	}
	return recording.RequestProof{Signature: reply.Signature, IssuedUnix: reply.Issued}, nil
}
