package launcher

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/prelude"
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
	// closed is set by Close, which closes conn without m.mu, so a call in
	// flight (a watch waits up to watchTimeout) fails at once.
	closed atomic.Bool
	// failed is set with err, so ended reads it without m.mu, which a call
	// in flight holds.
	failed    atomic.Bool
	closeConn sync.Once
}

func newMonitor(conn monitorTransport) *Monitor { return &Monitor{conn: conn} }

// Close ends the connection and with it every context opened on it, and
// ends a call in flight.
func (m *Monitor) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	var err error
	m.closeConn.Do(func() { err = m.conn.Close() })
	return err
}

// ended reports whether the connection ended, without waiting on a call.
func (m *Monitor) ended() bool { return m.closed.Load() || m.failed.Load() }

// fail ends the connection after err. Call with m.mu held.
func (m *Monitor) fail(err error) error {
	if m.closed.Load() {
		m.err = ErrMonitorClosed
	} else {
		m.err = fmt.Errorf("%w: %w", ErrMonitorClosed, err)
	}
	m.failed.Store(true)
	m.closeConn.Do(func() { _ = m.conn.Close() })
	return m.err
}

// call sends req and returns its reply after check accepts it. A refusal is
// returned as a *RefusalError; a version mismatch also closes the
// connection and returns ErrLauncherVersion.
func (m *Monitor) call(req MonitorRequest, check func(MonitorReply) bool) (MonitorReply, error) {
	return m.callWith(req, nil, check)
}

// callWith is call with secret, a logon's password, sent as the raw trailer
// after the message.
func (m *Monitor) callWith(req MonitorRequest, secret []byte, check func(MonitorReply) bool) (MonitorReply, error) {
	req.V = MonitorVersion
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed.Load() {
		return MonitorReply{}, ErrMonitorClosed
	}
	if m.err != nil {
		return MonitorReply{}, m.err
	}
	timeout := monitorCallTimeout
	switch {
	case req.Watch != nil:
		// A watch is answered at the latest after watchTimeout.
		timeout += watchTimeout
	case req.Logon != nil:
		// LogonUser may wait on a domain controller; the bound is the one a
		// helper start gives its logon.
		timeout = helperStartTimeout
	}
	if err := m.conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return MonitorReply{}, m.fail(err)
	}
	err := writeMonitorMessage(m.conn, req)
	if err == nil && req.Logon != nil {
		err = writeSecret(m.conn, secret)
	}
	if err != nil {
		return MonitorReply{}, m.fail(err)
	}
	reply, err := readMonitorReply(m.conn)
	if err != nil {
		return MonitorReply{}, m.fail(err)
	}
	if r := reply.Refused; r != nil {
		if !reply.empty() || (r.Error != "" && r.Code != CodeStoreRefused) {
			return MonitorReply{}, m.fail(errors.New("launcher monitor: bad reply: refusal with a result"))
		}
		err := clientRefusal(r.Code, nil, "")
		if r.Code == CodeVersionMismatch {
			_ = m.fail(err)
		}
		return MonitorReply{}, storeError(err, r)
	}
	materialOp := req.Material != nil || req.Promote != nil || req.Hint != nil
	if (reply.Material != nil) != materialOp || (reply.Added && req.Hint == nil) ||
		(reply.Fetch != nil && req.RefreshKeys == nil) || (reply.Watched != nil && req.Watch == nil) || !check(reply) {
		return MonitorReply{}, m.fail(errors.New("launcher monitor: bad reply"))
	}
	return reply, nil
}

// signature sends a signing request and returns the reply's signature.
func (m *Monitor) signature(req MonitorRequest) ([]byte, error) {
	reply, err := m.call(req, func(r MonitorReply) bool {
		return len(r.Signature) > 0 && r.Context == 0 && r.Issued == 0
	})
	return reply.Signature, err
}

// TLSSigner returns the signer of leaf's key for a TLS 1.3 client handshake.
// It implements crypto.MessageSigner, so crypto/tls passes it the full
// CertificateVerify content; Sign over a digest is refused. It also
// implements recording.Signer, so the recording requests sent over a
// connection that presents leaf sign with the same key.
func (m *Monitor) TLSSigner(leaf *x509.Certificate) crypto.Signer {
	return &deviceSigner{m: m, leaf: leaf, key: SPKIHash(leaf)}
}

// signatureSource sends signing requests: a Monitor, or a MonitorLink on
// its current connection.
type signatureSource interface {
	signature(req MonitorRequest) ([]byte, error)
	SignRecordingOpen(leaf *x509.Certificate, r RecordingOpenSign) ([]byte, error)
	SignRecordingOpenFailed(leaf *x509.Certificate, r RecordingOpenFailedSign) ([]byte, error)
	SignRecordingComplete(leaf *x509.Certificate, r RecordingCompleteSign) ([]byte, error)
	SignRecordingRequest(leaf *x509.Certificate, r RecordingRequestSign) (recording.RequestProof, error)
}

// deviceSigner signs with one device key in the launcher: TLS client
// handshakes and recording messages.
type deviceSigner struct {
	m    signatureSource
	leaf *x509.Certificate
	key  []byte
}

var (
	_ crypto.MessageSigner = (*deviceSigner)(nil)
	_ recording.Signer     = (*deviceSigner)(nil)
)

func (s *deviceSigner) Public() crypto.PublicKey { return s.leaf.PublicKey }

func (s *deviceSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errDigestSigning
}

func (s *deviceSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.m.signature(MonitorRequest{TLS: &TLSSign{Key: s.key, Content: msg, Hash: uint(opts.HashFunc())}})
}

func (s *deviceSigner) SignOpen(id, sessionID string, wrappedDEK, keySHA256 []byte) ([]byte, error) {
	return s.m.SignRecordingOpen(s.leaf, RecordingOpenSign{ID: id, SessionID: sessionID, WrappedDEK: wrappedDEK, KeySHA256: keySHA256})
}

func (s *deviceSigner) SignOpenFailed(id, sessionID string, keySHA256 []byte, reason string) ([]byte, error) {
	return s.m.SignRecordingOpenFailed(s.leaf, RecordingOpenFailedSign{ID: id, SessionID: sessionID, KeySHA256: keySHA256, Reason: reason})
}

func (s *deviceSigner) SignComplete(id string, wrappedDEK []byte, done recording.Completion) ([]byte, error) {
	return s.m.SignRecordingComplete(s.leaf, RecordingCompleteSign{ID: id, WrappedDEK: wrappedDEK, Completion: completionOf(done)})
}

func (s *deviceSigner) SignOpenRequest(id, sessionID string, wrappedDEK, certificate, proofSignature []byte) (recording.RequestProof, error) {
	return s.m.SignRecordingRequest(s.leaf, RecordingRequestSign{ID: id, Op: RecordingOpOpen, SessionID: sessionID,
		WrappedDEK: wrappedDEK, Certificate: certificate, ProofSignature: proofSignature})
}

func (s *deviceSigner) SignFailedOpenRequest(id, sessionID, reason string, proofSignature []byte) (recording.RequestProof, error) {
	return s.m.SignRecordingRequest(s.leaf, RecordingRequestSign{ID: id, Op: RecordingOpFailedOpen, SessionID: sessionID,
		Reason: reason, ProofSignature: proofSignature})
}

func (s *deviceSigner) SignSegmentRequest(id string, index, size uint32, sum []byte) (recording.RequestProof, error) {
	return s.m.SignRecordingRequest(s.leaf, RecordingRequestSign{ID: id, Op: RecordingOpSegment, Index: index, Size: size, SHA256: sum})
}

func (s *deviceSigner) SignCompleteRequest(id string, done recording.Completion, proofSignature []byte) (recording.RequestProof, error) {
	c := completionOf(done)
	return s.m.SignRecordingRequest(s.leaf, RecordingRequestSign{ID: id, Op: RecordingOpComplete, Completion: &c, ProofSignature: proofSignature})
}

// completionOf is done in its wire form.
func completionOf(done recording.Completion) Completion {
	return Completion{Segments: done.Segments, FinalHash: done.FinalHash, EndedAt: done.EndedAt.Unix(),
		Incomplete: done.Incomplete, Final: done.Final, Reason: done.Reason}
}

// ConnContext is one SSH connection's context on the launcher: its host
// signatures and prelude replies are made on it. After End every request is
// refused CodeContextEnded here, without reaching the launcher, which ends
// the monitor connection on a request for a context that is not open.
type ConnContext struct {
	m   *Monitor
	id  uint32
	pub ssh.PublicKey

	// mu is held shared by each request and exclusively by End, so End waits
	// for the requests in flight and none starts after it.
	mu    sync.RWMutex
	ended bool
	// hostSigned is set by the first host signature, which gives the context
	// its session id; the launcher ends the monitor connection on a resume
	// reply before it, so one is refused here.
	hostSigned atomic.Bool
	// release closes the monitor connection the context owns
	// (SessionMonitors); nil when the context shares its connection.
	release func()
}

// errNoSession refuses a resume reply on a context whose SSH handshake has
// not signed yet.
var errNoSession = errors.New("launcher monitor: the connection has no SSH session to resume")

// signature sends req on the context unless it ended.
func (c *ConnContext) signature(req MonitorRequest) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ended {
		return nil, Refusal(CodeContextEnded)
	}
	return c.m.signature(req)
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
		return r.Context != 0 && r.Signature == nil && r.Issued == 0
	})
	if err != nil {
		return nil, err
	}
	return &ConnContext{m: m, id: reply.Context, pub: pub}, nil
}

// End reports the context's end to the launcher, or acknowledges its expiry,
// once its requests in flight returned, then closes the monitor connection
// the context owns. Only the first End is sent; a later one returns nil.
func (c *ConnContext) End() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return nil
	}
	c.ended = true
	if c.release != nil {
		defer c.release()
	}
	_, err := c.m.call(MonitorRequest{EndContext: &EndContext{Context: c.id}}, func(r MonitorReply) bool {
		return r.Context == 0 && r.Signature == nil && r.Issued == 0
	})
	return err
}

// HostSigner returns the connection's SSH host key signer. x/crypto passes
// it the exchange hash H itself (ssh.Signer, not a wrapped crypto.Signer).
func (c *ConnContext) HostSigner() ssh.Signer { return hostSigner{c} }

type hostSigner struct{ c *ConnContext }

func (h hostSigner) PublicKey() ssh.PublicKey { return h.c.pub }

func (h hostSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	raw, err := h.c.signature(MonitorRequest{Host: &HostSign{Context: h.c.id, Data: data}})
	if err != nil {
		return nil, err
	}
	sig, err := h.c.parseSignature(raw)
	if err == nil {
		h.c.hostSigned.Store(true)
	}
	return sig, err
}

// parseSignature decodes an SSH signature of the host key's algorithm.
func (c *ConnContext) parseSignature(raw []byte) (*ssh.Signature, error) {
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil || sig.Format != c.pub.Type() {
		return nil, errors.New("launcher monitor: bad host signature")
	}
	return &sig, nil
}

// SignHelloReply returns the hello reply's nonce, drawn by the launcher, and
// the reply's signature in SSH wire form for client, the raw client hello,
// and the reply's agentKey and handle.
func (c *ConnContext) SignHelloReply(client, agentKey, handle []byte) (nonce, sig []byte, err error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ended {
		return nil, nil, Refusal(CodeContextEnded)
	}
	reply, err := c.m.call(MonitorRequest{HelloReply: &HelloReplySign{Context: c.id, Client: client, AgentKey: agentKey, Handle: handle}},
		func(r MonitorReply) bool {
			return len(r.Nonce) == prelude.NonceLen && len(r.Signature) > 0 && r.Context == 0 && r.Admitted == "" && r.Issued == 0
		})
	if err != nil {
		return nil, nil, err
	}
	if _, err := c.parseSignature(reply.Signature); err != nil {
		return nil, nil, err
	}
	return reply.Nonce, reply.Signature, nil
}

// Admit asks the launcher to admit the connection with finish, the client's
// finish signature, and serial, the certificate serial the edge named. It
// returns the admission's name, which every helper start of the connection
// carries (Request.Context); a refusal is CodeAdmissionRefused.
func (c *ConnContext) Admit(finish []byte, serial uint64) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ended {
		return "", Refusal(CodeContextEnded)
	}
	reply, err := c.m.call(MonitorRequest{Admit: &AdmitRequest{Context: c.id, Finish: finish, Serial: serial}},
		func(r MonitorReply) bool {
			return validContextName(r.Admitted) && r.Signature == nil && r.Nonce == nil && r.Context == 0 && r.Issued == 0
		})
	return reply.Admitted, err
}

// Logon asks the launcher to log the admitted login on with password
// (Windows) and hold the token for the connection's helper starts. A wrong
// password or a refused account is CodeAccountRefused; the caller may try
// again. The caller zeroes password.
func (c *ConnContext) Logon(password []byte) error {
	if len(password) == 0 || len(password) > MaxPassword {
		return Refusal(CodeBadRequest)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ended {
		return Refusal(CodeContextEnded)
	}
	_, err := c.m.callWith(MonitorRequest{Logon: &LogonRequest{Context: c.id}}, password, func(r MonitorReply) bool { return r.empty() })
	return err
}

// SignResumeReply returns a resume reply's signature in SSH wire form for
// client, the raw client resume, and the reply's agentKey.
func (c *ConnContext) SignResumeReply(client, agentKey []byte) ([]byte, error) {
	if !c.hostSigned.Load() {
		return nil, errNoSession
	}
	return c.preludeSignature(MonitorRequest{ResumeReply: &ResumeReplySign{Context: c.id, Client: client, AgentKey: agentKey}})
}

func (c *ConnContext) preludeSignature(req MonitorRequest) ([]byte, error) {
	raw, err := c.signature(req)
	if err != nil {
		return nil, err
	}
	if _, err := c.parseSignature(raw); err != nil {
		return nil, err
	}
	return raw, nil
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

// A Monitor is the device service's holder of its device credentials.
var _ identity.DeviceHolder = (*Monitor)(nil)

// storeError maps refusal r, read as err, to the identity error a store
// refusal stands for, wrapping err; any other refusal returns err.
func storeError(err error, r *Refused) error {
	if r.Code == CodeStoreRefused {
		if coded, ok := errcode.Lookup(errcode.Code(r.Error)); ok {
			return coded.With(err, "")
		}
		return err
	}
	for _, m := range storeRefusals {
		if m.code == r.Code {
			return fmt.Errorf("%w: %w", m.err, err)
		}
	}
	return err
}

// material sends a store operation and returns the material it answers.
func (m *Monitor) material(req MonitorRequest) (*identity.DeviceMaterial, bool, error) {
	reply, err := m.call(req, func(r MonitorReply) bool {
		return r.Material != nil && r.Context == 0 && r.Signature == nil && r.Issued == 0
	})
	return reply.Material, reply.Added, err
}

// Material returns ref's public material.
func (m *Monitor) Material(ref identity.Ref) (*identity.DeviceMaterial, error) {
	mat, _, err := m.material(MonitorRequest{Material: &MaterialRequest{Device: ref.String()}})
	return mat, err
}

// RenewPending asks the launcher to renew ref from its pending credential
// with serial, which the edge refused.
func (m *Monitor) RenewPending(ref identity.Ref, serial string) error {
	_, err := m.call(MonitorRequest{RenewPending: &RenewPendingRequest{Device: ref.String(), Serial: serial}}, MonitorReply.empty)
	return err
}

// RefreshKeys asks the launcher to fetch ref's key set now and returns the
// fetch to wait for, the zero FetchID for none.
func (m *Monitor) RefreshKeys(ref identity.Ref) (identity.FetchID, error) {
	reply, err := m.call(MonitorRequest{RefreshKeys: &RefreshKeysRequest{Device: ref.String()}}, func(r MonitorReply) bool {
		return r.Context == 0 && r.Signature == nil && r.Issued == 0 && r.Material == nil && r.Watched == nil &&
			(r.Fetch == nil || r.Fetch.Number != 0)
	})
	if err != nil || reply.Fetch == nil {
		return identity.FetchID{}, err
	}
	return *reply.Fetch, nil
}

// Watch sends a watch of devices and returns the devices whose material
// changed, empty when the launcher's watchTimeout passed with no change. Each
// answered device must be one the watch named.
func (m *Monitor) Watch(devices []WatchedDevice) ([]WatchedMaterial, error) {
	named := make(map[string]bool, len(devices))
	for _, d := range devices {
		named[d.Device] = true
	}
	reply, err := m.call(MonitorRequest{Watch: &WatchRequest{Devices: devices}}, func(r MonitorReply) bool {
		if r.Context != 0 || r.Signature != nil || r.Issued != 0 || r.Material != nil {
			return false
		}
		for _, w := range r.Watched {
			if !named[w.Device] || w.Material == nil || len(w.Version) != sha256.Size {
				return false
			}
		}
		return true
	})
	return reply.Watched, err
}

// Promote asks the launcher to make ref's pending credential serial current.
func (m *Monitor) Promote(ref identity.Ref, serial string) (*identity.DeviceMaterial, error) {
	mat, _, err := m.material(MonitorRequest{Promote: &PromoteRequest{Device: ref.String(), Serial: serial}})
	return mat, err
}

// Hint asks the launcher to put each held key among kids under an edge hint.
// It reports whether one was held, with ref's material.
func (m *Monitor) Hint(ref identity.Ref, kids []string) (bool, *identity.DeviceMaterial, error) {
	mat, added, err := m.material(MonitorRequest{Hint: &HintRequest{Device: ref.String(), Kids: kids}})
	return added, mat, err
}

// SignRecordingRequest returns leaf's key's request proof of r, issued at the
// launcher's current second; r.Key is set from leaf.
func (m *Monitor) SignRecordingRequest(leaf *x509.Certificate, r RecordingRequestSign) (recording.RequestProof, error) {
	r.Key = SPKIHash(leaf)
	reply, err := m.call(MonitorRequest{RecordingRequest: &r}, func(r MonitorReply) bool {
		return len(r.Signature) > 0 && r.Issued > 0 && r.Context == 0
	})
	if err != nil {
		return recording.RequestProof{}, err
	}
	return recording.RequestProof{Signature: reply.Signature, IssuedUnix: reply.Issued}, nil
}
