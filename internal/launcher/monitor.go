package launcher

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/netdeadline"
	"github.com/localport/agent/internal/prelude"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/sessioncert"
)

// LogonToken is the token of a Windows password logon, held by the launcher
// for one admission until its context ends.
type LogonToken interface {
	// Duplicate returns a new inheritable primary token handle for one helper
	// start; the caller closes it once the helper started.
	Duplicate() (uintptr, error)
	Close() error
}

// LogonFunc logs login on with password (Windows LogonUser) and returns its
// token. A logon the OS refuses for the account or password is
// Refusal(CodeAccountRefused). The caller zeroes password.
type LogonFunc func(login string, password []byte) (LogonToken, error)

// KeyHolder gives the monitor's signing service the device's keys. Every
// key is a P-256 ECDSA key.
type KeyHolder interface {
	// Key returns the held credential, a current one or, while a renewal
	// awaits promotion, a pending one, whose certificate's SPKIHash is spki
	// (32 bytes), or Refusal(CodeKeyUnknown) when none is held.
	Key(spki []byte) (HeldKey, error)
	// CAKeys returns the session CA keys of ref's held key set, which a
	// connection's certificate must be signed by to be admitted.
	CAKeys(ref identity.Ref) ([]ed25519.PublicKey, error)
}

// HeldKey is one held credential: its key, its certificate, the identity
// name and team of its metadata, and the stored credential it belongs to.
type HeldKey struct {
	Signer crypto.Signer
	Leaf   *x509.Certificate
	Name   string
	Team   string
	Ref    identity.Ref
}

// SPKIHash is the SHA-256 of leaf's SubjectPublicKeyInfo, the name of its key
// in monitor requests.
func SPKIHash(leaf *x509.Certificate) []byte {
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return sum[:]
}

// monitorClock is the monitor's time source; tests replace it.
type monitorClock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) AfterFunc(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }

// tls13ClientContext starts the content a TLS 1.3 client CertificateVerify
// signs (RFC 8446 section 4.4.3); the transcript hash follows it.
var tls13ClientContext = append(bytes.Repeat([]byte{' '}, 64), "TLS 1.3, client CertificateVerify\x00"...)

// maxReason bounds a recording reason.
const maxReason = 256

// monitorService is the launcher's signing service and the state its monitor
// connections share: the connection and context counts.
type monitorService struct {
	keys KeyHolder
	// store runs the store operations; nil refuses them.
	store *StoreHolder
	clock monitorClock
	log   func(format string, args ...any)
	// requestTimeout bounds reading a logon's password; zero is the default.
	requestTimeout time.Duration
	// logon serves logon requests; nil refuses them CodeUnsupportedKind.
	logon LogonFunc

	mu sync.Mutex
	// live holds the open monitor connections; closed is set by shutdown,
	// after which none enters. drained, made by shutdown while connections
	// remain, is closed when the last one leaves.
	live     map[io.Closer]struct{}
	closed   bool
	drained  chan struct{}
	contexts int
	// admitted holds every admitted open context by the name its admit
	// answered with; a helper start names one (Request.Context).
	admitted map[string]*admission
}

// admission is an admitted context's certificate admission, the device whose
// key admitted it (an identity.Ref string, as Request.Device names it) and,
// after a logon, its token. All change only under monitorService.mu.
type admission struct {
	adm    *sessioncert.Admission
	device string
	token  LogonToken
}

func newMonitorService(keys KeyHolder, log func(format string, args ...any)) *monitorService {
	return &monitorService{keys: keys, clock: realClock{}, log: log}
}

// serverMonitor is a Server's monitor service: over holder, signing with
// its keys and running its store operations, or over keys alone; nil when
// neither is set. requestTimeout is the Server's.
func serverMonitor(keys KeyHolder, holder *StoreHolder, requestTimeout time.Duration, log func(format string, args ...any)) *monitorService {
	var s *monitorService
	switch {
	case holder != nil:
		s = newMonitorService(holder, log)
		s.store = holder
	case keys != nil:
		s = newMonitorService(keys, log)
	default:
		return nil
	}
	s.requestTimeout = requestTimeout
	return s
}

// stop shuts the service down and closes the store's holder, which stops
// every device lifecycle.
func (s *monitorService) stop() {
	s.shutdown()
	if s.store != nil {
		s.store.Close()
	}
}

// enter takes a monitor connection slot for conn. It refuses past
// maxMonitors (ok false) and after shutdown (ok and open false).
func (s *monitorService) enter(conn io.Closer) (ok, open bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, false
	}
	if len(s.live) >= maxMonitors {
		return false, true
	}
	if s.live == nil {
		s.live = make(map[io.Closer]struct{}, maxMonitors)
	}
	s.live[conn] = struct{}{}
	return true, true
}

// leave frees conn's slot.
func (s *monitorService) leave(conn io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.live, conn)
	if len(s.live) == 0 && s.drained != nil {
		close(s.drained)
		s.drained = nil
	}
}

func (s *monitorService) openMonitors() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.live)
}

// shutdown turns away new monitor connections, closes the open ones and
// waits until each has returned from serve, so a request in flight finishes,
// for at most shutdownGrace: a key holder call that does not return is
// logged and left behind.
func (s *monitorService) shutdown() {
	s.mu.Lock()
	s.closed = true
	for conn := range s.live {
		// serve sees the close as the end of the connection.
		_ = conn.Close()
	}
	n := len(s.live)
	if n == 0 {
		s.mu.Unlock()
		return
	}
	s.drained = make(chan struct{})
	drained := s.drained
	s.mu.Unlock()
	expired := make(chan struct{})
	stop := s.clock.AfterFunc(shutdownGrace, func() { close(expired) })
	defer stop()
	select {
	case <-drained:
	case <-expired:
		s.log("launcher monitor: %d of %d connections still in a request after %v; not waiting", s.openMonitors(), n, shutdownGrace)
	}
}

// takeContext takes a launcher-wide context slot; false past maxContexts.
func (s *monitorService) takeContext() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.contexts >= maxContexts {
		return false
	}
	s.contexts++
	return true
}

// releaseContext frees cc's launcher-wide context slot, drops its admission,
// so no helper starts on it after its end, and closes its logon token.
func (s *monitorService) releaseContext(cc *connContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.contexts--
	if cc.admitted == "" {
		return
	}
	if a := s.admitted[cc.admitted]; a != nil && a.token != nil {
		if err := a.token.Close(); err != nil {
			s.log("launcher monitor: close a logon token: %v", err)
		}
	}
	delete(s.admitted, cc.admitted)
}

// admit records adm for device under a new unguessable name it returns.
func (s *monitorService) admit(adm *sessioncert.Admission, device string) string {
	var name [16]byte
	_, _ = rand.Read(name[:]) // crypto/rand.Read never returns an error
	ref := hex.EncodeToString(name[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.admitted == nil {
		s.admitted = make(map[string]*admission)
	}
	s.admitted[ref] = &admission{adm: adm, device: device}
	return ref
}

// admittedLogin is the login of the admission named ref; ok is false when
// none has that name.
func (s *monitorService) admittedLogin(ref string) (login string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.admitted[ref]
	if !ok {
		return "", false
	}
	return a.adm.Login, true
}

// holdToken gives the admission named ref its logon token. It reports false,
// leaving token to the caller, when no admission has that name.
func (s *monitorService) holdToken(ref string, token LogonToken) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.admitted[ref]
	if ok {
		a.token = token
	}
	return ok
}

// checkStart refuses a helper start its named admission does not allow:
// CodeContextUnknown when s is nil or no open context has that name (its end
// was recorded first, or another root admitted it), CodeNotAdmitted when it
// names another device than the one whose key admitted the connection, or a
// login, kind or file access outside the admitted certificate's. For an
// admission with a logon token it returns a duplicate the caller owns, made
// under the lock releaseContext closes the token under, so a start racing the
// end gets a valid copy or a refusal.
func (s *monitorService) checkStart(req Request) (token uintptr, err error) {
	if s == nil {
		return 0, Refusal(CodeContextUnknown)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.admitted[req.Context]
	switch {
	case !ok:
		return 0, Refusal(CodeContextUnknown)
	case req.Device != a.device, !admitsStart(a.adm, req):
		return 0, Refusal(CodeNotAdmitted)
	case a.token == nil:
		return 0, nil
	}
	if token, err = a.token.Duplicate(); err != nil {
		return 0, fmt.Errorf("duplicate the logon token: %w", err)
	}
	return token, nil
}

// admitsStart reports whether adm allows req: the certificate's login, a
// helper kind its kind serves (terminal: a terminal; files: sftp; ssh: a
// terminal, a command, sftp, and the forward server when it allows a
// forward), and for sftp no file access beyond the certificate's.
func admitsStart(adm *sessioncert.Admission, req Request) bool {
	if req.Login != adm.Login {
		return false
	}
	switch req.Kind {
	case KindTerminal:
		return adm.Kind == "terminal" || adm.Kind == "ssh"
	case KindExec:
		return adm.Kind == "ssh"
	case KindSFTP:
		return (adm.Kind == "ssh" || adm.Kind == "files") &&
			adm.Files.Covers(sessioncert.FilesAccess{Download: req.FilesDownload, Upload: req.FilesUpload})
	case KindForward:
		return adm.Kind == "ssh" && (adm.ForwardLocal || adm.ForwardRemote)
	}
	return false
}

// monitorStream is a monitor connection's transport.
type monitorStream interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// serve answers the requests on conn, in order, until the agent closes it, a
// request ends it or ctx ends. Every context of the connection ends with it.
func (s *monitorService) serve(ctx context.Context, conn monitorStream) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c := &monitorConn{svc: s, ctx: ctx, conn: conn, contexts: make(map[uint32]*connContext), expired: make(map[uint32]struct{})}
	defer c.close()
	for {
		req, err := readMonitorRequest(conn)
		var refusal *RefusalError
		switch {
		case errors.As(err, &refusal):
			s.log("launcher monitor: request of version other than %d; closing", MonitorVersion)
			// The connection ends either way; a failed write changes nothing.
			_ = s.write(conn, MonitorReply{Refused: &Refused{Code: refusal.Code}})
			return
		case errors.Is(err, errMonitorFatal):
			s.log("%v; closing the connection", err)
			return
		case err != nil:
			return
		}
		var password []byte
		if req.Logon != nil {
			if password, err = readLogonPassword(conn, s.requestTimeout); err != nil {
				s.log("launcher monitor: logon password trailer: %v; closing the connection", err)
				return
			}
		}
		reply, err := c.handle(req, password)
		clear(password)
		if errors.Is(err, errMonitorPeerClosed) {
			return
		}
		if err != nil {
			s.log("%v; closing the connection", err)
			return
		}
		if err := s.write(conn, reply); err != nil {
			s.log("launcher monitor: writing a reply: %v; closing the connection", err)
			return
		}
	}
}

func (s *monitorService) write(conn monitorStream, reply MonitorReply) error {
	if err := netdeadline.Set(conn, conn.SetWriteDeadline, time.Now().Add(replyTimeout)); err != nil {
		return err
	}
	return writeMonitorMessage(conn, reply)
}

// monitorConn is one monitor connection's contexts and watch. mu orders every
// context change: an end (report, idle timeout, close) and a request on the
// same context take it in turn, so a request after the end finds none.
type monitorConn struct {
	svc *monitorService
	// ctx ends with the connection's serve.
	ctx context.Context
	// conn is the connection; a watch reads it for the peer's close.
	conn monitorStream

	mu       sync.Mutex
	contexts map[uint32]*connContext
	// expired holds the ids of contexts the idle timeout ended until the
	// agent's end_context for each. They count toward maxConnContexts.
	expired map[uint32]struct{}
	last    uint32
}

// connContext is one SSH connection's signing and admission state. The
// prelude timer (stopIdle) runs from the open, restarts at the hello reply's
// nonce and stops at admission.
type connContext struct {
	key      []byte
	stopIdle func() bool
	// helloSigned is set by the hello reply, which records the client's
	// certificate and the transcript its finish must sign.
	helloSigned bool
	handle      []byte
	cert        *ssh.Certificate
	transcript  []byte
	// admitTried is set by the first admit: a context takes one.
	admitTried bool
	// admitted names the admission once the finish and certificate verified;
	// empty until then.
	admitted string
	// sessionID is the SSH session id: the first host signature's hash.
	sessionID []byte
	// loggedOn is set by the logon that gave the admission its token.
	loggedOn bool
}

// handle answers one request; password is a logon request's trailer. An
// error ends the connection.
func (c *monitorConn) handle(req MonitorRequest, password []byte) (MonitorReply, error) {
	s := c.svc
	switch {
	case req.Logon != nil:
		return s.answer(nil, c.logon(*req.Logon, password))
	case req.OpenContext != nil:
		return c.openContext(req.OpenContext.Key)
	case req.EndContext != nil:
		return MonitorReply{}, c.endContext(req.EndContext.Context)
	case req.Host != nil:
		return s.answer(c.signHost(*req.Host))
	case req.HelloReply != nil:
		nonce, sig, err := c.signHelloReply(*req.HelloReply)
		reply, err := s.answer(sig, err)
		if reply.Refused == nil {
			reply.Nonce = nonce
		}
		return reply, err
	case req.Admit != nil:
		ref, err := c.admit(*req.Admit)
		reply, err := s.answer(nil, err)
		if reply.Refused == nil {
			reply.Admitted = ref
		}
		return reply, err
	case req.ResumeReply != nil:
		return s.answer(c.signResumeReply(*req.ResumeReply))
	case req.TLS != nil:
		return s.answer(s.signTLS(*req.TLS))
	case req.RecordingOpen != nil:
		return s.answer(s.signRecordingOpen(*req.RecordingOpen))
	case req.RecordingOpenFailed != nil:
		return s.answer(s.signRecordingOpenFailed(*req.RecordingOpenFailed))
	case req.RecordingComplete != nil:
		return s.answer(s.signRecordingComplete(*req.RecordingComplete))
	case req.RecordingRequest != nil:
		sig, issued, err := s.signRecordingRequest(*req.RecordingRequest)
		reply, err := s.answer(sig, err)
		if reply.Refused == nil {
			reply.Issued = issued
		}
		return reply, err
	case req.Watch != nil:
		return c.watch(*req.Watch)
	case req.Material != nil, req.Promote != nil, req.Hint != nil, req.RenewPending != nil, req.RefreshKeys != nil:
		return c.storeOperation(req)
	}
	return MonitorReply{}, errMonitorFatal
}

// watch answers a watch request (StoreHolder.Watch) with this connection as
// its owner; the connection's close ends the watch.
func (c *monitorConn) watch(req WatchRequest) (MonitorReply, error) {
	s := c.svc
	if s.store == nil {
		return MonitorReply{Refused: &Refused{Code: CodeUnsupportedKind}}, nil
	}
	if len(req.Devices) > maxWatchDevices {
		return MonitorReply{Refused: &Refused{Code: CodeBadInput}}, nil
	}
	entries := make([]WatchEntry, 0, len(req.Devices))
	for _, d := range req.Devices {
		ref, err := deviceRef(d.Device)
		if err != nil || len(d.Version) > sha256.Size {
			return MonitorReply{Refused: &Refused{Code: CodeBadInput}}, nil
		}
		entries = append(entries, WatchEntry{Ref: ref, Version: d.Version, Sessions: d.Sessions})
	}
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	stopReading := c.readDuringWatch(cancel)
	changes, err := s.store.Watch(ctx, c, entries)
	if peerErr := stopReading(); peerErr != nil {
		// The connection ends. A byte before the watch's answer is out of
		// sequence; a read error (the agent's close or reset, the launcher's
		// shutdown) is a clean end, as it is between requests.
		if errors.Is(peerErr, errWatchOutOfSequence) {
			return MonitorReply{}, fmt.Errorf("%w: during a watch: %w", errMonitorFatal, peerErr)
		}
		return MonitorReply{}, errMonitorPeerClosed
	}
	if err != nil {
		return s.answer(nil, err)
	}
	watched := make([]WatchedMaterial, 0, len(changes))
	for _, ch := range changes {
		watched = append(watched, WatchedMaterial{Device: ch.Ref.String(), Version: ch.Version, Material: ch.Material})
	}
	return MonitorReply{Watched: watched}, nil
}

// readDuringWatch reads the connection while a watch waits, so the agent's
// close (or launcher shutdown closing the connection) ends the watch at once
// through cancel. stop ends the read and returns nil when the read was only
// interrupted, else the reason the connection ends: the read error, or
// errWatchOutOfSequence for a byte the agent sent before the answer.
func (c *monitorConn) readDuringWatch(cancel context.CancelFunc) (stop func() error) {
	done := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := c.conn.Read(b[:])
		if err == nil {
			err = errWatchOutOfSequence
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			cancel()
		}
		done <- err
	}()
	return func() error {
		// A deadline that cannot be set closes the connection, which ends
		// the read as well; the connection then ends.
		interruptErr := netdeadline.Set(c.conn, c.conn.SetReadDeadline, time.Now())
		err := <-done
		if interruptErr != nil {
			return interruptErr
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return netdeadline.Set(c.conn, c.conn.SetReadDeadline, time.Time{})
		}
		return err
	}
}

// storeOperation runs a store request and answers with the device's public
// material after it, or with the request's own result.
func (c *monitorConn) storeOperation(req MonitorRequest) (MonitorReply, error) {
	s := c.svc
	if s.store == nil {
		return MonitorReply{Refused: &Refused{Code: CodeUnsupportedKind}}, nil
	}
	var m *identity.DeviceMaterial
	var added bool
	var err error
	switch {
	case req.Material != nil:
		var ref identity.Ref
		if ref, err = deviceRef(req.Material.Device); err == nil {
			m, err = s.store.Material(ref)
		}
	case req.RenewPending != nil:
		r := req.RenewPending
		var ref identity.Ref
		if ref, err = deviceRef(r.Device); err == nil && (r.Serial == "" || len(r.Serial) > maxSerialText) {
			err = Refusal(CodeBadInput)
		}
		if err == nil {
			err = s.store.RenewPending(ref, r.Serial)
		}
		if err == nil {
			return MonitorReply{}, nil
		}
	case req.RefreshKeys != nil:
		var ref identity.Ref
		var fetch identity.FetchID
		if ref, err = deviceRef(req.RefreshKeys.Device); err == nil {
			fetch, err = s.store.RefreshKeys(ref)
		}
		if err == nil && fetch.Number == 0 {
			return MonitorReply{}, nil
		}
		if err == nil {
			return MonitorReply{Fetch: &fetch}, nil
		}
	case req.Promote != nil:
		r := req.Promote
		var ref identity.Ref
		if ref, err = deviceRef(r.Device); err == nil && (r.Serial == "" || len(r.Serial) > maxSerialText) {
			err = Refusal(CodeBadInput)
		}
		if err == nil {
			m, err = s.store.Promote(ref, r.Serial)
		}
	case req.Hint != nil:
		r := req.Hint
		var ref identity.Ref
		if ref, err = deviceRef(r.Device); err == nil && len(r.Kids) > maxHintKids {
			err = Refusal(CodeBadInput)
		}
		if err == nil {
			added, m, err = s.store.Hint(ref, r.Kids)
		}
	}
	if err != nil {
		reply, err := s.answer(nil, err)
		return reply, err
	}
	return MonitorReply{Material: m, Added: added}, nil
}

// deviceRef parses a store operation's device name, refusing CodeBadInput.
func deviceRef(raw string) (identity.Ref, error) {
	if len(raw) > maxRefText {
		return identity.Ref{}, Refusal(CodeBadInput)
	}
	ref, err := identity.ParseDeviceRef(raw)
	if err != nil {
		return identity.Ref{}, Refusal(CodeBadInput)
	}
	return ref, nil
}

// storeRefusals maps the identity errors the agent acts on to their codes.
var storeRefusals = []struct {
	err  error
	code string
}{
	{identity.ErrRenewalInProgress, CodeRenewalBusy},
	{identity.ErrStoreBusy, CodeStoreBusy},
	{identity.ErrNoPending, CodeNoPending},
	{identity.ErrPendingChanged, CodePendingChanged},
	{identity.ErrCredentialReplaced, CodeCredentialReplaced},
}

// storeRefusal is the refusal of a store failure: its code, or
// CodeStoreRefused with its errcode code; ok is false for any other error.
func storeRefusal(err error) (r *Refused, ok bool) {
	for _, m := range storeRefusals {
		if errors.Is(err, m.err) {
			return &Refused{Code: m.code}, true
		}
	}
	if coded, isCoded := errors.AsType[*errcode.Error](err); isCoded {
		return &Refused{Code: CodeStoreRefused, Error: string(coded.Code)}, true
	}
	return nil, false
}

// answer is the reply for a signing result: the signature, a typed refusal,
// CodeInternal for any other failure (logged), or the error of a request that
// ends the connection.
func (s *monitorService) answer(sig []byte, err error) (MonitorReply, error) {
	var refusal *RefusalError
	switch {
	case err == nil:
		return MonitorReply{Signature: sig}, nil
	case errors.Is(err, errMonitorFatal):
		return MonitorReply{}, err
	case errors.As(err, &refusal):
		return MonitorReply{Refused: &Refused{Code: refusal.Code}}, nil
	}
	s.log("launcher monitor: %v", err)
	if r, ok := storeRefusal(err); ok {
		return MonitorReply{Refused: r}, nil
	}
	return MonitorReply{Refused: &Refused{Code: CodeInternal}}, nil
}

// openContext opens a context for key, which must be held.
func (c *monitorConn) openContext(key []byte) (MonitorReply, error) {
	if _, err := c.svc.held(key); err != nil {
		return c.svc.answer(nil, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.contexts)+len(c.expired) >= maxConnContexts || c.last == math.MaxUint32 || !c.svc.takeContext() {
		return MonitorReply{Refused: &Refused{Code: CodeContextLimit}}, nil
	}
	c.last++
	id := c.last
	cc := &connContext{key: bytes.Clone(key)}
	cc.stopIdle = c.svc.clock.AfterFunc(contextIdleTimeout, func() { c.expire(id, cc) })
	c.contexts[id] = cc
	return MonitorReply{Context: id}, nil
}

// expire ends context id when it is still cc and not admitted, and keeps id
// as expired until the agent ends it.
func (c *monitorConn) expire(id uint32, cc *connContext) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.contexts[id] != cc || cc.admitted != "" {
		return
	}
	delete(c.contexts, id)
	c.expired[id] = struct{}{}
	c.svc.releaseContext(cc)
	c.svc.log("launcher monitor: context %d ended: not admitted within %v", id, contextIdleTimeout)
}

// restartPrelude restarts context id's prelude timer, from the hello
// reply's nonce. Call with c.mu held.
func (c *monitorConn) restartPrelude(id uint32, cc *connContext) {
	cc.stopIdle()
	cc.stopIdle = c.svc.clock.AfterFunc(contextIdleTimeout, func() { c.expire(id, cc) })
}

// endContext ends context id at the agent's report or acknowledges its expiry.
func (c *monitorConn) endContext(id uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.expired[id]; ok {
		delete(c.expired, id)
		return nil
	}
	cc, ok := c.contexts[id]
	if !ok {
		return fmt.Errorf("%w: end of context %d, which is not open", errMonitorFatal, id)
	}
	cc.stopIdle()
	delete(c.contexts, id)
	c.svc.releaseContext(cc)
	return nil
}

// close ends every context and the watch of the connection.
func (c *monitorConn) close() {
	if c.svc.store != nil {
		c.svc.store.Unwatch(c)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, cc := range c.contexts {
		cc.stopIdle()
		delete(c.contexts, id)
		c.svc.releaseContext(cc)
	}
	clear(c.expired)
}

// use returns open context id for a request. An expired context is refused
// CodeContextEnded; any other context that is not open is out of sequence.
// Call with c.mu held.
func (c *monitorConn) use(id uint32) (*connContext, error) {
	cc, ok := c.contexts[id]
	if !ok {
		if _, expired := c.expired[id]; expired {
			return nil, Refusal(CodeContextEnded)
		}
		return nil, fmt.Errorf("%w: request on context %d, which is not open", errMonitorFatal, id)
	}
	return cc, nil
}

// hostSigner returns cc's held key as an SSH signer.
func (c *monitorConn) hostSigner(cc *connContext) (ssh.Signer, error) {
	k, err := c.svc.held(cc.key)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromSigner(k.Signer)
}

// signHost signs an exchange hash on its context, once admitted: the prelude
// admits a connection before its SSH handshake starts. The first latches the
// session id; later ones are rekeys, signed while the context is open with no
// count or rate bound, as OpenSSH's privsep monitor signs them.
func (c *monitorConn) signHost(r HostSign) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cc, err := c.use(r.Context)
	if err != nil {
		return nil, err
	}
	if cc.admitted == "" {
		return nil, fmt.Errorf("%w: host signature before admission on context %d", errMonitorFatal, r.Context)
	}
	if len(r.Data) != sha256.Size {
		return nil, Refusal(CodeBadInput)
	}
	signer, err := c.hostSigner(cc)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, r.Data)
	if err != nil {
		return nil, fmt.Errorf("host signature: %w", err)
	}
	if cc.sessionID == nil {
		cc.sessionID = bytes.Clone(r.Data)
	}
	return ssh.Marshal(sig), nil
}

// signHelloReply makes a context's one hello reply: it draws the nonce and
// signs the transcript of the client hello and a StatusOK reply under the
// context's host key, records the certificate and transcript the finish must
// match, and restarts the prelude timer.
func (c *monitorConn) signHelloReply(r HelloReplySign) (nonce, sig []byte, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cc, err := c.use(r.Context)
	if err != nil {
		return nil, nil, err
	}
	if cc.helloSigned {
		return nil, nil, fmt.Errorf("%w: second hello reply on context %d", errMonitorFatal, r.Context)
	}
	hello, _, err := parseClientPrelude(r.Client)
	if err != nil || hello == nil || len(r.AgentKey) != prelude.KeyLen || len(r.Handle) != prelude.HandleLen {
		return nil, nil, Refusal(CodeBadInput)
	}
	cert, err := parseClientCert(hello.Cert)
	if err != nil {
		return nil, nil, err
	}
	signer, err := c.hostSigner(cc)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, prelude.NonceLen)
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error
	reply := prelude.HelloReply{Status: prelude.StatusOK, Nonce: nonce, AgentKey: r.AgentKey, Handle: r.Handle, HostKey: signer.PublicKey().Marshal()}
	th := prelude.FirstTranscript(*hello, reply)
	if sig, err = signPrelude(signer, th); err != nil {
		return nil, nil, err
	}
	cc.helloSigned = true
	cc.handle = bytes.Clone(r.Handle)
	cc.cert, cc.transcript = cert, th
	c.restartPrelude(r.Context, cc)
	return nonce, sig, nil
}

// parseClientCert parses a hello's certificate: a user certificate with one
// principal, else CodeBadInput.
func parseClientCert(raw []byte) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return nil, Refusal(CodeBadInput)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || len(cert.ValidPrincipals) != 1 {
		return nil, Refusal(CodeBadInput)
	}
	return cert, nil
}

// admit admits a context's connection once. The finish must verify with the
// hello certificate's key over the transcript of the reply this context signed
// (so over its nonce), and the certificate must pass sessioncert.Verify
// against the held key set's CA keys, this device's key and the serial at the
// launcher's clock. It returns the admission's name. Any failure is logged and
// refused CodeAdmissionRefused; the context takes no second admit.
func (c *monitorConn) admit(r AdmitRequest) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cc, err := c.use(r.Context)
	if err != nil {
		return "", err
	}
	if !cc.helloSigned || cc.admitTried {
		return "", fmt.Errorf("%w: admit out of sequence on context %d", errMonitorFatal, r.Context)
	}
	cc.admitTried = true
	if len(r.Finish) > maxSignInput {
		return "", Refusal(CodeBadInput)
	}
	k, err := c.svc.held(cc.key)
	if err != nil {
		return "", err
	}
	adm, err := c.verifyAdmission(cc, k, r)
	if err != nil {
		c.svc.log("launcher monitor: context %d not admitted: %v", r.Context, err)
		return "", Refusal(CodeAdmissionRefused)
	}
	cc.stopIdle()
	cc.admitted = c.svc.admit(adm, k.Ref.String())
	return cc.admitted, nil
}

// logon logs the admitted certificate's login, never one the agent names, on
// with password and holds the token on the admission until the context ends.
// Only an admitted context without a token may log on, else the connection
// ends. A refused logon leaves no token and the agent may retry. c.mu is held
// across the logon; the context has this connection to itself
// (SessionMonitors), so a slow logon delays no other connection.
func (c *monitorConn) logon(r LogonRequest, password []byte) error {
	if c.svc.logon == nil {
		return Refusal(CodeUnsupportedKind)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cc, err := c.use(r.Context)
	if err != nil {
		return err
	}
	if cc.admitted == "" || cc.loggedOn {
		return fmt.Errorf("%w: logon out of sequence on context %d", errMonitorFatal, r.Context)
	}
	login, ok := c.svc.admittedLogin(cc.admitted)
	if !ok {
		return fmt.Errorf("context %d: admission %w", r.Context, errNotHeld)
	}
	token, err := c.svc.logon(login, password)
	if err != nil {
		c.svc.log("launcher monitor: context %d: logon refused: %v", r.Context, err)
		return err
	}
	// releaseContext runs under c.mu, held here, so the admission is still held.
	if !c.svc.holdToken(cc.admitted, token) {
		_ = token.Close()
		return fmt.Errorf("context %d: admission %w", r.Context, errNotHeld)
	}
	cc.loggedOn = true
	return nil
}

// errNotHeld is an admission missing from the service while its context is
// open, which releaseContext's ordering rules out.
var errNotHeld = errors.New("not held")

// verifyAdmission checks r's finish and cc's certificate for held key k.
func (c *monitorConn) verifyAdmission(cc *connContext, k HeldKey, r AdmitRequest) (*sessioncert.Admission, error) {
	var sig ssh.Signature
	if err := ssh.Unmarshal(r.Finish, &sig); err != nil {
		return nil, fmt.Errorf("finish: %w", err)
	}
	if err := cc.cert.Key.Verify(prelude.SigData(prelude.ClientSigContext, cc.transcript), &sig); err != nil {
		return nil, fmt.Errorf("the finish does not verify with the certificate's key: %w", err)
	}
	cas, err := c.svc.keys.CAKeys(k.Ref)
	if err != nil {
		return nil, fmt.Errorf("held CA keys: %w", err)
	}
	// The edge names a device by the prefix of its identity name, as the
	// agent's device spec does.
	_, prefix, _ := strings.Cut(k.Name, ".")
	device := sessioncert.Device{Prefix: prefix, SPKISHA256: sessioncert.SPKIHash(k.Leaf.RawSubjectPublicKeyInfo)}
	return sessioncert.Verify(cc.cert, cc.cert.ValidPrincipals[0], cas, device, r.Serial, c.svc.clock.Now())
}

// signResumeReply signs a StatusOK resume reply on the resumed connection's
// context, which must have a session id and the handle the resume names.
func (c *monitorConn) signResumeReply(r ResumeReplySign) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cc, err := c.use(r.Context)
	if err != nil {
		return nil, err
	}
	if cc.sessionID == nil {
		return nil, fmt.Errorf("%w: resume reply on context %d, which has no session", errMonitorFatal, r.Context)
	}
	_, resume, err := parseClientPrelude(r.Client)
	if err != nil || resume == nil || !bytes.Equal(resume.Handle, cc.handle) || len(r.AgentKey) != prelude.KeyLen {
		return nil, Refusal(CodeBadInput)
	}
	signer, err := c.hostSigner(cc)
	if err != nil {
		return nil, err
	}
	reply := prelude.ResumeReply{Status: prelude.StatusOK, AgentKey: r.AgentKey}
	return signPrelude(signer, prelude.Transcript(resume.NoSig(), reply.NoSig()))
}

// parseClientPrelude decodes a client prelude message of up to prelude.MaxMessage.
func parseClientPrelude(raw []byte) (*prelude.Hello, *prelude.Resume, error) {
	if len(raw) > prelude.MaxMessage {
		return nil, nil, prelude.ErrMalformed
	}
	return prelude.ParseClient(raw)
}

// signPrelude returns the agent's prelude signature over th in SSH wire form.
func signPrelude(signer ssh.Signer, th []byte) ([]byte, error) {
	sig, err := signer.Sign(rand.Reader, prelude.SigData(prelude.AgentSigContext, th))
	if err != nil {
		return nil, fmt.Errorf("prelude signature: %w", err)
	}
	return ssh.Marshal(sig), nil
}

// held returns the held key named by spki. A malformed name is CodeBadInput,
// one not held CodeKeyUnknown.
func (s *monitorService) held(spki []byte) (HeldKey, error) {
	if len(spki) != sha256.Size {
		return HeldKey{}, Refusal(CodeBadInput)
	}
	k, err := s.keys.Key(spki)
	if CodeOf(err) == CodeKeyUnknown {
		return HeldKey{}, err
	}
	if err != nil {
		return HeldKey{}, fmt.Errorf("held keys: %w", err)
	}
	if pub, ok := k.Signer.Public().(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
		return HeldKey{}, errors.New("held key is not a P-256 ECDSA key")
	}
	return k, nil
}

// signDigest signs a SHA-256 digest with k (ASN.1 DER).
func signDigest(k HeldKey, digest []byte) ([]byte, error) {
	sig, err := k.Signer.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return sig, nil
}

// signTLS signs a TLS 1.3 client CertificateVerify content: the 64-space,
// context string and zero byte prefix, then a SHA-256 or SHA-384 transcript
// hash, signed under ecdsa_secp256r1_sha256.
func (s *monitorService) signTLS(r TLSSign) ([]byte, error) {
	th, ok := bytes.CutPrefix(r.Content, tls13ClientContext)
	if !ok || (len(th) != sha256.Size && len(th) != crypto.SHA384.Size()) || crypto.Hash(r.Hash) != crypto.SHA256 {
		return nil, Refusal(CodeBadInput)
	}
	k, err := s.held(r.Key)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(r.Content)
	return signDigest(k, sum[:])
}

func validBlob(b []byte) bool { return len(b) > 0 && len(b) <= maxSignInput }

func validReason(reason string) bool { return len(reason) <= maxReason && utf8.ValidString(reason) }

func (s *monitorService) signRecordingOpen(r RecordingOpenSign) ([]byte, error) {
	if !recording.ValidID(r.ID) || !recording.ValidID(r.SessionID) || !validBlob(r.WrappedDEK) || len(r.KeySHA256) != sha256.Size {
		return nil, Refusal(CodeBadInput)
	}
	k, err := s.held(r.Key)
	if err != nil {
		return nil, err
	}
	return signDigest(k, recording.OpenDigest(r.ID, r.SessionID, r.WrappedDEK, r.KeySHA256))
}

func (s *monitorService) signRecordingOpenFailed(r RecordingOpenFailedSign) ([]byte, error) {
	if !recording.ValidID(r.ID) || !recording.ValidID(r.SessionID) || len(r.KeySHA256) != sha256.Size || !validReason(r.Reason) {
		return nil, Refusal(CodeBadInput)
	}
	k, err := s.held(r.Key)
	if err != nil {
		return nil, err
	}
	return signDigest(k, recording.OpenFailedDigest(r.ID, r.SessionID, r.KeySHA256, r.Reason))
}

func (s *monitorService) signRecordingComplete(r RecordingCompleteSign) ([]byte, error) {
	done, ok := r.recording()
	if !recording.ValidID(r.ID) || !validBlob(r.WrappedDEK) || !ok {
		return nil, Refusal(CodeBadInput)
	}
	k, err := s.held(r.Key)
	if err != nil {
		return nil, err
	}
	return signDigest(k, recording.CompleteDigest(r.ID, r.WrappedDEK, done))
}

// recording returns c as a recording.Completion when it is well formed: a
// final hash of 0 or 32 bytes, a positive end time and a valid reason.
func (c Completion) recording() (recording.Completion, bool) {
	if (len(c.FinalHash) != 0 && len(c.FinalHash) != sha256.Size) || c.EndedAt <= 0 || !validReason(c.Reason) {
		return recording.Completion{}, false
	}
	return recording.Completion{Segments: c.Segments, FinalHash: c.FinalHash, EndedAt: time.Unix(c.EndedAt, 0),
		Incomplete: c.Incomplete, Final: c.Final, Reason: c.Reason}, true
}

// signRecordingRequest signs a recording request document whose payload the
// launcher builds from r's operation and fields, issued now for the key's
// team. It returns the signature and the issued second.
func (s *monitorService) signRecordingRequest(r RecordingRequestSign) ([]byte, int64, error) {
	payload, ok := r.payload()
	if !ok || !recording.ValidID(r.ID) {
		return nil, 0, Refusal(CodeBadInput)
	}
	k, err := s.held(r.Key)
	if err != nil {
		return nil, 0, err
	}
	issued := s.clock.Now().Unix()
	sig, err := signDigest(k, recording.RequestDigest(k.Team, r.ID, issued, payload))
	return sig, issued, err
}

// payload builds the request payload of r's operation from exactly the
// fields it takes; false for an unknown operation, a missing or malformed
// field, or a field the operation does not take.
func (r RecordingRequestSign) payload() ([]byte, bool) {
	proof := validBlob(r.ProofSignature)
	switch r.Op {
	case RecordingOpOpen:
		if !recording.ValidID(r.SessionID) || !validBlob(r.WrappedDEK) || len(r.Certificate) == 0 ||
			len(r.Certificate) > recording.MaxCertificate || !proof ||
			r.Reason != "" || r.Index != 0 || r.Size != 0 || r.SHA256 != nil || r.Completion != nil {
			return nil, false
		}
		return recording.OpenRequest(r.SessionID, r.WrappedDEK, r.Certificate, r.ProofSignature), true
	case RecordingOpFailedOpen:
		if !recording.ValidID(r.SessionID) || !validReason(r.Reason) || !proof ||
			r.WrappedDEK != nil || r.Certificate != nil || r.Index != 0 || r.Size != 0 || r.SHA256 != nil || r.Completion != nil {
			return nil, false
		}
		return recording.FailedOpenRequest(r.SessionID, r.Reason, r.ProofSignature), true
	case RecordingOpSegment:
		if len(r.SHA256) != sha256.Size || r.SessionID != "" || r.WrappedDEK != nil || r.Certificate != nil ||
			r.ProofSignature != nil || r.Reason != "" || r.Completion != nil {
			return nil, false
		}
		return recording.SegmentRequest(r.Index, r.Size, r.SHA256), true
	case RecordingOpComplete:
		if r.Completion == nil || !proof || r.SessionID != "" || r.WrappedDEK != nil || r.Certificate != nil ||
			r.Reason != "" || r.Index != 0 || r.Size != 0 || r.SHA256 != nil {
			return nil, false
		}
		done, ok := r.Completion.recording()
		if !ok {
			return nil, false
		}
		return recording.CompleteRequest(done, r.ProofSignature), true
	}
	return nil, false
}
