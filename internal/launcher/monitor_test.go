package launcher

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/prelude"
	"github.com/localport/agent/internal/recording"
)

// testKeys is an in-memory KeyHolder.
type testKeys struct {
	mu   sync.Mutex
	keys []HeldKey
	next *ecdsa.PrivateKey
	// afterNext, when set, runs at the end of each NextKey.
	afterNext func()
}

func (k *testKeys) Keys() ([]HeldKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]HeldKey(nil), k.keys...), nil
}

func (k *testKeys) NextKey(HeldKey) (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.next = key
	k.mu.Unlock()
	if k.afterNext != nil {
		k.afterNext()
	}
	return key, nil
}

// newHeldKey is a P-256 key with a self-signed certificate.
func newHeldKey(t *testing.T) HeldKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xbeef),
		Subject:      pkix.Name{CommonName: "device"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return HeldKey{Signer: key, Leaf: leaf, Name: "tun12345.gw-01", Team: "01kpq7x2abcd34"}
}

// fakeClock runs AfterFunc callbacks when Advance passes their time.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*clockTimer
}

type clockTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &clockTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// Advance moves the clock by d and runs the callbacks now due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !t.at.After(c.now) {
			t.stopped = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

type monitorHarness struct {
	svc   *monitorService
	keys  *testKeys
	clock *fakeClock
	key   HeldKey
	// signs counts the signatures the held key made.
	signs *atomic.Int64
}

type countingSigner struct {
	crypto.Signer
	n *atomic.Int64
}

func (s countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.n.Add(1)
	return s.Signer.Sign(r, digest, opts)
}

func newMonitorHarness(t *testing.T) *monitorHarness {
	t.Helper()
	key := newHeldKey(t)
	signs := new(atomic.Int64)
	key.Signer = countingSigner{key.Signer, signs}
	keys := &testKeys{keys: []HeldKey{key}}
	clock := newFakeClock()
	return &monitorHarness{svc: &monitorService{keys: keys, clock: clock, log: t.Logf}, keys: keys, clock: clock, key: key, signs: signs}
}

func (h *monitorHarness) openContexts() int {
	h.svc.mu.Lock()
	defer h.svc.mu.Unlock()
	return h.svc.contexts
}

// connect serves one monitor connection over a pipe and returns the agent's
// raw end and a channel closed when the launcher's end returns.
func (h *monitorHarness) connect(t *testing.T) (net.Conn, <-chan struct{}) {
	t.Helper()
	launcherEnd, agentEnd := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The caller owns the connection, as Server.handle does.
		defer launcherEnd.Close()
		h.svc.serve(ctx, launcherEnd)
	}()
	t.Cleanup(func() {
		cancel()
		_ = agentEnd.Close()
		<-done
	})
	return agentEnd, done
}

func (h *monitorHarness) monitor(t *testing.T) *Monitor {
	t.Helper()
	conn, _ := h.connect(t)
	return newMonitor(conn)
}

// openContext opens a context and signs its hello reply.
func (h *monitorHarness) openContext(t *testing.T, m *Monitor) (*ConnContext, []byte) {
	t.Helper()
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	handle := bytes.Repeat([]byte{7}, prelude.HandleLen)
	if _, err := c.SignHelloReply(rawHello(t), agentKey(t), handle); err != nil {
		t.Fatal(err)
	}
	return c, handle
}

func agentKey(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

// rawHello is a hello whose certificate does not parse.
func rawHello(t *testing.T) []byte {
	return ssh.Marshal(prelude.Hello{Version: prelude.Version, ClientKey: agentKey(t), Cert: []byte("cert"), Sig: []byte("sig")})
}

func rawResume(t *testing.T, handle []byte) []byte {
	return ssh.Marshal(prelude.Resume{Version: prelude.Version, Handle: handle, ClientKey: agentKey(t), Position: 9, Cert: []byte("cert"), Sig: []byte("sig")})
}

func wantRefusal(t *testing.T, what string, err error, code string) {
	t.Helper()
	var r *RefusalError
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("%s: %v, want refusal %s", what, err, code)
	}
}

// wantClosed checks that m's connection ended on the last call.
func wantClosed(t *testing.T, what string, err error, m *Monitor) {
	t.Helper()
	if !errors.Is(err, ErrMonitorClosed) {
		t.Fatalf("%s: %v, want the connection ended", what, err)
	}
	if _, err := m.signature(MonitorRequest{KeyFetch: &KeyFetchSign{}}); !errors.Is(err, ErrMonitorClosed) {
		t.Fatalf("%s: a later call returned %v, want ErrMonitorClosed", what, err)
	}
}

func hostKey(t *testing.T, k HeldKey) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.NewPublicKey(k.Signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func verifyWire(t *testing.T, pub ssh.PublicKey, data, raw []byte) {
	t.Helper()
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, &sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

// The signer passes a real TLS 1.3 client handshake: crypto/tls hands it the
// CertificateVerify content and the server verifies the signature.
func TestMonitorTLSSignerPassesATLS13Handshake(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	server := newHeldKey(t)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	srv := tls.Server(a, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{server.Leaf.Raw}, PrivateKey: server.Signer}},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	cli := tls.Client(b, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{{Certificate: [][]byte{h.key.Leaf.Raw}, PrivateKey: m.TLSSigner(h.key.Leaf)}},
	})
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if peer := srv.ConnectionState().PeerCertificates; len(peer) != 1 || !peer[0].Equal(h.key.Leaf) {
		t.Fatal("server did not get the device certificate")
	}
}

// tlsContent is a TLS 1.3 client CertificateVerify content over th (RFC 8446
// section 4.4.3), built apart from the code under test.
func tlsContent(th []byte) []byte {
	return append(append(bytes.Repeat([]byte{' '}, 64), "TLS 1.3, client CertificateVerify\x00"...), th...)
}

func TestMonitorTLSFraming(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	key := SPKIHash(h.key.Leaf)
	th := bytes.Repeat([]byte{1}, 32)
	wrongContext := tlsContent(th)
	copy(wrongContext[64:], "TLS 1.3, server")
	noSeparator := tlsContent(th)
	noSeparator[64+len("TLS 1.3, client CertificateVerify")] = 'x'
	for _, tc := range []struct {
		name    string
		content []byte
		hash    crypto.Hash
	}{
		{"server context", wrongContext, crypto.SHA256},
		{"no separator", noSeparator, crypto.SHA256},
		{"short prefix", bytes.Repeat([]byte{' '}, 63), crypto.SHA256},
		{"hash of 31 bytes", tlsContent(th[:31]), crypto.SHA256},
		{"hash of 33 bytes", tlsContent(append(th, 1)), crypto.SHA256},
		{"hash of 64 bytes", tlsContent(bytes.Repeat([]byte{1}, 64)), crypto.SHA256},
		{"digest only", th, crypto.SHA256},
		{"SHA-384 signature", tlsContent(th), crypto.SHA384},
	} {
		_, err := m.signature(MonitorRequest{TLS: &TLSSign{Key: key, Content: tc.content, Hash: uint(tc.hash)}})
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	for _, n := range []int{32, 48} {
		content := tlsContent(bytes.Repeat([]byte{2}, n))
		sig, err := m.TLSSigner(h.key.Leaf).(crypto.MessageSigner).SignMessage(rand.Reader, content, crypto.SHA256)
		if err != nil {
			t.Fatalf("%d-byte transcript hash: %v", n, err)
		}
		sum := sha256.Sum256(content)
		if !ecdsa.VerifyASN1(h.key.Leaf.PublicKey.(*ecdsa.PublicKey), sum[:], sig) {
			t.Fatalf("%d-byte transcript hash: signature does not verify", n)
		}
	}
	if _, err := m.TLSSigner(h.key.Leaf).Sign(rand.Reader, th, crypto.SHA256); !errors.Is(err, errDigestSigning) {
		t.Fatalf("Sign over a digest = %v, want errDigestSigning", err)
	}
	other := newHeldKey(t)
	_, err := m.TLSSigner(other.Leaf).(crypto.MessageSigner).SignMessage(rand.Reader, tlsContent(th), crypto.SHA256)
	wantRefusal(t, "a key not held", err, CodeKeyUnknown)
}

// The host signer passes a real x/crypto handshake and a rekey ten seconds
// later.
func TestMonitorHostSignerPassesAnSSHHandshakeAndRekey(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, _ := h.openContext(t, m)
	// Both ends write their version line first, so the pair needs buffering.
	a, b := tcpPair(t)
	cfg := &ssh.ServerConfig{NoClientAuth: true, Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}}}
	cfg.AddHostKey(c.HostSigner())
	type result struct {
		conn *ssh.ServerConn
		reqs <-chan *ssh.Request
		err  error
	}
	srvc := make(chan result, 1)
	go func() {
		conn, chans, reqs, err := ssh.NewServerConn(a, cfg)
		if err == nil {
			go func() {
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "")
				}
			}()
		}
		srvc <- result{conn, reqs, err}
	}()
	cliCfg := &ssh.ClientConfig{
		HostKeyCallback: ssh.FixedHostKey(hostKey(t, h.key)),
		// Above the handshake's traffic, so the first rekey waits for the
		// requests below.
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}, RekeyThreshold: 16 << 10},
	}
	cli, _, cliReqs, err := ssh.NewClientConn(b, "device", cliCfg)
	if err != nil {
		t.Fatalf("client handshake: %v; server: %v", err, (<-srvc).err)
	}
	defer cli.Close()
	go ssh.DiscardRequests(cliReqs)
	srv := <-srvc
	if srv.err != nil {
		t.Fatalf("server handshake: %v", srv.err)
	}
	defer srv.conn.Close()
	go func() {
		for r := range srv.reqs {
			_ = r.Reply(true, nil)
		}
	}()
	// The hello reply and the first key exchange.
	if n := h.signs.Load(); n != 2 {
		t.Fatalf("%d signatures after the handshake, want 2", n)
	}
	// Each threshold crossed starts a key exchange at once, with no clock
	// advance; a refused host signature would end the connection.
	for range 8 {
		if ok, _, err := cli.SendRequest("ping", true, make([]byte, 8<<10)); err != nil || !ok {
			t.Fatalf("request after the rekey: %v %v; server: %v", ok, err, srv.conn.Wait())
		}
	}
	if n := h.signs.Load(); n < 4 {
		t.Fatalf("%d signatures after the rekeys, want at least 4 (two back-to-back rekeys)", n)
	}
}

// tcpPair is a connected loopback TCP pair, closed at cleanup.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := ln.Accept()
		accepted <- conn
	}()
	b, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a := <-accepted
	if a == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

func TestMonitorHostSignatureRekeysAndLength(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, _ := h.openContext(t, m)
	signer := c.HostSigner()
	// The first is the session id; the rest are back-to-back rekeys.
	for i := range byte(4) {
		data := bytes.Repeat([]byte{i + 1}, 32)
		sig, err := signer.Sign(rand.Reader, data)
		if err != nil {
			t.Fatalf("host signature %d: %v", i, err)
		}
		if err := hostKey(t, h.key).Verify(data, sig); err != nil {
			t.Fatalf("host signature %d: %v", i, err)
		}
	}
	for _, n := range []int{0, 31, 33, 64} {
		_, err := m.signature(MonitorRequest{Host: &HostSign{Context: c.id, Data: make([]byte, n)}})
		wantRefusal(t, "host data of other length", err, CodeBadInput)
	}
}

func TestMonitorHostSignatureBeforeTheHelloEndsTheConnection(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.HostSigner().Sign(rand.Reader, make([]byte, 32))
	wantClosed(t, "host signature before the hello", err, m)
}

func TestMonitorHelloReply(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	hello := rawHello(t)
	key, handle := agentKey(t), bytes.Repeat([]byte{5}, prelude.HandleLen)
	for _, tc := range []struct {
		name                string
		client, key, handle []byte
	}{
		{"client message that does not decode", []byte{160, 1}, key, handle},
		{"empty client message", nil, key, handle},
		{"resume as the client message", rawResume(t, handle), key, handle},
		{"well-formed hello over the prelude limit", ssh.Marshal(prelude.Hello{Version: prelude.Version, ClientKey: agentKey(t), Cert: make([]byte, prelude.MaxMessage)}), key, handle},
		{"agent key of 31 bytes", hello, key[:31], handle},
		{"handle of 15 bytes", hello, key, handle[:15]},
	} {
		_, err := c.SignHelloReply(tc.client, tc.key, tc.handle)
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	raw, err := c.SignHelloReply(hello, key, handle)
	if err != nil {
		t.Fatal(err)
	}
	pub := hostKey(t, h.key)
	parsed, _, _ := prelude.ParseClient(hello)
	reply := prelude.HelloReply{Status: prelude.StatusOK, AgentKey: key, Handle: handle, HostKey: pub.Marshal()}
	verifyWire(t, pub, prelude.SigData(prelude.AgentSigContext, prelude.Transcript(parsed.NoSig(), reply.NoSig())), raw)
	_, err = c.SignHelloReply(hello, key, handle)
	wantClosed(t, "second hello reply", err, m)
}

func TestMonitorResumeReply(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, handle := h.openContext(t, m)
	resume := rawResume(t, handle)
	key := agentKey(t)
	_, err := c.SignResumeReply(resume, key, 9)
	wantClosed(t, "resume reply before the session", err, m)

	m = h.monitor(t)
	c, handle = h.openContext(t, m)
	if _, err := c.HostSigner().Sign(rand.Reader, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	resume = rawResume(t, handle)
	for _, tc := range []struct {
		name        string
		client, key []byte
	}{
		{"hello as the client message", rawHello(t), key},
		{"resume of another handle", rawResume(t, bytes.Repeat([]byte{9}, prelude.HandleLen)), key},
		{"client message that does not decode", []byte{162}, key},
		{"agent key of 33 bytes", resume, append(key, 0)},
	} {
		_, err := c.SignResumeReply(tc.client, tc.key, 9)
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	raw, err := c.SignResumeReply(resume, key, 9)
	if err != nil {
		t.Fatal(err)
	}
	parsed := mustResume(t, resume)
	reply := prelude.ResumeReply{Status: prelude.StatusOK, AgentKey: key, Position: 9}
	verifyWire(t, hostKey(t, h.key), prelude.SigData(prelude.AgentSigContext, prelude.Transcript(parsed.NoSig(), reply.NoSig())), raw)
}

func mustResume(t *testing.T, raw []byte) *prelude.Resume {
	t.Helper()
	_, r, err := prelude.ParseClient(raw)
	if err != nil || r == nil {
		t.Fatal("not a resume")
	}
	return r
}

func verifyDigest(t *testing.T, what string, k HeldKey, digest, sig []byte) {
	t.Helper()
	if !ecdsa.VerifyASN1(k.Leaf.PublicKey.(*ecdsa.PublicKey), digest, sig) {
		t.Fatalf("%s: signature does not verify", what)
	}
}

func TestMonitorKeyFetchAndRenewal(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	serial := h.key.Leaf.SerialNumber.Text(16)
	_, err := m.SignKeyFetch(h.key.Leaf, make([]byte, 31))
	wantRefusal(t, "nonce of 31 bytes", err, CodeBadInput)
	nonce := bytes.Repeat([]byte{3}, 32)
	sig, err := m.SignKeyFetch(h.key.Leaf, nonce)
	if err != nil {
		t.Fatal(err)
	}
	verifyDigest(t, "key fetch", h.key, identity.DeviceKeysDigest(nonce, serial), sig)

	_, err = m.SignRenewal(h.key.Leaf, []byte("csr"))
	wantRefusal(t, "renewal proof before a renewal", err, CodeBadInput)
	csrDER, err := m.BeginRenewal(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	if !h.keys.next.PublicKey.Equal(csr.PublicKey) || csr.Subject.CommonName != h.key.Name {
		t.Fatal("the request is not over the next key for the identity")
	}
	_, err = m.SignRenewal(h.key.Leaf, append(bytes.Clone(csrDER), 0))
	wantRefusal(t, "proof over another request", err, CodeBadInput)
	sig, err = m.SignRenewal(h.key.Leaf, csrDER)
	if err != nil {
		t.Fatal(err)
	}
	verifyDigest(t, "renewal", h.key, identity.RenewalDigest(csrDER, h.clock.Now().Unix()/60, serial), sig)
	_, err = m.BeginRenewal(newHeldKey(t).Leaf)
	wantRefusal(t, "renewal of a key not held", err, CodeKeyUnknown)
}

// Two renewals begun at once on two monitor connections: the outstanding
// request must be over the key the holder kept, whichever finished last.
func TestMonitorConcurrentRenewalsNameTheKeptKey(t *testing.T) {
	h := newMonitorHarness(t)
	a, b := h.monitor(t), h.monitor(t)
	bDone := make(chan error, 1)
	var calls atomic.Int32
	h.keys.afterNext = func() {
		if calls.Add(1) != 1 {
			return
		}
		// Inside the first renewal's NextKey, begin the second. Unserialized,
		// it finishes here and the first then overwrites its request; serialized,
		// it waits for the first and the wait times out.
		go func() {
			_, err := b.BeginRenewal(h.key.Leaf)
			bDone <- err
		}()
		select {
		case err := <-bDone:
			bDone <- err
		case <-time.After(200 * time.Millisecond):
		}
	}
	if _, err := a.BeginRenewal(h.key.Leaf); err != nil {
		t.Fatal(err)
	}
	if err := <-bDone; err != nil {
		t.Fatal(err)
	}
	h.svc.mu.Lock()
	out := h.svc.renewal
	h.svc.mu.Unlock()
	csr, err := x509.ParseCertificateRequest(out.csr)
	if err != nil {
		t.Fatal(err)
	}
	h.keys.mu.Lock()
	kept := h.keys.next
	h.keys.mu.Unlock()
	if !kept.PublicKey.Equal(csr.PublicKey) {
		t.Fatal("the outstanding renewal request is over a key the holder dropped")
	}
}

const (
	testRecordingID = "0193b2f4-8c1d-7a3e-9b2f-4c5d6e7f8a9b"
	testSessionID   = "0193b2f4-8c1d-7a3e-9b2f-4c5d6e7f8a9c"
)

func TestMonitorRecordingSignatures(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	dek, keySum := []byte("wrapped-dek"), bytes.Repeat([]byte{4}, 32)

	sig, err := m.SignRecordingOpen(h.key.Leaf, RecordingOpenSign{ID: testRecordingID, SessionID: testSessionID, WrappedDEK: dek, KeySHA256: keySum})
	if err != nil {
		t.Fatal(err)
	}
	verifyDigest(t, "open", h.key, recording.OpenDigest(testRecordingID, testSessionID, dek, keySum), sig)
	sig, err = m.SignRecordingOpenFailed(h.key.Leaf, RecordingOpenFailedSign{ID: testRecordingID, SessionID: testSessionID, KeySHA256: keySum, Reason: "spool_full"})
	if err != nil {
		t.Fatal(err)
	}
	verifyDigest(t, "failed open", h.key, recording.OpenFailedDigest(testRecordingID, testSessionID, keySum, "spool_full"), sig)
	done := Completion{Segments: 2, FinalHash: keySum, EndedAt: 1_800_000_100, Incomplete: true, Final: true, Reason: "agent_restart"}
	sig, err = m.SignRecordingComplete(h.key.Leaf, RecordingCompleteSign{ID: testRecordingID, WrappedDEK: dek, Completion: done})
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := done.recording()
	verifyDigest(t, "complete", h.key, recording.CompleteDigest(testRecordingID, dek, rc), sig)

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"open with an id that is not a UUID", func() error {
			_, err := m.SignRecordingOpen(h.key.Leaf, RecordingOpenSign{ID: "x", SessionID: testSessionID, WrappedDEK: dek, KeySHA256: keySum})
			return err
		}},
		{"open with a key hash of 31 bytes", func() error {
			_, err := m.SignRecordingOpen(h.key.Leaf, RecordingOpenSign{ID: testRecordingID, SessionID: testSessionID, WrappedDEK: dek, KeySHA256: keySum[:31]})
			return err
		}},
		{"open without a DEK", func() error {
			_, err := m.SignRecordingOpen(h.key.Leaf, RecordingOpenSign{ID: testRecordingID, SessionID: testSessionID, KeySHA256: keySum})
			return err
		}},
		{"failed open with a session id that is not a UUID", func() error {
			_, err := m.SignRecordingOpenFailed(h.key.Leaf, RecordingOpenFailedSign{ID: testRecordingID, SessionID: "s", KeySHA256: keySum})
			return err
		}},
		{"failed open with an oversized reason", func() error {
			_, err := m.SignRecordingOpenFailed(h.key.Leaf, RecordingOpenFailedSign{ID: testRecordingID, SessionID: testSessionID, KeySHA256: keySum, Reason: string(make([]byte, maxReason+1))})
			return err
		}},
		{"complete with a final hash of 31 bytes", func() error {
			bad := done
			bad.FinalHash = keySum[:31]
			_, err := m.SignRecordingComplete(h.key.Leaf, RecordingCompleteSign{ID: testRecordingID, WrappedDEK: dek, Completion: bad})
			return err
		}},
		{"complete without an end time", func() error {
			bad := done
			bad.EndedAt = 0
			_, err := m.SignRecordingComplete(h.key.Leaf, RecordingCompleteSign{ID: testRecordingID, WrappedDEK: dek, Completion: bad})
			return err
		}},
	} {
		wantRefusal(t, tc.name, tc.call(), CodeBadInput)
	}
}

func TestMonitorRecordingRequests(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	dek, sum, proof := []byte("wrapped-dek"), bytes.Repeat([]byte{4}, 32), []byte("proof")
	done := Completion{Segments: 1, FinalHash: sum, EndedAt: 1_800_000_100, Reason: ""}
	rc, _ := done.recording()
	issued := h.clock.Now().Unix()
	for _, tc := range []struct {
		name    string
		req     RecordingRequestSign
		payload []byte
	}{
		{"open", RecordingRequestSign{Op: RecordingOpOpen, SessionID: testSessionID, WrappedDEK: dek, Certificate: []byte("cert"), ProofSignature: proof},
			recording.OpenRequest(testSessionID, dek, []byte("cert"), proof)},
		{"failed open", RecordingRequestSign{Op: RecordingOpFailedOpen, SessionID: testSessionID, Reason: "spool_full", ProofSignature: proof},
			recording.FailedOpenRequest(testSessionID, "spool_full", proof)},
		{"segment", RecordingRequestSign{Op: RecordingOpSegment, Index: 3, Size: 100, SHA256: sum},
			recording.SegmentRequest(3, 100, sum)},
		{"complete", RecordingRequestSign{Op: RecordingOpComplete, Completion: &done, ProofSignature: proof},
			recording.CompleteRequest(rc, proof)},
	} {
		tc.req.ID = testRecordingID
		got, err := m.SignRecordingRequest(h.key.Leaf, tc.req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got.IssuedUnix != issued {
			t.Fatalf("%s: issued %d, want the launcher's %d", tc.name, got.IssuedUnix, issued)
		}
		verifyDigest(t, tc.name, h.key, recording.RequestDigest(h.key.Team, testRecordingID, issued, tc.payload), got.Signature)
	}
	for _, tc := range []struct {
		name string
		req  RecordingRequestSign
	}{
		{"unknown operation", RecordingRequestSign{Op: "delete", SHA256: sum}},
		{"segment with a proof signature", RecordingRequestSign{Op: RecordingOpSegment, SHA256: sum, ProofSignature: proof}},
		{"segment with a hash of 31 bytes", RecordingRequestSign{Op: RecordingOpSegment, SHA256: sum[:31]}},
		{"open without a proof signature", RecordingRequestSign{Op: RecordingOpOpen, SessionID: testSessionID, WrappedDEK: dek, Certificate: []byte("cert")}},
		{"open with a reason", RecordingRequestSign{Op: RecordingOpOpen, SessionID: testSessionID, WrappedDEK: dek, Certificate: []byte("cert"), ProofSignature: proof, Reason: "x"}},
		{"open with an oversized certificate", RecordingRequestSign{Op: RecordingOpOpen, SessionID: testSessionID, WrappedDEK: dek, Certificate: make([]byte, recording.MaxCertificate+1), ProofSignature: proof}},
		{"failed open with a DEK", RecordingRequestSign{Op: RecordingOpFailedOpen, SessionID: testSessionID, WrappedDEK: dek, ProofSignature: proof}},
		{"complete without its fields", RecordingRequestSign{Op: RecordingOpComplete, ProofSignature: proof}},
		{"complete with a segment index", RecordingRequestSign{Op: RecordingOpComplete, Completion: &done, ProofSignature: proof, Index: 1}},
	} {
		tc.req.ID = testRecordingID
		_, err := m.SignRecordingRequest(h.key.Leaf, tc.req)
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	_, err := m.SignRecordingRequest(h.key.Leaf, RecordingRequestSign{ID: "not-a-uuid", Op: RecordingOpSegment, SHA256: sum})
	wantRefusal(t, "request for an id that is not a UUID", err, CodeBadInput)
}

// writeRaw writes one length-prefixed body on the agent's raw end.
func writeRaw(t *testing.T, conn net.Conn, body []byte) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(binary.BigEndian.AppendUint32(nil, uint32(len(body)))); err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		_, _ = conn.Write(body)
	}
}

// wantEnded checks that the launcher closed its end without another reply.
func wantEnded(t *testing.T, what string, conn net.Conn, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the connection is still served", what)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("%s: read %d, %v after the end", what, n, err)
	}
}

func TestMonitorEndsTheConnection(t *testing.T) {
	h := newMonitorHarness(t)
	key := SPKIHash(h.key.Leaf)
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"unknown purpose", []byte(`{"v":1,"sign_anything":{"data":"AA=="}}`)},
		{"no operation", []byte(`{"v":1}`)},
		{"two operations", mustJSON(t, MonitorRequest{V: MonitorVersion, KeyFetch: &KeyFetchSign{Key: key, Nonce: make([]byte, 32)}, RenewalBegin: &RenewalBegin{Key: key}})},
		{"trailing data", append(mustJSON(t, MonitorRequest{V: MonitorVersion, RenewalBegin: &RenewalBegin{Key: key}}), '{')},
		{"end of a context never opened", mustJSON(t, MonitorRequest{V: MonitorVersion, EndContext: &EndContext{Context: 1}})},
		{"host signature on a context never opened", mustJSON(t, MonitorRequest{V: MonitorVersion, Host: &HostSign{Context: 4, Data: make([]byte, 32)}})},
	} {
		conn, done := h.connect(t)
		writeRaw(t, conn, tc.body)
		wantEnded(t, tc.name, conn, done)
	}

	conn, done := h.connect(t)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(binary.BigEndian.AppendUint32(nil, MaxMonitorMessage+1))
	wantEnded(t, "oversized message", conn, done)

	conn, done = h.connect(t)
	writeRaw(t, conn, []byte(`{"v":2,"renewal_begin":{"key":"AA=="}}`))
	reply, err := readMonitorReply(conn)
	if err != nil || reply.Refused == nil || reply.Refused.Code != CodeVersionMismatch {
		t.Fatalf("version mismatch reply = %+v, %v", reply, err)
	}
	wantEnded(t, "version mismatch", conn, done)
}

func mustJSON(t *testing.T, v MonitorRequest) []byte {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The client reports a version mismatch as ErrLauncherVersion.
func TestMonitorClientVersionMismatch(t *testing.T) {
	launcherEnd, agentEnd := net.Pipe()
	defer launcherEnd.Close()
	m := newMonitor(agentEnd)
	go func() {
		if _, err := readBodyLimit(launcherEnd, MaxMonitorMessage); err == nil {
			_ = writeMonitorMessage(launcherEnd, MonitorReply{Refused: &Refused{Code: CodeVersionMismatch}})
		}
	}()
	_, err := m.SignKeyFetch(newHeldKey(t).Leaf, make([]byte, 32))
	if !errors.Is(err, ErrLauncherVersion) {
		t.Fatalf("version mismatch = %v, want ErrLauncherVersion", err)
	}
	if _, err := m.SignKeyFetch(newHeldKey(t).Leaf, make([]byte, 32)); !errors.Is(err, ErrMonitorClosed) {
		t.Fatalf("call after the mismatch = %v, want ErrMonitorClosed", err)
	}
}

func TestMonitorContextIdleTimeout(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	used, _ := h.openContext(t, m)
	idle, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(contextIdleTimeout - time.Second)
	if n := h.openContexts(); n != 2 {
		t.Fatalf("%d contexts open before the timeout, want 2", n)
	}
	h.clock.Advance(time.Second)
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open after the timeout, want 1", n)
	}
	if _, err := used.HostSigner().Sign(rand.Reader, make([]byte, 32)); err != nil {
		t.Fatalf("host signature on the used context: %v", err)
	}
	// The expiry is a refusal: the connection and its other contexts stay.
	_, err = idle.HostSigner().Sign(rand.Reader, make([]byte, 32))
	wantRefusal(t, "request on an expired context", err, CodeContextEnded)
	if _, err := used.HostSigner().Sign(rand.Reader, make([]byte, 32)); err != nil {
		t.Fatalf("rekey after the refusal: %v", err)
	}
	if err := idle.End(); err != nil {
		t.Fatalf("end of the expired context: %v", err)
	}
	// After its end the id is gone: a request on it is out of sequence.
	_, err = idle.HostSigner().Sign(rand.Reader, make([]byte, 32))
	wantClosed(t, "request on an ended context", err, m)
}

// An expired context holds its connection slot until the agent ends it.
func TestMonitorExpiredContextsCountTowardTheConnectionCap(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	var opened []*ConnContext
	for range maxConnContexts {
		c, err := m.OpenContext(h.key.Leaf)
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, c)
	}
	h.clock.Advance(contextIdleTimeout)
	if n := h.openContexts(); n != 0 {
		t.Fatalf("%d contexts open after the timeout, want 0", n)
	}
	_, err := m.OpenContext(h.key.Leaf)
	wantRefusal(t, "context while every slot holds an expired context", err, CodeContextLimit)
	if err := opened[0].End(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.OpenContext(h.key.Leaf); err != nil {
		t.Fatalf("context after the agent ended an expired one: %v", err)
	}
}

// An idle timer that fired but lost the lock to the context's first
// signature request leaves the context open.
func TestMonitorIdleTimerLosingTheRaceKeepsTheContext(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	h.clock.mu.Lock()
	before := len(h.clock.timers)
	h.clock.mu.Unlock()
	c, _ := h.openContext(t, m)
	h.clock.mu.Lock()
	fired := h.clock.timers[before].f
	h.clock.mu.Unlock()
	// The timer's callback runs after the request took and released the lock.
	fired()
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open after the late timer, want 1", n)
	}
	if _, err := c.HostSigner().Sign(rand.Reader, make([]byte, 32)); err != nil {
		t.Fatalf("host signature after the late timer: %v", err)
	}
}

func TestMonitorContextCaps(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	var opened []*ConnContext
	for range maxConnContexts {
		c, err := m.OpenContext(h.key.Leaf)
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, c)
	}
	_, err := m.OpenContext(h.key.Leaf)
	wantRefusal(t, "context past the connection cap", err, CodeContextLimit)
	if err := opened[0].End(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.OpenContext(h.key.Leaf); err != nil {
		t.Fatalf("context after an end: %v", err)
	}
	for range maxContexts/maxConnContexts - 1 {
		other := h.monitor(t)
		for range maxConnContexts {
			if _, err := other.OpenContext(h.key.Leaf); err != nil {
				t.Fatal(err)
			}
		}
	}
	last := h.monitor(t)
	_, err = last.OpenContext(h.key.Leaf)
	wantRefusal(t, "context past the launcher cap", err, CodeContextLimit)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the closed connection's contexts to end", func() bool {
		return h.openContexts() == maxContexts-maxConnContexts
	})
	if _, err := last.OpenContext(h.key.Leaf); err != nil {
		t.Fatalf("context after a connection closed: %v", err)
	}
	_, err = last.OpenContext(newHeldKey(t).Leaf)
	wantRefusal(t, "context for a key not held", err, CodeKeyUnknown)
}

// testConn is a distinct io.Closer per allocation.
type testConn struct{ _ byte }

func (*testConn) Close() error { return nil }

func TestMonitorConnectionCap(t *testing.T) {
	s := newMonitorService(&testKeys{}, t.Logf)
	conns := make([]*testConn, maxMonitors)
	for i := range conns {
		conns[i] = &testConn{}
		if ok, _ := s.enter(conns[i]); !ok {
			t.Fatal("a monitor under the cap was refused")
		}
	}
	if ok, open := s.enter(&testConn{}); ok || !open {
		t.Fatalf("a monitor past the cap: ok %v open %v, want a limit refusal", ok, open)
	}
	s.leave(conns[0])
	if ok, _ := s.enter(&testConn{}); !ok {
		t.Fatal("a monitor after a leave was refused")
	}
}

// blockingKeys blocks the first Key call until release closes.
type blockingKeys struct {
	*testKeys
	once             sync.Once
	entered, release chan struct{}
}

func (k *blockingKeys) Keys() ([]HeldKey, error) {
	k.once.Do(func() {
		close(k.entered)
		<-k.release
	})
	return k.testKeys.Keys()
}

func TestMonitorShutdownWaitsForTheRequestInFlight(t *testing.T) {
	key := newHeldKey(t)
	keys := &blockingKeys{testKeys: &testKeys{keys: []HeldKey{key}}, entered: make(chan struct{}), release: make(chan struct{})}
	s := newMonitorService(keys, t.Logf)
	launcherEnd, agentEnd := net.Pipe()
	t.Cleanup(func() { _ = launcherEnd.Close(); _ = agentEnd.Close() })
	if ok, _ := s.enter(launcherEnd); !ok {
		t.Fatal("monitor refused")
	}
	go func() {
		defer s.leave(launcherEnd)
		s.serve(context.Background(), launcherEnd)
	}()
	m := newMonitor(agentEnd)
	go func() { _, _ = m.SignKeyFetch(key.Leaf, make([]byte, 32)) }()
	<-keys.entered
	shut := make(chan struct{})
	go func() {
		s.shutdown()
		close(shut)
	}()
	select {
	case <-shut:
		t.Fatal("shutdown returned while a request was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(keys.release)
	<-shut
	if s.openMonitors() != 0 {
		t.Fatal("a monitor is open after shutdown")
	}
	if ok, open := s.enter(&testConn{}); ok || open {
		t.Fatalf("a monitor after shutdown: ok %v open %v, want refused as closed", ok, open)
	}
}

// A key holder call that never returns delays shutdown by shutdownGrace only.
func TestMonitorShutdownWaitIsBounded(t *testing.T) {
	key := newHeldKey(t)
	keys := &blockingKeys{testKeys: &testKeys{keys: []HeldKey{key}}, entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(keys.release) })
	clock := newFakeClock()
	s := &monitorService{keys: keys, clock: clock, log: t.Logf}
	launcherEnd, agentEnd := net.Pipe()
	t.Cleanup(func() { _ = launcherEnd.Close(); _ = agentEnd.Close() })
	if ok, _ := s.enter(launcherEnd); !ok {
		t.Fatal("monitor refused")
	}
	go func() {
		defer s.leave(launcherEnd)
		s.serve(context.Background(), launcherEnd)
	}()
	m := newMonitor(agentEnd)
	go func() { _, _ = m.SignKeyFetch(key.Leaf, make([]byte, 32)) }()
	<-keys.entered
	shut := make(chan struct{})
	go func() {
		s.shutdown()
		close(shut)
	}()
	waitFor(t, "shutdown to arm its grace timer", func() bool {
		clock.mu.Lock()
		defer clock.mu.Unlock()
		return len(clock.timers) > 0
	})
	clock.Advance(shutdownGrace - time.Second)
	select {
	case <-shut:
		t.Fatal("shutdown returned before its grace ended")
	case <-time.After(50 * time.Millisecond):
	}
	clock.Advance(time.Second)
	select {
	case <-shut:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown still waiting after its grace ended")
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
