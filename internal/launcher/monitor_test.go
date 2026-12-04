package launcher

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/prelude"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/sessioncert"
)

// testKeys is an in-memory KeyHolder; every key set has the CA keys cas.
type testKeys struct {
	mu   sync.Mutex
	keys []HeldKey
	cas  []ed25519.PublicKey
}

func (k *testKeys) CAKeys(identity.Ref) ([]ed25519.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.cas, nil
}

func (k *testKeys) Key(spki []byte) (HeldKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, held := range k.keys {
		if held.Leaf != nil && bytes.Equal(SPKIHash(held.Leaf), spki) {
			return held, nil
		}
	}
	return HeldKey{}, Refusal(CodeKeyUnknown)
}

// tlsRequest is a well-formed TLS 1.3 CertificateVerify signing request
// for leaf's key.
func tlsRequest(leaf *x509.Certificate) MonitorRequest {
	content := append(bytes.Clone(tls13ClientContext), make([]byte, sha256.Size)...)
	return MonitorRequest{TLS: &TLSSign{Key: SPKIHash(leaf), Content: content, Hash: uint(crypto.SHA256)}}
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
	return HeldKey{Signer: key, Leaf: leaf, Name: "tun12345.gw-01", Team: "01kpq7x2abcd34",
		Ref: identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}}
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
	// ca signs the session certificates mint makes; keys holds its public key.
	ca ssh.Signer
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
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	keys := &testKeys{keys: []HeldKey{key}, cas: []ed25519.PublicKey{caPub}}
	clock := newFakeClock()
	return &monitorHarness{svc: &monitorService{keys: keys, clock: clock, log: t.Logf}, keys: keys, clock: clock, key: key, ca: ca, signs: signs}
}

// testSerial is the serial of the certificates mint makes, which the edge
// names in an admit.
const testSerial = 0x51

// testClient is a connection's client: its key and its session certificate.
type testClient struct {
	signer ssh.Signer
	cert   *ssh.Certificate
}

// mint makes an ssh certificate for login alice on h's device, valid at the
// harness clock and signed by h's CA, after edit (when not nil) changed it.
func (h *monitorHarness) mint(t *testing.T, edit func(*ssh.Certificate)) testClient {
	t.Helper()
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, _ := strings.Cut(h.key.Name, ".")
	dev, err := json.Marshal(map[string]string{"tunnel": "tun12345", "prefix": prefix, "spki_sha256": sessioncert.SPKIHash(h.key.Leaf.RawSubjectPublicKeyInfo)})
	if err != nil {
		t.Fatal(err)
	}
	now := h.clock.Now()
	cert := &ssh.Certificate{
		Key: client.PublicKey(), Serial: testSerial, CertType: ssh.UserCert, KeyId: "mint-1",
		ValidPrincipals: []string{"alice"}, ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Hour).Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: map[string]string{sessioncert.OptionDevice: string(dev), sessioncert.OptionIdle: "1800", sessioncert.OptionFiles: "download"},
			Extensions:      map[string]string{sessioncert.ExtKind: "ssh", sessioncert.ExtSubject: `{"subject":"user:alice"}`, sessioncert.ExtForwardLocal: ""},
		},
	}
	if edit != nil {
		edit(cert)
	}
	if err := cert.SignCert(rand.Reader, h.ca); err != nil {
		t.Fatal(err)
	}
	return testClient{signer: client, cert: cert}
}

// hello is the raw client hello of cl.
func (cl testClient) hello(t *testing.T) []byte {
	return ssh.Marshal(prelude.Hello{Version: prelude.Version, ClientKey: agentKey(t), Cert: cl.cert.Marshal()})
}

// finish is cl's finish signature, in SSH wire form, over the transcript of
// raw hello and the StatusOK reply of nonce, agentKey and handle under host.
func (cl testClient) finish(t *testing.T, raw []byte, host ssh.PublicKey, nonce, agentKey, handle []byte) []byte {
	t.Helper()
	var hello prelude.Hello
	if err := ssh.Unmarshal(raw, &hello); err != nil {
		t.Fatal(err)
	}
	reply := prelude.HelloReply{Status: prelude.StatusOK, Nonce: nonce, AgentKey: agentKey, Handle: handle, HostKey: host.Marshal()}
	sig, err := cl.signer.Sign(rand.Reader, prelude.SigData(prelude.ClientSigContext, prelude.FirstTranscript(hello, reply)))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(sig)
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

// openContext opens a context, signs its hello reply for a minted client and
// admits it; it returns the context, its handle and its admission's name.
func (h *monitorHarness) openContext(t *testing.T, m *Monitor) (*ConnContext, []byte) {
	t.Helper()
	c, handle, _ := h.admitted(t, m, h.mint(t, nil))
	return c, handle
}

// admitted opens a context for cl, signs its hello reply and admits it.
func (h *monitorHarness) admitted(t *testing.T, m *Monitor, cl testClient) (c *ConnContext, handle []byte, name string) {
	t.Helper()
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	handle = bytes.Repeat([]byte{7}, prelude.HandleLen)
	hello, key := cl.hello(t), agentKey(t)
	nonce, _, err := c.SignHelloReply(hello, key, handle)
	if err != nil {
		t.Fatal(err)
	}
	name, err = c.Admit(cl.finish(t, hello, hostKey(t, h.key), nonce, key, handle), testSerial)
	if err != nil {
		t.Fatal(err)
	}
	return c, handle, name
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
	return ssh.Marshal(prelude.Hello{Version: prelude.Version, ClientKey: agentKey(t), Cert: []byte("cert")})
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
	if _, err := m.signature(MonitorRequest{TLS: &TLSSign{}}); !errors.Is(err, ErrMonitorClosed) {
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
	hello := h.mint(t, nil).hello(t)
	twoPrincipals := h.mint(t, func(c *ssh.Certificate) { c.ValidPrincipals = []string{"alice", "bob"} }).hello(t)
	key, handle := agentKey(t), bytes.Repeat([]byte{5}, prelude.HandleLen)
	for _, tc := range []struct {
		name                string
		client, key, handle []byte
	}{
		{"client message that does not decode", []byte{160, 1}, key, handle},
		{"empty client message", nil, key, handle},
		{"resume as the client message", rawResume(t, handle), key, handle},
		{"well-formed hello over the prelude limit", ssh.Marshal(prelude.Hello{Version: prelude.Version, ClientKey: agentKey(t), Cert: make([]byte, prelude.MaxMessage)}), key, handle},
		{"certificate that does not parse", rawHello(t), key, handle},
		{"certificate of two principals", twoPrincipals, key, handle},
		{"agent key of 31 bytes", hello, key[:31], handle},
		{"handle of 15 bytes", hello, key, handle[:15]},
	} {
		_, _, err := c.SignHelloReply(tc.client, tc.key, tc.handle)
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	nonce, raw, err := c.SignHelloReply(hello, key, handle)
	if err != nil {
		t.Fatal(err)
	}
	if len(nonce) != prelude.NonceLen || bytes.Equal(nonce, make([]byte, prelude.NonceLen)) {
		t.Fatalf("nonce %x, want %d random bytes", nonce, prelude.NonceLen)
	}
	pub := hostKey(t, h.key)
	var parsed prelude.Hello
	if err := ssh.Unmarshal(hello, &parsed); err != nil {
		t.Fatal(err)
	}
	reply := prelude.HelloReply{Status: prelude.StatusOK, Nonce: nonce, AgentKey: key, Handle: handle, HostKey: pub.Marshal()}
	verifyWire(t, pub, prelude.SigData(prelude.AgentSigContext, prelude.FirstTranscript(parsed, reply)), raw)
	_, _, err = c.SignHelloReply(hello, key, handle)
	wantClosed(t, "second hello reply", err, m)
}

// A host signature needs an admission: after the hello reply and before
// the admit, it ends the connection.
func TestMonitorHostSignatureBeforeAdmissionEndsTheConnection(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.SignHelloReply(h.mint(t, nil).hello(t), agentKey(t), bytes.Repeat([]byte{5}, prelude.HandleLen)); err != nil {
		t.Fatal(err)
	}
	_, err = c.HostSigner().Sign(rand.Reader, make([]byte, 32))
	wantClosed(t, "host signature before admission", err, m)
}

func TestMonitorAdmitBeforeTheHelloEndsTheConnection(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Admit([]byte("finish"), testSerial)
	wantClosed(t, "admit before the hello reply", err, m)
}

// Each check of an admit refuses it with CodeAdmissionRefused; a refused
// context takes no second admit and signs no host signature.
func TestMonitorAdmitRefusals(t *testing.T) {
	h := newMonitorHarness(t)
	_, otherCAKey, _ := ed25519.GenerateKey(rand.Reader)
	otherCA, err := ssh.NewSignerFromKey(otherCAKey)
	if err != nil {
		t.Fatal(err)
	}
	handle := bytes.Repeat([]byte{5}, prelude.HandleLen)
	for _, tc := range []struct {
		name string
		// edit changes the certificate before it is signed; resign signs it
		// again afterwards with another CA.
		edit   func(*ssh.Certificate)
		resign bool
		// finish makes the finish from the client, the raw hello and the
		// reply's nonce and agent key.
		finish func(cl testClient, hello, nonce, key []byte) []byte
		serial uint64
	}{
		{name: "finish by another key", finish: func(_ testClient, hello, nonce, key []byte) []byte {
			return h.mint(t, nil).finish(t, hello, hostKey(t, h.key), nonce, key, handle)
		}},
		{name: "finish over another nonce", finish: func(cl testClient, hello, _, key []byte) []byte {
			return cl.finish(t, hello, hostKey(t, h.key), make([]byte, prelude.NonceLen), key, handle)
		}},
		{name: "finish that does not decode", finish: func(testClient, []byte, []byte, []byte) []byte { return []byte{1, 2} }},
		{name: "certificate of another CA", resign: true},
		{name: "certificate for another device", edit: func(c *ssh.Certificate) {
			c.CriticalOptions[sessioncert.OptionDevice] = `{"tunnel":"tun12345","prefix":"gw-02","spki_sha256":"x"}`
		}},
		{name: "serial the edge did not name", serial: testSerial + 1},
		{name: "certificate expired at the launcher's clock", edit: func(c *ssh.Certificate) {
			c.ValidBefore = uint64(h.clock.Now().Add(-time.Hour).Unix())
			c.ValidAfter = c.ValidBefore - 60
		}},
	} {
		m := h.monitor(t)
		cl := h.mint(t, tc.edit)
		if tc.resign {
			if err := cl.cert.SignCert(rand.Reader, otherCA); err != nil {
				t.Fatal(err)
			}
		}
		c, err := m.OpenContext(h.key.Leaf)
		if err != nil {
			t.Fatal(err)
		}
		hello, key := cl.hello(t), agentKey(t)
		nonce, _, err := c.SignHelloReply(hello, key, handle)
		if err != nil {
			t.Fatalf("%s: hello reply: %v", tc.name, err)
		}
		finish := cl.finish(t, hello, hostKey(t, h.key), nonce, key, handle)
		if tc.finish != nil {
			finish = tc.finish(cl, hello, nonce, key)
		}
		serial := uint64(testSerial)
		if tc.serial != 0 {
			serial = tc.serial
		}
		_, err = c.Admit(finish, serial)
		wantRefusal(t, tc.name, err, CodeAdmissionRefused)
		_, err = c.HostSigner().Sign(rand.Reader, make([]byte, 32))
		wantClosed(t, tc.name+": host signature after the refusal", err, m)
	}
	m := h.monitor(t)
	c, _, _ := h.admitted(t, m, h.mint(t, nil))
	_, err = c.Admit([]byte("finish"), testSerial)
	wantClosed(t, "second admit", err, m)

	// A finish that admitted one context is refused on another: the second
	// context's reply carries a fresh nonce the replayed finish did not sign.
	cl := h.mint(t, nil)
	hello, key := cl.hello(t), agentKey(t)
	first, err := h.monitor(t).OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _, err := first.SignHelloReply(hello, key, handle)
	if err != nil {
		t.Fatal(err)
	}
	finish := cl.finish(t, hello, hostKey(t, h.key), nonce, key, handle)
	if _, err := first.Admit(finish, testSerial); err != nil {
		t.Fatalf("first admit: %v", err)
	}
	replayed, err := h.monitor(t).OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := replayed.SignHelloReply(hello, key, handle); err != nil {
		t.Fatal(err)
	}
	_, err = replayed.Admit(finish, testSerial)
	wantRefusal(t, "replayed finish", err, CodeAdmissionRefused)
}

// The prelude timer restarts at the hello reply and stops at admission.
func TestMonitorPreludeTimer(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	cl := h.mint(t, nil)
	c, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(contextIdleTimeout - time.Second)
	hello, key, handle := cl.hello(t), agentKey(t), bytes.Repeat([]byte{5}, prelude.HandleLen)
	nonce, _, err := c.SignHelloReply(hello, key, handle)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(contextIdleTimeout - time.Second)
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open before the restarted timeout, want 1", n)
	}
	if _, err := c.Admit(cl.finish(t, hello, hostKey(t, h.key), nonce, key, handle), testSerial); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(10 * contextIdleTimeout)
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open after admission and a long wait, want 1", n)
	}

	c, err = h.monitor(t).OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.SignHelloReply(h.mint(t, nil).hello(t), key, handle); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(contextIdleTimeout)
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open after an unadmitted context's timeout, want 1", n)
	}
	_, err = c.Admit([]byte("finish"), testSerial)
	wantRefusal(t, "admit on an expired context", err, CodeContextEnded)

	// A context that never gets a hello reply ends at the timeout from its open.
	c, err = h.monitor(t).OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(contextIdleTimeout - time.Second)
	if n := h.openContexts(); n != 2 {
		t.Fatalf("%d contexts open before the open's timeout, want 2", n)
	}
	h.clock.Advance(time.Second)
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open after the open's timeout, want 1", n)
	}
	_, _, err = c.SignHelloReply(h.mint(t, nil).hello(t), key, handle)
	wantRefusal(t, "hello reply on an expired context", err, CodeContextEnded)
}

// A helper start must name an open admission whose certificate allows it;
// the admission ends with its context.
func TestMonitorCheckStart(t *testing.T) {
	h := newMonitorHarness(t)
	dev := h.key.Ref.String()
	m := h.monitor(t)
	c, _, name := h.admitted(t, m, h.mint(t, nil))
	_, _, files := h.admitted(t, h.monitor(t), h.mint(t, func(c *ssh.Certificate) { c.Extensions[sessioncert.ExtKind] = "files" }))
	for _, tc := range []struct {
		name string
		req  Request
		code string
	}{
		{"terminal", Request{Kind: KindTerminal, Device: dev, Login: "alice", Context: name}, ""},
		{"command", Request{Kind: KindExec, Device: dev, Login: "alice", Context: name}, ""},
		{"sftp within the files access", Request{Kind: KindSFTP, Device: dev, Login: "alice", Context: name, FilesDownload: true}, ""},
		{"forward server", Request{Kind: KindForward, Device: dev, Login: "alice", Context: name}, ""},
		{"files connection's sftp", Request{Kind: KindSFTP, Device: dev, Login: "alice", Context: files, FilesDownload: true}, ""},
		{"another device", Request{Kind: KindSFTP, Device: "01kpq7x2abcd34/device/tun12345.gw-02", Login: "alice", Context: name, FilesDownload: true}, CodeNotAdmitted},
		{"another login", Request{Kind: KindTerminal, Device: dev, Login: "bob", Context: name}, CodeNotAdmitted},
		{"sftp upload beyond the files access", Request{Kind: KindSFTP, Device: dev, Login: "alice", Context: name, FilesUpload: true}, CodeNotAdmitted},
		{"files connection's terminal", Request{Kind: KindTerminal, Device: dev, Login: "alice", Context: files}, CodeNotAdmitted},
		{"unknown name", Request{Kind: KindTerminal, Device: dev, Login: "alice", Context: strings.Repeat("0", 32)}, CodeContextUnknown},
	} {
		err := startErr(t, h.svc, tc.req)
		if tc.code == "" {
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			continue
		}
		wantRefusal(t, tc.name, err, tc.code)
	}
	noForward := h.mint(t, func(c *ssh.Certificate) { delete(c.Extensions, sessioncert.ExtForwardLocal) })
	_, _, plain := h.admitted(t, h.monitor(t), noForward)
	wantRefusal(t, "forward server without a forwarding extension", startErr(t, h.svc, Request{Kind: KindForward, Device: dev, Login: "alice", Context: plain}), CodeNotAdmitted)
	if err := c.End(); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "start after the context's end", startErr(t, h.svc, Request{Kind: KindTerminal, Device: dev, Login: "alice", Context: name}), CodeContextUnknown)
	wantRefusal(t, "start on a launcher with no monitor", startErr(t, nil, Request{Kind: KindTerminal, Device: dev, Login: "alice", Context: files}), CodeContextUnknown)
}

// startErr is s.checkStart's error for req; a start on an admission without
// a logon must carry no token.
func startErr(t *testing.T, s *monitorService, req Request) error {
	t.Helper()
	token, err := s.checkStart(req)
	if token != 0 {
		t.Fatalf("start for %s got token %d without a logon", req.Kind, token)
	}
	return err
}

func TestMonitorResumeReply(t *testing.T) {
	h := newMonitorHarness(t)
	conn, done := h.connect(t)
	m := newMonitor(conn)
	c, handle := h.openContext(t, m)
	resume := rawResume(t, handle)
	key := agentKey(t)
	// The client refuses it before sending; the launcher ends a connection
	// that sends one anyway.
	if _, err := c.SignResumeReply(resume, key); !errors.Is(err, errNoSession) {
		t.Fatalf("resume reply before the session: %v, want errNoSession", err)
	}
	writeRaw(t, conn, mustJSON(t, MonitorRequest{V: MonitorVersion, ResumeReply: &ResumeReplySign{Context: c.id, Client: resume, AgentKey: key}}))
	wantEnded(t, "resume reply before the session, sent raw", conn, done)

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
		_, err := c.SignResumeReply(tc.client, tc.key)
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	raw, err := c.SignResumeReply(resume, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed := mustResume(t, resume)
	reply := prelude.ResumeReply{Status: prelude.StatusOK, AgentKey: key}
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
		{"unknown purpose", []byte(`{"v":2,"sign_anything":{"data":"AA=="}}`)},
		// The holder renews and fetches key sets itself: the agent can ask for
		// no renewal or key fetch proof and relays no answer.
		{"key fetch proof", []byte(`{"v":2,"key_fetch":{"key":"AA==","nonce":"AA=="}}`)},
		{"renewal begin", []byte(`{"v":2,"renewal_begin":{"key":"AA=="}}`)},
		{"renewal proof", []byte(`{"v":2,"renewal_proof":{"key":"AA==","csr":"AA=="}}`)},
		{"store renewal", []byte(`{"v":2,"store_renewal":{"device":"t/device/a.b","answer":"AA=="}}`)},
		{"store key set", []byte(`{"v":2,"store_key_set":{"device":"t/device/a.b","nonce":"AA==","answer":"AA=="}}`)},
		{"no operation", []byte(`{"v":2}`)},
		{"two operations", mustJSON(t, MonitorRequest{V: MonitorVersion, TLS: tlsRequest(h.key.Leaf).TLS, OpenContext: &OpenContext{Key: key}})},
		{"trailing data", append(mustJSON(t, MonitorRequest{V: MonitorVersion, OpenContext: &OpenContext{Key: key}}), '{')},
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
	// Version 1, before the fetch-numbered refresh_keys reply.
	writeRaw(t, conn, []byte(`{"v":1,"open_context":{"key":"AA=="}}`))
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
	_, err := m.signature(tlsRequest(newHeldKey(t).Leaf))
	if !errors.Is(err, ErrLauncherVersion) {
		t.Fatalf("version mismatch = %v, want ErrLauncherVersion", err)
	}
	if _, err := m.signature(tlsRequest(newHeldKey(t).Leaf)); !errors.Is(err, ErrMonitorClosed) {
		t.Fatalf("call after the mismatch = %v, want ErrMonitorClosed", err)
	}
}

func TestMonitorContextIdleTimeout(t *testing.T) {
	h := newMonitorHarness(t)
	conn, done := h.connect(t)
	m := newMonitor(conn)
	used, _ := h.openContext(t, h.monitor(t))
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
	// The expiry is a refusal: the connection stays and takes a context
	// after the agent's end report.
	_, err = idle.HostSigner().Sign(rand.Reader, make([]byte, 32))
	wantRefusal(t, "request on an expired context", err, CodeContextEnded)
	if err := idle.End(); err != nil {
		t.Fatalf("end of the expired context: %v", err)
	}
	again, _ := h.openContext(t, m)
	if _, err := again.HostSigner().Sign(rand.Reader, make([]byte, 32)); err != nil {
		t.Fatalf("host signature on the connection's next context: %v", err)
	}
	// After its end the client refuses requests on it, and the launcher ends a
	// connection that sends one anyway.
	_, err = idle.HostSigner().Sign(rand.Reader, make([]byte, 32))
	wantRefusal(t, "request on an ended context", err, CodeContextEnded)
	writeRaw(t, conn, mustJSON(t, MonitorRequest{V: MonitorVersion, Host: &HostSign{Context: idle.id, Data: make([]byte, 32)}}))
	wantEnded(t, "request on an ended context, sent raw", conn, done)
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

func (k *blockingKeys) Key(spki []byte) (HeldKey, error) {
	k.once.Do(func() {
		close(k.entered)
		<-k.release
	})
	return k.testKeys.Key(spki)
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
	go func() { _, _ = m.signature(tlsRequest(key.Leaf)) }()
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
	go func() { _, _ = m.signature(tlsRequest(key.Leaf)) }()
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
