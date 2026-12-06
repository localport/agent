//go:build linux || darwin

package session

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/prelude"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/sessioncert"
)

const testLogin = "pi"

// fakeLauncher runs an in-process helper on each session channel. A terminal
// echoes its input and exits 7 on "bye"; exec "cat" echoes stdin until eof and
// exits 0; any other command goes to stdout ("warn" to stderr) and exits 3.
type fakeLauncher struct {
	mu       sync.Mutex
	requests []launcher.Request
	resizes  chan [2]uint16
	refuse   error
	// messages are the PAM messages every started session carries, and fda
	// its Full Disk Access reading.
	messages []string
	fda      string
	// confined, home and wholeDisk are every started sftp session's view.
	confined  bool
	home      string
	wholeDisk bool
	// With hold set, Start announces each request on starting and waits for
	// hold to close. helperDone gets a value, when it has room, as each
	// helper's channel ends.
	hold       chan struct{}
	starting   chan struct{}
	helperDone chan struct{}
	// badEvent, when set, is the event frame payload an sftp helper sends
	// in place of a valid file event.
	badEvent []byte
	// forward, when set, serves a forward request's channel (the real
	// forward server, in-process).
	forward func(conn net.Conn)
	// goroutines counts every helper and forward server Start runs. Start
	// adds to it before returning, and the fixture waits for it only after
	// Shutdown has joined every caller of Start, so no Add follows the Wait.
	goroutines sync.WaitGroup
}

func newFakeLauncher() *fakeLauncher { return &fakeLauncher{resizes: make(chan [2]uint16, 8)} }

func (l *fakeLauncher) Probe(context.Context) (launcher.Probe, error) { return launcher.Probe{}, nil }

func (l *fakeLauncher) Start(_ context.Context, req launcher.Request, channel *os.File) (*launcher.Session, error) {
	l.mu.Lock()
	l.requests = append(l.requests, req)
	refuse, hold := l.refuse, l.hold
	l.mu.Unlock()
	if refuse != nil {
		return nil, refuse
	}
	conn, err := net.FileConn(channel)
	if err != nil {
		return nil, err
	}
	if hold != nil {
		l.starting <- struct{}{}
		<-hold
	}
	if req.Kind == launcher.KindForward && l.forward != nil {
		l.goroutines.Go(func() { l.forward(conn) })
		return &launcher.Session{Messages: l.messages}, nil
	}
	l.goroutines.Go(func() {
		l.helper(conn, req)
		if l.helperDone != nil {
			select {
			case l.helperDone <- struct{}{}:
			default:
			}
		}
	})
	sess := &launcher.Session{Messages: l.messages, FullDiskAccess: l.fda}
	if req.Kind == launcher.KindSFTP {
		sess.Confined, sess.Home, sess.WholeDisk = l.confined, l.home, l.wholeDisk
	}
	return sess, nil
}

func (l *fakeLauncher) lastRequest(t *testing.T) launcher.Request {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.requests) == 0 {
		t.Fatal("no launcher request")
	}
	return l.requests[len(l.requests)-1]
}

func (l *fakeLauncher) helper(conn net.Conn, req launcher.Request) {
	defer conn.Close()
	exit := func(code int32) { _ = launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameExit, Code: code}) }
	if req.Command == "killed" {
		exit(-9)
		return
	}
	if req.Command == "revoked" {
		// The helper ends the session itself: an end frame is its last.
		_ = launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameEnd, Data: []byte(launcher.EndFullDiskAccessRevoked)})
		return
	}
	if req.Command == "hold" {
		// Ignores every frame, eof included, until the agent closes the channel.
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	event := func() {
		ev, _ := launcher.FileEvent{Op: launcher.OpList, Path: "/", Result: launcher.ResultOK}.Marshal()
		if l.badEvent != nil {
			ev = l.badEvent
		}
		_ = launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameEvent, Data: ev})
	}
	if req.Command == "flood" {
		// Output until the channel ends, more than any client window.
		chunk := make([]byte, 32<<10)
		for launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameData, Data: chunk}) == nil {
		}
		return
	}
	if req.Kind == launcher.KindSFTP || req.Command == "event" {
		// A file event, then the sftp bytes echo until eof; an exec helper
		// that sends one breaks the channel protocol.
		event()
	}
	if req.Kind == launcher.KindExec && req.Command != "cat" && req.Command != "" && req.Command != "event" {
		_ = launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameData, Data: []byte(req.Command)})
		_ = launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameStderr, Data: []byte("warn")})
		exit(3)
		return
	}
	fr := launcher.NewFrameReader(conn)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f.Type {
		case launcher.FrameData:
			if bytes.Contains(f.Data, []byte("bye")) {
				exit(7)
				return
			}
			_ = launcher.WriteFrame(conn, launcher.Frame{Type: launcher.FrameData, Data: bytes.Clone(f.Data)})
		case launcher.FrameResize:
			l.resizes <- [2]uint16{f.Cols, f.Rows}
		case launcher.FrameEOF:
			exit(0)
			return
		}
	}
}

// sshFixture is a session server for device gw-01 with one CA key.
type sshFixture struct {
	srv      *Server
	cfg      *ServerConfig
	launcher *fakeLauncher
	ca       ed25519.PrivateKey
	device   sessioncert.Device
	hostKey  ssh.PublicKey
	events   chan string
	// contexts are the host contexts the server opened.
	contexts *testHostContexts
	// clientAddr is the notice's client address dial serves streams with.
	clientAddr string
	// clientConn, when set, wraps the client side of each stream dial makes.
	clientConn func(net.Conn) net.Conn
}

func newSSHFixture(t *testing.T, edit func(*ServerConfig)) *sshFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gw-01"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	tlsCert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	caPub, ca, _ := ed25519.GenerateKey(rand.Reader)
	f := &sshFixture{launcher: newFakeLauncher(), ca: ca, events: make(chan string, 64),
		device: sessioncert.Device{Prefix: "gw-01", SPKISHA256: sessioncert.SPKIHash(leaf.RawSubjectPublicKeyInfo)}}
	f.hostKey, _ = ssh.NewPublicKey(&key.PublicKey)
	hostSigner, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	f.contexts = &testHostContexts{t: t, signer: hostSigner}
	cfg := ServerConfig{
		Prefix:       "gw-01",
		Certificate:  func() (*tls.Certificate, bool) { return tlsCert, true },
		OpenContext:  func(*x509.Certificate) (HostContext, error) { return f.contexts.open() },
		CAKeys:       func() []ed25519.PublicKey { return []ed25519.PublicKey{caPub} },
		Capabilities: []string{"terminal"},
		Logins:       []string{testLogin},
		Device:       "client.device",
		Identifier:   "client.device",
		Launcher:     f.launcher,
		OnEvent: func(s string) {
			select {
			case f.events <- s:
			default:
			}
		},
	}
	if edit != nil {
		edit(&cfg)
	}
	f.cfg = &cfg
	f.srv = NewServer(cfg)
	// A connection outlives its Serve call; every one ends before the test's
	// directories and fakes go away (registered after edit's TempDir). The
	// launcher's goroutines are joined after Shutdown, which returns nil only
	// once every connection has joined its channel and forward goroutines,
	// the only callers of Start.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.srv.Shutdown(ctx); err != nil {
			t.Errorf("connections still running at the end of the test: %v", err)
			return
		}
		f.launcher.goroutines.Wait()
	})
	return f
}

// certOpts edits a minted certificate before it is signed.
type certOpts struct {
	serial  uint64
	kind    string
	login   string
	prefix  string
	spki    string
	after   time.Time
	before  time.Time
	extraCO bool
	rec     *sessioncert.Rec
	signer  ed25519.PrivateKey
	// fwdLocal and fwdRemote add the forwarding extensions.
	fwdLocal, fwdRemote bool
	// subject replaces user:ana; resumes adds the resume option.
	subject string
	resumes string
	// key signs instead of a fresh client key.
	key ed25519.PrivateKey
	// files replaces a files or ssh certificate's files option (default
	// "download,upload") and adds it to other kinds; noFiles leaves it out.
	files   *string
	noFiles bool
	// clipboard replaces the clipboard option of a vnc or rdp certificate
	// (default "copy,paste") and adds it to any other kind; noClipboard
	// leaves the option out.
	clipboard   *string
	noClipboard bool
	// idle replaces the idle option (default testIdle); noIdle leaves it out.
	idle   *string
	noIdle bool
}

// testIdle is the idle option value of a test certificate, in seconds, and
// testIdleTimeout the same timeout as a duration.
const (
	testIdle        = "1800"
	testIdleTimeout = 30 * time.Minute
)

func (f *sshFixture) defaults() certOpts {
	return certOpts{serial: 42, kind: "terminal", login: testLogin, prefix: f.device.Prefix, spki: f.device.SPKISHA256,
		after: time.Now().Add(-30 * time.Second), before: time.Now().Add(time.Minute), signer: f.ca}
}

// mint signs a certificate for a fresh client key and returns its signer.
func (f *sshFixture) mint(t *testing.T, o certOpts) (ssh.Signer, *ssh.Certificate) {
	t.Helper()
	clientKey := o.key
	if clientKey == nil {
		_, clientKey, _ = ed25519.GenerateKey(rand.Reader)
	}
	client, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	subject := o.subject
	if subject == "" {
		subject = "user:ana"
	}
	dev, _ := json.Marshal(map[string]string{"tunnel": "abc123", "prefix": o.prefix, "spki_sha256": o.spki})
	cert := &ssh.Certificate{
		Key: client.PublicKey(), Serial: o.serial, CertType: ssh.UserCert, KeyId: "mint-1",
		ValidPrincipals: []string{o.login}, ValidAfter: uint64(o.after.Unix()), ValidBefore: uint64(o.before.Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: map[string]string{sessioncert.OptionDevice: string(dev)},
			Extensions:      map[string]string{sessioncert.ExtKind: o.kind, sessioncert.ExtSubject: `{"subject":"` + subject + `"}`, "permit-pty": ""},
		},
	}
	if o.resumes != "" {
		cert.CriticalOptions[sessioncert.OptionResume] = o.resumes
	}
	if o.extraCO {
		cert.CriticalOptions["force-command"] = "/bin/true"
	}
	if !o.noIdle {
		cert.CriticalOptions[sessioncert.OptionIdle] = testIdle
		if o.idle != nil {
			cert.CriticalOptions[sessioncert.OptionIdle] = *o.idle
		}
	}
	if sessioncert.CarriesFiles(o.kind) && !o.noFiles || o.files != nil {
		cert.CriticalOptions[sessioncert.OptionFiles] = "download,upload"
		if o.files != nil {
			cert.CriticalOptions[sessioncert.OptionFiles] = *o.files
		}
	}
	if sessioncert.CarriesClipboard(o.kind) && !o.noClipboard || o.clipboard != nil {
		cert.CriticalOptions[sessioncert.OptionClipboard] = "copy,paste"
		if o.clipboard != nil {
			cert.CriticalOptions[sessioncert.OptionClipboard] = *o.clipboard
		}
	}
	if o.fwdLocal {
		cert.Extensions[sessioncert.ExtForwardLocal] = ""
	}
	if o.fwdRemote {
		cert.Extensions[sessioncert.ExtForwardRemote] = ""
	}
	if o.rec != nil {
		raw, _ := json.Marshal(o.rec)
		cert.Extensions[sessioncert.ExtRec] = string(raw)
	}
	caSigner, err := ssh.NewSignerFromKey(o.signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, client)
	if err != nil {
		t.Fatal(err)
	}
	return certSigner, cert
}

// dial serves one stream with the notice serial and connects an x/crypto
// client that trusts exactly the device's host key.
func (f *sshFixture) dial(t *testing.T, serial uint64, signer ssh.Signer, edit func(*ssh.ClientConfig)) (*ssh.Client, error) {
	t.Helper()
	srvSide, cliSide := tcpPair(t)
	if f.clientConn != nil {
		cliSide = f.clientConn(cliSide)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer srvSide.Close()
		f.srv.Serve(srvSide, [16]byte{0x01, 0x9a}, serial, f.clientAddr)
	}()
	t.Cleanup(func() {
		_ = cliSide.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return")
		}
	})
	cfg := &ssh.ClientConfig{
		User:            signer.PublicKey().(*ssh.Certificate).ValidPrincipals[0],
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(f.hostKey),
		Timeout:         5 * time.Second,
	}
	if edit != nil {
		edit(cfg)
	}
	_ = cliSide.SetDeadline(time.Now().Add(5 * time.Second))
	cr, err := Hello(cliSide, signer, f.hostKey)
	if err != nil {
		return nil, err
	}
	_ = cliSide.SetDeadline(time.Time{})
	go cr.Conn.Attach(cliSide, 0)
	c, chans, reqs, err := ssh.NewClientConn(cr.Conn, "gw-01", cfg)
	if err != nil {
		cr.Conn.End(err)
		return nil, err
	}
	client := ssh.NewClient(c, chans, reqs)
	// A deliberate close: the closeTag leaves before the stream is cut, so
	// the agent ends the connection instead of detaching it.
	t.Cleanup(func() {
		_ = client.Close()
		select {
		case <-cr.Conn.Done():
		case <-time.After(5 * time.Second):
			t.Error("the client's close did not flush")
		}
	})
	return client, nil
}

// tcpPair is a connected loopback pair. SSH needs a buffered transport: both
// ends write their version line before reading, which net.Pipe deadlocks.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	return server, client
}

func (f *sshFixture) connect(t *testing.T, o certOpts) *ssh.Client {
	t.Helper()
	signer, _ := f.mint(t, o)
	client, err := f.dial(t, o.serial, signer, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return client
}

func readFor(t *testing.T, r io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(r, got); done <- err }()
	select {
	case err := <-done:
		if err != nil || string(got) != want {
			t.Fatalf("read %q, %v; want %q", got, err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no %q within 5 s", want)
	}
}

// expectRefusal checks a channel start the agent accepted and then refused,
// as sshd turns a session away with a message: stderr reads want, and the
// session ends with exit-status RefusedExitStatus.
func expectRefusal(t *testing.T, sess *ssh.Session, stderr io.Reader, want string) {
	t.Helper()
	readFor(t, stderr, want)
	ended := make(chan error, 1)
	go func() { ended <- sess.Wait() }()
	select {
	case err := <-ended:
		var exit *ssh.ExitError
		if !errors.As(err, &exit) || exit.ExitStatus() != RefusedExitStatus {
			t.Fatalf("session end = %v, want exit-status %d", err, RefusedExitStatus)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the refused channel did not end")
	}
}

// A terminal session: pty-req and shell start the launcher's terminal at the
// requested size; bytes pass both ways; window-change resizes; the helper's
// exit becomes exit-status, and the connection ends with its channel.
func TestTerminalOverSSH(t *testing.T) {
	f := newSSHFixture(t, nil)
	client := f.connect(t, f.defaults())
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm-256color", 40, 100, nil); err != nil {
		t.Fatalf("pty-req: %v", err)
	}
	in, _ := sess.StdinPipe()
	out, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	req := f.launcher.lastRequest(t)
	if req.Kind != launcher.KindTerminal || req.Login != testLogin || req.Cols != 100 || req.Rows != 40 ||
		req.Term != "xterm-256color" || req.Device != "client.device" || req.Command != "" {
		t.Fatalf("launcher request %+v", req)
	}
	_, _ = in.Write([]byte("hello"))
	readFor(t, out, "hello")
	if err := sess.WindowChange(50, 120); err != nil {
		t.Fatalf("window-change: %v", err)
	}
	select {
	case got := <-f.launcher.resizes:
		if got != [2]uint16{120, 50} {
			t.Fatalf("resize %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no resize frame")
	}
	_, _ = in.Write([]byte("bye"))
	var exitErr *ssh.ExitError
	if err := sess.Wait(); !errors.As(err, &exitErr) || exitErr.ExitStatus() != 7 {
		t.Fatalf("wait = %v, want exit status 7", err)
	}
	waitClosed(t, client)
}

// A connection that ends while the launcher starts a channel's session ends
// that session once Start returns: its helper channel is closed, so the helper
// ends, and Serve returns (the dial cleanup requires it).
func TestConnectionEndDuringLauncherStart(t *testing.T) {
	f := newSSHFixture(t, nil)
	f.launcher.hold, f.launcher.starting = make(chan struct{}), make(chan struct{}, 1)
	f.launcher.helperDone = make(chan struct{}, 1)
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	go func() { _ = sess.Start("hold") }()
	select {
	case <-f.launcher.starting:
	case <-time.After(5 * time.Second):
		t.Fatal("the launcher was not asked")
	}
	ended := make(chan struct{}, 1)
	signal := func() {
		select {
		case ended <- struct{}{}:
		default:
		}
	}
	afterChannelEnd.Store(&signal)
	t.Cleanup(func() { afterChannelEnd.Store(nil) })
	_ = client.Close()
	select {
	case <-ended: // the server ended the channel while Start is held
	case <-time.After(5 * time.Second):
		t.Fatal("the channel did not end after the client closed")
	}
	close(f.launcher.hold)
	select {
	case <-f.launcher.helperDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the session started after the connection ended was never ended")
	}
}

// The certificate's principal must be the SSH user: a certificate for pi
// presented as ops (also an enabled login) fails userauth.
func TestUserauthRequiresThePrincipalAsUser(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) { c.Logins = []string{testLogin, "ops"} })
	signer, _ := f.mint(t, f.defaults())
	if _, err := f.dial(t, 42, signer, func(c *ssh.ClientConfig) { c.User = "ops" }); err == nil {
		t.Fatal("a certificate passed userauth for a user it does not name")
	}
	if _, err := f.dial(t, 42, signer, nil); err != nil {
		t.Fatalf("the principal itself was refused: %v", err)
	}
}

// The reply to exec precedes everything the command's end sends: a helper
// that exits at once must not close the channel before the client learns its
// request succeeded, or the client sees the request fail (io.EOF). The hook
// holds the reply until the relay has ended, or 500 ms when no relay runs.
func TestExecReplyPrecedesTheExit(t *testing.T) {
	hold := func(ch *channel) {
		if ch.readerDone == nil {
			return
		}
		select {
		case <-ch.readerDone:
		case <-time.After(500 * time.Millisecond):
		}
	}
	beforeRequestReply.Store(&hold)
	t.Cleanup(func() { beforeRequestReply.Store(nil) })
	f := newSSHFixture(t, nil)
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	err := sess.Run("ls -l /tmp")
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 3 {
		t.Fatalf("run = %v, want exit status 3", err)
	}
}

func waitClosed(t *testing.T, client *ssh.Client) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not end")
	}
}

// exec on an ssh connection runs the command through the launcher without a
// PTY: stdout and stderr stay apart and the exit status arrives; stdin's end
// reaches the helper as eof.
func TestExecOverSSH(t *testing.T) {
	f := newSSHFixture(t, nil)
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)

	sess, _ := client.NewSession()
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	err := sess.Run("ls -l /tmp")
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 3 || stdout.String() != "ls -l /tmp" || stderr.String() != "warn" {
		t.Fatalf("run = %v, stdout %q, stderr %q", err, stdout.String(), stderr.String())
	}
	if req := f.launcher.lastRequest(t); req.Kind != launcher.KindExec || req.Command != "ls -l /tmp" || req.Cols != 0 || req.Term != "" {
		t.Fatalf("launcher request %+v", req)
	}

	sess, _ = client.NewSession()
	sess.Stdin = strings.NewReader("piped input")
	got, err := sess.Output("cat")
	if err != nil || string(got) != "piped input" {
		t.Fatalf("cat = %q, %v", got, err)
	}
}

// Every certificate the local config or the notice does not admit is refused
// before SSH starts. A certificate the device's own config refuses is told its
// code in the finish reply, after the finish proved its key; any other refusal
// names no reason, and no refusal reaches userauth.
func TestUserauthRefusals(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) {
		c.Capabilities, c.Desktop = []string{"terminal", "files", "desktop"}, []string{"vnc"}
	})
	_, otherCA, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name   string
		edit   func(*certOpts)
		serial uint64 // the notice's serial; 0 is the certificate's
		code   string // the code the finish reply names; "" for none
	}{
		{"serial differs from the notice", nil, 43, ""},
		{"another device prefix", func(o *certOpts) { o.prefix = "gw-02" }, 0, ""},
		{"another device key", func(o *certOpts) { o.spki = "AAAA" }, 0, ""},
		{"signed by a key outside the set", func(o *certOpts) { o.signer = otherCA }, 0, ""},
		{"expired", func(o *certOpts) { o.after, o.before = time.Now().Add(-5*time.Minute), time.Now().Add(-time.Minute) }, 0, ""},
		{"not yet valid", func(o *certOpts) { o.after, o.before = time.Now().Add(time.Minute), time.Now().Add(2*time.Minute) }, 0, ""},
		{"unknown critical option", func(o *certOpts) { o.extraCO = true }, 0, ""},
		{"login not enabled", func(o *certOpts) { o.login = "root" }, 0, CodeLoginNotAllowed},
		{"kind not enabled", func(o *certOpts) { o.kind = "rdp" }, 0, CodeKindDisabled},
		{"desktop certificate with a device login", func(o *certOpts) { o.kind = "vnc" }, 0, ""},
		{"recording key not held", func(o *certOpts) { o.rec = &sessioncert.Rec{Policy: sessioncert.RecPolicyStrict, PubSHA256: "AAAA"} }, 0, CodeRecordingUnavailable},
		{"files certificate without its files option", func(o *certOpts) { o.kind, o.noFiles = "files", true }, 0, ""},
		{"files option malformed", func(o *certOpts) { o.kind, o.files = "files", new("upload,download") }, 0, ""},
		{"terminal certificate with a files option", func(o *certOpts) { o.files = new("download") }, 0, ""},
		{"without the idle option", func(o *certOpts) { o.noIdle = true }, 0, ""},
		{"idle of zero", func(o *certOpts) { o.idle = new("0") }, 0, ""},
		{"idle with a leading zero", func(o *certOpts) { o.idle = new("01800") }, 0, ""},
		{"idle not in seconds", func(o *certOpts) { o.idle = new("30m") }, 0, ""},
		// 2^55 + 1800 seconds: in nanoseconds it wraps to exactly 1800 s.
		{"idle that overflows into range", func(o *certOpts) { o.idle = new("36028797018965768") }, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := f.defaults()
			if tc.edit != nil {
				tc.edit(&o)
			}
			signer, _ := f.mint(t, o)
			serial := o.serial
			if tc.serial != 0 {
				serial = tc.serial
			}
			var banners []string
			_, err := f.dial(t, serial, signer, func(c *ssh.ClientConfig) {
				c.BannerCallback = func(m string) error { banners = append(banners, m); return nil }
			})
			var refused *ResumeError
			if !errors.As(err, &refused) || refused.Code != CloseResumeRefused || refused.Reason != tc.code {
				t.Fatalf("dial = %v, want a prelude refusal naming %q", err, tc.code)
			}
			if len(banners) != 0 {
				t.Fatalf("banners %q: the refusal reached userauth", banners)
			}
		})
	}
	t.Run("plain key", func(t *testing.T) {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		plain, _ := ssh.NewSignerFromKey(k)
		cert, _ := f.mint(t, f.defaults())
		// The user comes from the certificate; the key offered is plain.
		_, err := f.dial(t, 42, cert, func(c *ssh.ClientConfig) { c.Auth = []ssh.AuthMethod{ssh.PublicKeys(plain)} })
		if err == nil {
			t.Fatal("a plain key passed userauth")
		}
	})
}

// A certificate the device's own config refuses is told its code only after
// the finish proved its key: a client that holds a copy of the certificate but
// not its key gets a hello reply and a refusal that names no code, so it
// learns nothing of the device's config.
func TestConfigRefusalNamesNoCodeWithoutTheKey(t *testing.T) {
	f := newSSHFixture(t, nil)
	o := f.defaults()
	o.login = "root" // not in the device's logins
	signer, _ := f.mint(t, o)
	cert := signer.PublicKey().(*ssh.Certificate)
	srvSide, cliSide := tcpPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer srvSide.Close()
		f.srv.Serve(srvSide, [16]byte{0x01, 0x9b}, o.serial, f.clientAddr)
	}()
	t.Cleanup(func() { _ = cliSide.Close(); <-done })
	_ = cliSide.SetDeadline(time.Now().Add(5 * time.Second))
	clientKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hello := prelude.Hello{Version: prelude.Version, ClientKey: clientKey.PublicKey().Bytes(), Cert: cert.Marshal()}
	if err := writePrelude(cliSide, hello); err != nil {
		t.Fatal(err)
	}
	var reply prelude.HelloReply
	if err := readPrelude(cliSide, &reply); err != nil || reply.Status != prelude.StatusOK {
		t.Fatalf("hello reply %+v, %v: the hello must not apply the device's config", reply, err)
	}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherKey)
	finish := prelude.Finish{}
	finish.Sig, _ = signPrelude(other, prelude.ClientSigContext, prelude.FirstTranscript(hello, reply))
	if err := writePrelude(cliSide, finish); err != nil {
		t.Fatal(err)
	}
	var refused prelude.FinishReply
	if err := readPrelude(cliSide, &refused); err != nil {
		t.Fatal(err)
	}
	if refused.Status != prelude.StatusRefused || refused.Reason != "" {
		t.Fatalf("finish reply without the key = %+v, want a refusal naming no code", refused)
	}
}

// Userauth applies the device's config again: a recording key replaced after
// the finish admitted the connection fails userauth with the code in a banner.
func TestUserauthRefusalAfterTheFinishSendsItsCodeAsABanner(t *testing.T) {
	client := &captureClient{opens: make(chan capturedOpen, 1)}
	f, keySum, _ := recordingFixture(t, client)
	held := f.srv.cfg.RecordingKey
	var reads atomic.Int32
	f.srv.cfg.RecordingKey = func() ([]byte, [sha256.Size]byte, bool) {
		// The finish's admission reads the key once; userauth's reads another.
		if reads.Add(1) > 1 {
			return []byte("replaced"), sha256.Sum256([]byte("replaced")), true
		}
		return held()
	}
	o := f.defaults()
	o.kind = "ssh"
	o.rec = &sessioncert.Rec{Policy: sessioncert.RecPolicyStrict, PubSHA256: keySum}
	signer, _ := f.mint(t, o)
	var banners []string
	_, err := f.dial(t, o.serial, signer, func(c *ssh.ClientConfig) {
		c.BannerCallback = func(m string) error { banners = append(banners, m); return nil }
	})
	if err == nil {
		t.Fatal("userauth passed with a recording key the device replaced")
	}
	if want := []string{"localport: " + CodeRecordingUnavailable + "\r\n"}; !slices.Equal(banners, want) {
		t.Fatalf("banners %q, want %q", banners, want)
	}
}

// Userauth proves the key the prelude admitted; the admission (login, kind,
// options) comes from the admitted certificate, never from the one userauth
// presents. A client whose file holds an earlier certificate over the same key
// (ssh-proxy retried with a new one) logs in; another key or user does not.
func TestUserauthIsBoundToTheAdmittedKeyAndCertificate(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) { c.Capabilities = []string{"terminal", "files"} })
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	admitted := f.defaults()
	admitted.key = key
	admittedSigner, _ := f.mint(t, admitted)

	earlier := admitted
	earlier.serial = admitted.serial + 1
	earlier.kind = "ssh"
	earlier.after, earlier.before = time.Now().Add(-10*time.Minute), time.Now().Add(-time.Minute)
	earlierSigner, _ := f.mint(t, earlier)
	plainSigner, _ := ssh.NewSignerFromKey(key)

	for name, auth := range map[string]ssh.Signer{"an earlier certificate": earlierSigner, "the plain key": plainSigner} {
		client, err := f.dial(t, admitted.serial, admittedSigner, func(c *ssh.ClientConfig) {
			c.Auth = []ssh.AuthMethod{ssh.PublicKeys(auth)}
		})
		if err != nil {
			t.Fatalf("userauth with %s over the admitted key = %v", name, err)
		}
		// The admitted certificate is a terminal one: exec, which the earlier
		// ssh certificate would allow, stays refused.
		sess, _ := client.NewSession()
		var exitErr *ssh.ExitError
		if err := sess.Run("id"); err == nil || errors.As(err, &exitErr) {
			t.Fatalf("%s: exec = %v, want the terminal admission's refusal", name, err)
		}
	}

	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other := admitted
	other.key = otherKey
	otherSigner, _ := f.mint(t, other)
	if _, err := f.dial(t, admitted.serial, admittedSigner, func(c *ssh.ClientConfig) {
		c.Auth = []ssh.AuthMethod{ssh.PublicKeys(otherSigner)}
	}); err == nil {
		t.Fatal("a certificate over another key passed userauth")
	}
}

// A certificate of a CA key the agent does not hold yet passes after one key
// refresh that brings it.
func TestUserauthRefreshesForAnUnknownCA(t *testing.T) {
	newPub, newCA, _ := ed25519.GenerateKey(rand.Reader)
	var refreshed atomic.Int32
	var keys atomic.Pointer[[]ed25519.PublicKey]
	f := newSSHFixture(t, func(c *ServerConfig) {
		old := c.CAKeys()
		keys.Store(&old)
		c.CAKeys = func() []ed25519.PublicKey { return *keys.Load() }
		c.RefreshKeys = func(context.Context) error {
			refreshed.Add(1)
			both := append(*keys.Load(), newPub)
			keys.Store(&both)
			return nil
		}
	})
	o := f.defaults()
	o.signer = newCA
	f.connect(t, o)
	if refreshed.Load() != 1 {
		t.Fatalf("refreshed %d times, want 1", refreshed.Load())
	}
}

// Channel policy: a terminal connection serves one session channel with a
// PTY shell; exec, a second channel, subsystems, forwarding and X11 are
// refused. An ssh connection serves at most maxChannels channels at once.
func TestChannelPolicy(t *testing.T) {
	f := newSSHFixture(t, nil)
	client := f.connect(t, f.defaults())
	sess, _ := client.NewSession()
	var exitErr *ssh.ExitError
	if err := sess.Run("id"); err == nil || errors.As(err, &exitErr) {
		t.Fatalf("exec on a terminal connection: %v, want the request refused", err)
	}
	if n := len(f.launcher.requests); n != 0 {
		t.Fatalf("exec on a terminal connection reached the launcher (%d requests)", n)
	}
	if _, err := client.NewSession(); err == nil {
		t.Fatal("a second channel opened on a terminal connection")
	}

	o := f.defaults()
	o.kind = "ssh"
	client = f.connect(t, o)
	if _, err := client.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Fatal("direct-tcpip opened")
	}
	if ok, _, _ := client.SendRequest("tcpip-forward", true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"0.0.0.0", 8080})); ok {
		t.Fatal("tcpip-forward accepted")
	}
	sess, _ = client.NewSession()
	for _, req := range []string{"auth-agent-req@openssh.com", "x11-req"} {
		if ok, _ := sess.SendRequest(req, true, nil); ok {
			t.Fatalf("%s accepted", req)
		}
	}
	if err := sess.RequestSubsystem("netconf"); err == nil {
		t.Fatal("a subsystem other than sftp started")
	}
	if err := sess.Setenv("PATH", "/evil"); err == nil {
		t.Fatal("env PATH accepted")
	}
	held := []*ssh.Session{sess}
	for len(held) < maxChannels {
		s, err := client.NewSession()
		if err != nil {
			t.Fatalf("channel %d: %v", len(held)+1, err)
		}
		held = append(held, s)
	}
	if _, err := client.NewSession(); err == nil {
		t.Fatalf("channel %d opened", maxChannels+1)
	}
}

// The sftp subsystem: an ssh connection serves it beside shells, a files
// connection serves it only (no pty, shell or exec), a terminal connection
// never; each becomes one launcher request of kind sftp without a terminal.
func TestFilesChannelPolicy(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) { c.Capabilities = []string{"terminal", "files"} })
	o := f.defaults()
	o.kind = "files"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	if ok, _ := sess.SendRequest("pty-req", true, ssh.Marshal(ptyRequest{Term: "xterm", Cols: 80, Rows: 24})); ok {
		t.Fatal("pty-req accepted on a files connection")
	}
	if err := sess.Shell(); err == nil {
		t.Fatal("a shell started on a files connection")
	}
	sess, _ = client.NewSession()
	if err := sess.Start("id"); err == nil {
		t.Fatal("an exec started on a files connection")
	}
	sess, _ = client.NewSession()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp on a files connection: %v", err)
	}
	if req := f.launcher.lastRequest(t); req.Kind != launcher.KindSFTP || req.Cols != 0 || req.Term != "" || req.Command != "" ||
		!req.FilesDownload || !req.FilesUpload {
		t.Fatalf("launcher request %+v", req)
	}
	if n := len(f.launcher.requests); n != 1 {
		t.Fatalf("launcher requests %d, want only the sftp one", n)
	}

	o.kind = "ssh"
	sess, _ = f.connect(t, o).NewSession()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp on an ssh connection: %v", err)
	}
	if req := f.launcher.lastRequest(t); req.Kind != launcher.KindSFTP {
		t.Fatalf("launcher request %+v", req)
	}

	// The certificate's files option is the access the file server gets.
	o.kind, o.files = "ssh", new("download")
	sess, _ = f.connect(t, o).NewSession()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp with download only: %v", err)
	}
	if req := f.launcher.lastRequest(t); !req.FilesDownload || req.FilesUpload {
		t.Fatalf("download-only launcher request %+v", req)
	}
	o.files = nil

	o.kind = "terminal"
	sess, _ = f.connect(t, o).NewSession()
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Fatal("sftp on a terminal connection")
	}
}

// A malformed event from an sftp helper, or one naming an exec, ends the
// channel with helper_failed: the agent validates what it records.
func TestBadFileEventEndsTheSFTPChannel(t *testing.T) {
	for name, payload := range map[string][]byte{
		"malformed":      []byte(`{"op":`),
		"unknown field":  []byte(`{"op":"list","path":"/","result":"ok","extra":1}`),
		"exec from sftp": []byte(`{"op":"exec","command":"id"}`),
	} {
		t.Run(name, func(t *testing.T) {
			f := newSSHFixture(t, func(c *ServerConfig) { c.Capabilities = []string{"terminal", "files"} })
			f.launcher.badEvent = payload
			o := f.defaults()
			o.kind = "ssh"
			sess, err := f.connect(t, o).NewSession()
			if err != nil {
				t.Fatal(err)
			}
			stderr, _ := sess.StderrPipe()
			// An open stdin, so the helper never exits on eof before the event.
			if _, err := sess.StdinPipe(); err != nil {
				t.Fatal(err)
			}
			if err := sess.RequestSubsystem("sftp"); err != nil {
				t.Fatal(err)
			}
			readFor(t, stderr, "\r\nlocalport: session ended: "+CloseHelperFailed)
		})
	}
}

// A file event from an sftp helper is taken and the channel keeps relaying;
// one from an exec helper ends the channel with helper_failed.
func TestFileEventsOnlyFromTheFileServer(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) { c.Capabilities = []string{"terminal", "files"} })
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)

	sess, _ := client.NewSession()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	if _, err := stdin.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stdout, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("the sftp channel stopped relaying after an event: %q, %v", buf, err)
	}

	sess, _ = client.NewSession()
	stderr, _ := sess.StderrPipe()
	// An open stdin, so the helper never exits on eof before the event.
	if _, err := sess.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("event"); err != nil {
		t.Fatal(err)
	}
	readFor(t, stderr, "\r\nlocalport: session ended: "+CloseHelperFailed+"\r\n")
}

// A password login prompts once by keyboard-interactive after its certificate
// and hands the answer to HostContext.Logon, never to a launcher request. A
// wrong password fails the method and a retry within MaxAuthTries succeeds;
// keyboard-interactive alone and a login outside PasswordLogins never prompt.
func TestPasswordLogins(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) { c.PasswordLogins = []string{testLogin} })
	f.contexts.password = "s3cret"
	o := f.defaults()
	o.kind = "ssh"
	signer, _ := f.mint(t, o)
	prompts := 0
	answers := []string{"wrong", "s3cret"}
	answer := func(_, _ string, questions []string, echos []bool) ([]string, error) {
		if len(questions) != 1 || questions[0] != passwordPrompt || echos[0] {
			t.Errorf("prompt %q echo %v", questions, echos)
		}
		a := answers[prompts%len(answers)]
		prompts++
		return []string{a}, nil
	}
	client, err := f.dial(t, o.serial, signer, func(c *ssh.ClientConfig) {
		c.Auth = append(c.Auth, ssh.RetryableAuthMethod(ssh.KeyboardInteractive(answer), 2))
	})
	if err != nil || prompts != 2 {
		t.Fatalf("certificate, a wrong password, then the password: %v, %d prompts", err, prompts)
	}
	if got := f.contexts.logons(); !slices.Equal(got, []string{"wrong", "s3cret"}) {
		t.Fatalf("logons %q, want the wrong password then the password", got)
	}
	sess, _ := client.NewSession()
	if err := sess.Run("ls -l /tmp"); err == nil {
		t.Fatal("run: want exit status 3")
	}
	if req := f.launcher.lastRequest(t); req.Context == "" {
		t.Fatal("the launcher request names no admission")
	}

	// A wrong password only: the method fails and the connection never logs in.
	answers, prompts = []string{"wrong"}, 0
	if _, err := f.dial(t, o.serial, signer, func(c *ssh.ClientConfig) {
		c.Auth = append(c.Auth, ssh.KeyboardInteractive(answer))
	}); err == nil {
		t.Fatal("a wrong password authenticated")
	}
	answers = []string{"s3cret"}

	// Keyboard-interactive alone: the server offers it only after a verified
	// certificate, so the prompt never runs.
	prompts = 0
	if _, err := f.dial(t, o.serial, signer, func(c *ssh.ClientConfig) {
		c.Auth = []ssh.AuthMethod{ssh.KeyboardInteractive(answer)}
	}); err == nil || prompts != 0 {
		t.Fatalf("keyboard-interactive without a certificate: %v, %d prompts", err, prompts)
	}

	// The certificate alone does not finish a password login.
	if _, err := f.dial(t, o.serial, signer, nil); err == nil {
		t.Fatal("a password login authenticated without its password")
	}

	g := newSSHFixture(t, nil)
	og := g.defaults()
	og.kind = "ssh"
	signer, _ = g.mint(t, og)
	prompts = 0
	if _, err := g.dial(t, og.serial, signer, func(c *ssh.ClientConfig) {
		c.Auth = append(c.Auth, ssh.KeyboardInteractive(answer))
	}); err != nil || prompts != 0 {
		t.Fatalf("a login without a password: %v, %d prompts", err, prompts)
	}
}

// env requests: LANG and LC_* before the shell or exec reach the launcher
// request; any other name, a control character, an oversized value, a 17th
// variable and an env after the exec are refused.
func TestEnvRequests(t *testing.T) {
	f := newSSHFixture(t, nil)
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	for name, value := range map[string]string{"LANG": "en_GB.UTF-8", "LC_TIME": "de_DE.UTF-8"} {
		if err := sess.Setenv(name, value); err != nil {
			t.Fatalf("env %s refused: %v", name, err)
		}
	}
	for _, kv := range [][2]string{{"PATH", "/evil"}, {"LD_PRELOAD", "x.so"}, {"LC_ALL", "a\nb"}, {"LANGUAGE", "en"},
		{"LC_CTYPE", strings.Repeat("a", launcher.MaxEnvValue+1)}, {"lc_all", "C"}} {
		if err := sess.Setenv(kv[0], kv[1]); err == nil {
			t.Fatalf("env %s=%q accepted", kv[0], kv[1])
		}
	}
	if err := sess.Run("ls -l /tmp"); err == nil {
		t.Fatal("run: want exit status 3")
	}
	req := f.launcher.lastRequest(t)
	if len(req.Env) != 2 || req.Env["LANG"] != "en_GB.UTF-8" || req.Env["LC_TIME"] != "de_DE.UTF-8" {
		t.Fatalf("launcher env %v", req.Env)
	}
	if ok, _ := sess.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{"LANG", "C"})); ok {
		t.Fatal("env after the exec accepted")
	}

	many, _ := client.NewSession()
	for i := range launcher.MaxEnvVars {
		if err := many.Setenv(fmt.Sprintf("LC_V%c", 'A'+i), "C"); err != nil {
			t.Fatalf("env %d refused: %v", i+1, err)
		}
	}
	if err := many.Setenv("LC_OVER", "C"); err == nil {
		t.Fatalf("env %d accepted", launcher.MaxEnvVars+1)
	}
}

// Only the key exchanges, ciphers and MACs of the server discipline pass.
func TestAlgorithms(t *testing.T) {
	f := newSSHFixture(t, nil)
	for _, tc := range []struct {
		name string
		edit func(*ssh.ClientConfig)
		ok   bool
	}{
		{"mlkem768x25519 only", func(c *ssh.ClientConfig) { c.KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519} }, true},
		{"curve25519 only", func(c *ssh.ClientConfig) { c.KeyExchanges = []string{ssh.KeyExchangeCurve25519} }, true},
		{"group14 only", func(c *ssh.ClientConfig) { c.KeyExchanges = []string{ssh.KeyExchangeDH14SHA256} }, false},
		{"aes-ctr only", func(c *ssh.ClientConfig) { c.Ciphers = []string{ssh.CipherAES128CTR} }, false},
		{"non-etm mac with ctr", func(c *ssh.ClientConfig) {
			c.Ciphers, c.MACs = []string{ssh.CipherAES128CTR}, []string{ssh.HMACSHA256}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, _ := f.mint(t, f.defaults())
			_, err := f.dial(t, 42, signer, tc.edit)
			if (err == nil) != tc.ok {
				t.Fatalf("dial err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// Shutdown ends a live connection, telling the client why on stderr, and
// waits for it.
func TestShutdownEndsConnections(t *testing.T) {
	f := newSSHFixture(t, nil)
	client := f.connect(t, f.defaults())
	sess, _ := client.NewSession()
	_ = sess.RequestPty("xterm", 24, 80, nil)
	stderr, _ := sess.StderrPipe()
	// An open stdin: a nil one sends eof, and the shell exiting on it would
	// end the channel before Shutdown does, without the notice.
	if _, err := sess.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	if n := f.srv.LiveSessions(); n != 1 {
		t.Fatalf("live sessions %d", n)
	}
	errc := make(chan error, 1)
	go func() { errc <- f.srv.Shutdown(context.Background()) }()
	readFor(t, stderr, "\r\nlocalport: session ended: shutdown\r\n")
	if err := <-errc; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	waitClosed(t, client)
	if n := f.srv.LiveSessions(); n != 0 {
		t.Fatalf("live sessions %d after shutdown", n)
	}
}

// A connection's session slot is free before its handler is unregistered,
// so a Shutdown that returned leaves no slot taken.
func TestConnReleasesItsSlotBeforeShutdownReturns(t *testing.T) {
	f := newSSHFixture(t, nil)
	live := make(chan int, 1)
	hook := func(s *Server) {
		if s != f.srv {
			return
		}
		select {
		case live <- s.LiveSessions():
		default:
		}
	}
	beforeConnUnregister.Store(&hook)
	t.Cleanup(func() { beforeConnUnregister.Store(nil) })
	client := f.connect(t, f.defaults())
	if n := f.srv.LiveSessions(); n != 1 {
		t.Fatalf("live sessions %d", n)
	}
	if err := f.srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	waitClosed(t, client)
	if n := <-live; n != 0 {
		t.Fatalf("%d session slots taken when the connection's handler was unregistered", n)
	}
}

// A launcher refusal accepts the shell request, then names the reason on
// stderr and exits RefusedExitStatus, so OpenSSH's ssh prints the reason (it
// exits on a failed request before printing stderr that came with it).
func TestLauncherRefusalNamesItsCodeAndExits(t *testing.T) {
	f := newSSHFixture(t, nil)
	f.launcher.refuse = launcher.Refusal(launcher.CodeAccountRefused)
	client := f.connect(t, f.defaults())
	sess, _ := client.NewSession()
	_ = sess.RequestPty("xterm", 24, 80, nil)
	stderr, _ := sess.StderrPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell request = %v, want accepted with the refusal on the channel", err)
	}
	expectRefusal(t, sess, stderr, "localport: "+CodeLoginNotAllowed+"\r\n")
}

// A Files or shell refusal for Full Disk Access names its own code, passes
// the launcher's reading on, and ends the channel after the reason.
func TestFullDiskAccessRefusalClosesTheChannel(t *testing.T) {
	readings := make(chan string, 4)
	f := newSSHFixture(t, func(c *ServerConfig) { c.OnFullDiskAccess = func(r string) { readings <- r } })
	f.launcher.refuse = &launcher.RefusalError{Code: launcher.CodeFullDiskAccessRequired, FullDiskAccess: launcher.FullDiskAccessDenied}
	client := f.connect(t, f.defaults())
	sess, _ := client.NewSession()
	_ = sess.RequestPty("xterm", 24, 80, nil)
	stderr, _ := sess.StderrPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell request = %v, want accepted with the refusal on the channel", err)
	}
	expectRefusal(t, sess, stderr, "localport: "+CodeFullDiskAccessRequired+"\r\n")
	if r := <-readings; r != launcher.FullDiskAccessDenied {
		t.Fatalf("reading %q", r)
	}
}

// A helper's end frame ends the channel with its reason, as a typed session
// end, and a started session's reading is passed on.
func TestHelperEndFrameEndsTheChannel(t *testing.T) {
	readings := make(chan string, 4)
	f := newSSHFixture(t, func(c *ServerConfig) { c.OnFullDiskAccess = func(r string) { readings <- r } })
	f.launcher.fda = launcher.FullDiskAccessGranted
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	if err := sess.Run("revoked"); err == nil {
		t.Fatal("the session reported a normal exit")
	}
	if want := "localport: session ended: " + launcher.EndFullDiskAccessRevoked; !strings.Contains(stderr.String(), want) {
		t.Fatalf("stderr %q, want %q", stderr.String(), want)
	}
	if r := <-readings; r != launcher.FullDiskAccessGranted {
		t.Fatalf("reading %q", r)
	}
}

// Each refusal code maps to the code the client sees.
func TestRefusalReasonCodes(t *testing.T) {
	for code, want := range map[string]string{
		launcher.CodeFullDiskAccessRequired: CodeFullDiskAccessRequired,
		launcher.CodeAccountRefused:         CodeLoginNotAllowed,
		launcher.CodeInternal:               CodeKindUnavailable,
		launcher.CodePAMServiceMissing:      CodeKindUnavailable,
		launcher.CodeSessionAccountUnsafe:   CodeKindUnavailable,
	} {
		if got := refusalReason(launcher.Refusal(code)); got != want {
			t.Errorf("%s: %s, want %s", code, got, want)
		}
	}
}

// PAM's messages reach the client's stderr ahead of the session's output, and
// ahead of the refusal when the setup refused.
func TestPAMMessagesReachTheClient(t *testing.T) {
	t.Run("started", func(t *testing.T) {
		f := newSSHFixture(t, nil)
		f.launcher.messages = []string{"Your password expires in 3 days.", "two\nlines"}
		o := f.defaults()
		o.kind = "ssh"
		client := f.connect(t, o)
		sess, _ := client.NewSession()
		var stderr bytes.Buffer
		sess.Stderr = &stderr
		_ = sess.Run("ls")
		if want := "Your password expires in 3 days.\r\ntwo\r\nlines\r\nwarn"; stderr.String() != want {
			t.Fatalf("stderr %q, want %q", stderr.String(), want)
		}
	})
	t.Run("refused", func(t *testing.T) {
		f := newSSHFixture(t, nil)
		f.launcher.refuse = &launcher.RefusalError{Code: launcher.CodeAccountRefused, Messages: []string{"Your account has expired."}}
		client := f.connect(t, f.defaults())
		sess, _ := client.NewSession()
		_ = sess.RequestPty("xterm", 24, 80, nil)
		stderr, _ := sess.StderrPipe()
		if err := sess.Shell(); err != nil {
			t.Fatalf("shell request = %v, want accepted with the refusal on the channel", err)
		}
		expectRefusal(t, sess, stderr, "Your account has expired.\r\nlocalport: "+CodeLoginNotAllowed+"\r\n")
	})
}

// The notice's client address reaches every launcher request of the connection.
func TestClientAddrReachesTheLauncherRequest(t *testing.T) {
	f := newSSHFixture(t, nil)
	f.clientAddr = "203.0.113.9:40022"
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	_ = sess.Run("ls")
	if req := f.launcher.lastRequest(t); req.ClientAddr != f.clientAddr {
		t.Fatalf("launcher request ClientAddr %q, want %q", req.ClientAddr, f.clientAddr)
	}
}

// A client that stops reading fills its channel window, so the end reason
// write blocks; Shutdown still ends the connection within the write bound.
func TestShutdownIsBoundedByAClientThatStopsReading(t *testing.T) {
	f := newSSHFixture(t, nil)
	f.srv.cfg.timeouts.endWrite = 200 * time.Millisecond
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	// Never read: the window closes once the helper's output fills it.
	_, _ = sess.StdoutPipe()
	if err := sess.Start("flood"); err != nil {
		t.Fatal(err)
	}
	// The 2 MiB window fills in milliseconds; without the write bound,
	// Shutdown blocks past this wait.
	time.Sleep(500 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if err := f.srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown = %v after %v, want it bounded by the end write", err, time.Since(start))
	}
}

// A Server serves again after Shutdown but admits nothing after
// ShutdownConfigChanged: a reload retires it while it drains, so a session to
// a device leaving the config is refused instead of cut at its tunnel's stop.
func TestShutdownConfigChangedAdmitsNothingAfter(t *testing.T) {
	f := newSSHFixture(t, nil)
	o := f.defaults()
	if err := f.srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.connect(t, o).Close()
	if err := f.srv.ShutdownConfigChanged(context.Background()); err != nil {
		t.Fatal(err)
	}
	signer, _ := f.mint(t, o)
	if client, err := f.dial(t, o.serial, signer, nil); err == nil {
		client.Close()
		t.Fatal("a session was admitted after ShutdownConfigChanged")
	}
}

// A connection whose end write waits on a client that stopped reading
// outlasts a Shutdown wait; ForceClose closes its transport, so the next
// Shutdown finds it ended without waiting out the write bound.
func TestForceCloseEndsWhatShutdownLeft(t *testing.T) {
	f := newSSHFixture(t, nil)
	f.srv.cfg.timeouts.endWrite = time.Minute
	o := f.defaults()
	o.kind = "ssh"
	client := f.connect(t, o)
	sess, _ := client.NewSession()
	_, _ = sess.StdoutPipe()
	if err := sess.Start("flood"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	short, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := f.srv.Shutdown(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want its wait to expire on the blocked end write", err)
	}
	f.srv.ForceClose()
	ctx, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if err := f.srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown after ForceClose = %v, want the connection ended", err)
	}
}

// waitEvent reads events until want arrives.
func waitEvent(t *testing.T, events <-chan string, want string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case got := <-events:
			if got == want {
				return
			}
		case <-timeout:
			t.Fatalf("no event %q", want)
		}
	}
}

// forgedSigner presents cert but signs with another key, as a client that
// holds a certificate and not its key would.
type forgedSigner struct {
	cert  *ssh.Certificate
	other ssh.Signer
}

func (s forgedSigner) PublicKey() ssh.PublicKey { return s.cert }
func (s forgedSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.other.Sign(r, data)
}

// A finish that does not verify with the hello certificate's key is refused
// before the certificate's CA is checked: a certificate from an unknown CA
// key triggers no CA refresh.
func TestForgedFinishCausesNoCARefresh(t *testing.T) {
	var refreshes atomic.Int32
	f := newSSHFixture(t, func(c *ServerConfig) {
		c.RefreshKeys = func(context.Context) error { refreshes.Add(1); return nil }
	})
	_, unknownCA, _ := ed25519.GenerateKey(rand.Reader)
	o := f.defaults()
	o.signer = unknownCA
	_, cert := f.mint(t, o)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherKey)
	if _, err := f.dial(t, 42, forgedSigner{cert: cert, other: other}, nil); err == nil {
		t.Fatal("a forged finish connected")
	}
	if n := refreshes.Load(); n != 0 {
		t.Fatalf("a forged finish caused %d CA refreshes", n)
	}
}

// A resume whose certificate no held CA key signed, even after the one
// refresh it triggers, is refused before it claims the connection: a resume
// under a CA its sender made never holds the handle against the real client.
func TestUnknownCAResumeClaimsNothing(t *testing.T) {
	var refreshes, claims atomic.Int32
	f := newSSHFixture(t, func(c *ServerConfig) {
		c.RefreshKeys = func(context.Context) error { refreshes.Add(1); return nil }
	})
	rc := f.connectResumable(t)
	rc.cut(t)
	hook := func() { claims.Add(1) }
	afterAttemptClaimCleared.Store(&hook)
	t.Cleanup(func() { afterAttemptClaimCleared.Store(nil) })

	_, unknownCA, _ := ed25519.GenerateKey(rand.Reader)
	o := f.defaults()
	o.key, o.serial, o.resumes, o.signer = rc.key, 77, "2a", unknownCA
	signer, _ := f.mint(t, o)
	if _, err := rc.cr.Resume(f.serveStream(t, 77), signer); resumeCode(err) != CloseResumeRefused {
		t.Fatalf("resume under an unknown CA = %v, want %s", err, CloseResumeRefused)
	}
	afterAttemptClaimCleared.Store(nil)
	if n, c := refreshes.Load(), claims.Load(); n != 1 || c != 0 {
		t.Fatalf("a resume under an unknown CA caused %d CA refreshes and %d claims, want 1 and 0", n, c)
	}
	if err := rc.resume(t, nil); err != nil || !rc.alive() {
		t.Fatalf("a good resume after the unknown-CA one: %v", err)
	}
}

// A resume whose signature does not verify is refused before it claims the
// connection or checks its certificate.
func TestBadResumeSignatureCausesNoClaimOrCARefresh(t *testing.T) {
	var refreshes, claims atomic.Int32
	f := newSSHFixture(t, func(c *ServerConfig) {
		c.RefreshKeys = func(context.Context) error { refreshes.Add(1); return nil }
	})
	rc := f.connectResumable(t)
	rc.cut(t)
	hook := func() { claims.Add(1) }
	afterAttemptClaimCleared.Store(&hook)
	t.Cleanup(func() { afterAttemptClaimCleared.Store(nil) })

	_, unknownCA, _ := ed25519.GenerateKey(rand.Reader)
	o := f.defaults()
	o.key, o.serial, o.resumes, o.signer = rc.key, 77, "2a", unknownCA
	_, cert := f.mint(t, o)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherKey)
	if _, err := rc.cr.Resume(f.serveStream(t, 77), forgedSigner{cert: cert, other: other}); resumeCode(err) != CloseResumeRefused {
		t.Fatalf("forged resume = %v, want %s", err, CloseResumeRefused)
	}
	afterAttemptClaimCleared.Store(nil)
	if n, c := refreshes.Load(), claims.Load(); n != 0 || c != 0 {
		t.Fatalf("a forged resume caused %d CA refreshes and %d claims", n, c)
	}
	if err := rc.resume(t, nil); err != nil || !rc.alive() {
		t.Fatalf("a good resume after the forged one: %v", err)
	}
	if n := handshakeCount(f.srv); n != 0 {
		t.Fatalf("handshake count %d after a resume, want 0", n)
	}
}

// A first connect's stream is attached before addConn publishes the
// connection, so a resume of its handle never finds it without a stream and
// is never taken over by the first stream's late install.
func TestFirstStreamIsAttachedWhenTheConnIsPublished(t *testing.T) {
	f := newSSHFixture(t, nil)
	attached := make(chan bool, 1)
	hook := func(e *resumable) {
		e.rc.mu.Lock()
		attached <- e.rc.att != nil
		e.rc.mu.Unlock()
	}
	afterConnPublished.Store(&hook)
	t.Cleanup(func() { afterConnPublished.Store(nil) })
	_ = f.connect(t, f.defaults())
	if !<-attached {
		t.Fatal("the connection was published without its first stream")
	}
}

// handshakeCount is the server's count of streams awaiting their handshake decision.
func handshakeCount(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handshakes
}

// waitHandshakes waits until the count is n.
func waitHandshakes(t *testing.T, s *Server, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for handshakeCount(s) != n {
		if time.Now().After(deadline) {
			t.Fatalf("handshake count %d, want %d", handshakeCount(s), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// At most maxHandshakes streams wait for their handshake decision; the next
// one is closed unread. Every end path releases the count, and a live
// session holds none.
func TestHandshakeCap(t *testing.T) {
	f := newSSHFixture(t, nil)
	var silent []net.Conn
	for range maxHandshakes {
		silent = append(silent, f.serveStream(t, 42))
	}
	waitHandshakes(t, f.srv, maxHandshakes)

	extra := f.serveStream(t, 42)
	_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := extra.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stream over the cap read %d bytes, %v; want closed", n, err)
	}
	if n := handshakeCount(f.srv); n != maxHandshakes {
		t.Fatalf("handshake count %d after a refused stream, want %d", n, maxHandshakes)
	}
	// Serve reports the refusal, so the mux skips the flush.
	srvSide, _ := tcpPair(t)
	if !f.srv.Serve(srvSide, [16]byte{0x01}, 42, "") {
		t.Fatal("Serve over the cap did not report the stream refused unread")
	}
	_ = srvSide.Close()

	// Prelude errors release the count.
	for _, c := range silent {
		_ = c.Close()
	}
	waitHandshakes(t, f.srv, 0)

	// A refusal releases it.
	o := f.defaults()
	o.login = "nobody"
	signer, _ := f.mint(t, o)
	if _, err := f.dial(t, 42, signer, nil); err == nil {
		t.Fatal("a refused login connected")
	}
	waitHandshakes(t, f.srv, 0)

	// A live session holds none.
	client := f.connect(t, f.defaults())
	if n := handshakeCount(f.srv); n != 0 || f.srv.LiveSessions() != 1 {
		t.Fatalf("a live session: handshake count %d, live %d", n, f.srv.LiveSessions())
	}
	_ = client
}

// A stream that sends no prelude within the handshake timeout frees its count.
func TestHandshakeTimeoutReleasesTheCount(t *testing.T) {
	f := newSSHFixture(t, nil)
	f.srv.cfg.timeouts.handshake = time.Second
	_ = f.serveStream(t, 42)
	waitHandshakes(t, f.srv, 1)
	waitHandshakes(t, f.srv, 0)
}

// capturedOpen is one open a captureClient saw.
type capturedOpen struct {
	id, sessionID string
	cert          []byte
	channels      int32
}

// captureClient records each open and answers it, and accepts every segment,
// keeping each recording's wrapped DEK and segments for decryption with priv
// (set by recordingFixture).
type captureClient struct {
	block bool
	opens chan capturedOpen
	priv  hpke.PrivateKey
	// failedOpens, when set, receives each failed open.
	failedOpens chan recording.FailedOpen
	// refuse, when set, is the answer to every open after it is captured.
	refuse *recording.Refusal

	mu       sync.Mutex
	wrapped  map[string][]byte
	segments map[string][]recording.Segment
}

// keep stores seg and returns the receipt for it: the count and chain of the
// segments up to seg, which arrive in index order.
func (c *captureClient) keep(id string, seg recording.Segment) recording.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.segments == nil {
		c.segments = map[string][]recording.Segment{}
	}
	// A retried or spooled segment arrives again under its index.
	if !slices.ContainsFunc(c.segments[id], func(s recording.Segment) bool { return s.Index == seg.Index }) {
		seg.Object = bytes.Clone(seg.Object)
		c.segments[id] = append(c.segments[id], seg)
		slices.SortFunc(c.segments[id], func(a, b recording.Segment) int { return int(a.Index) - int(b.Index) })
	}
	var chain []byte
	for _, s := range c.segments[id][:seg.Index+1] {
		chain = recording.ChainStep(chain, s.Hash)
	}
	return recording.Result{Segments: seg.Index + 1, Chain: chain}
}

// plaintext decrypts recording id once its final segment arrived, waiting
// up to 5 s for it.
func (c *captureClient) plaintext(t *testing.T, id string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		segs := slices.Clone(c.segments[id])
		wrapped := c.wrapped[id]
		c.mu.Unlock()
		if n := len(segs); n > 0 && segs[n-1].Final {
			return decryptRecordingID(t, c.priv, id, wrapped, segs)
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording %s has no final segment", id)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *captureClient) OpenFailed(_ context.Context, f recording.FailedOpen) (recording.Result, error) {
	if c.failedOpens != nil {
		c.failedOpens <- f
	}
	return recording.Result{}, nil
}

func (c *captureClient) Open(ctx context.Context, id, sessionID string, wrappedDEK, _, cert []byte, channels int32) (recording.Result, error) {
	c.mu.Lock()
	if c.wrapped == nil {
		c.wrapped = map[string][]byte{}
	}
	c.wrapped[id] = bytes.Clone(wrappedDEK)
	c.mu.Unlock()
	select {
	case c.opens <- capturedOpen{id: id, sessionID: sessionID, cert: bytes.Clone(cert), channels: channels}:
	case <-ctx.Done():
		return recording.Result{}, ctx.Err()
	}
	if c.block {
		<-ctx.Done()
		return recording.Result{}, ctx.Err()
	}
	if c.refuse != nil {
		return recording.Result{}, c.refuse
	}
	return recording.Result{}, nil
}

func (c *captureClient) Complete(_ context.Context, _ string, _ []byte, done recording.Completion) (recording.Result, error) {
	return recording.Result{Segments: done.Segments, Chain: done.FinalHash}, nil
}

func (c *captureClient) PutSegment(_ context.Context, id string, seg recording.Segment) (recording.Result, error) {
	return c.keep(id, seg), nil
}

func (c *captureClient) PutSpooledSegment(_ context.Context, id string, load func() (recording.Segment, error)) (recording.Result, error) {
	seg, err := load()
	if err != nil {
		return recording.Result{}, err
	}
	return c.keep(id, seg), nil
}

// recordingFixture is an ssh fixture with an uploader on a temporary spool
// and a held team recording key.
func recordingFixture(t *testing.T, client *captureClient) (*sshFixture, string, string) {
	t.Helper()
	root := t.TempDir()
	spoolDir := filepath.Join(root, "recordings")
	spool, _, err := recording.OpenSpool(root, spoolDir, false)
	if err != nil {
		t.Fatal(err)
	}
	up := recording.NewUploader(recording.UploaderConfig{
		Spool:      spool,
		Client:     func(string) (recording.Client, error) { return client, nil },
		Configured: func(string) bool { return true },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); up.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	client.priv = priv
	pub := priv.PublicKey().Bytes()
	sum := sha256.Sum256(pub)
	f := newSSHFixture(t, func(c *ServerConfig) {
		c.RecordingKey = func() ([]byte, [sha256.Size]byte, bool) { return pub, sum, true }
		c.Uploader = up
	})
	return f, base64.RawURLEncoding.EncodeToString(sum[:]), spoolDir
}

// On a recorded connection, Strict or Best effort, every session channel
// opens its own recording with the admitting certificate before its helper
// starts: a fresh recording id per channel, the notice's session id as the
// connection. Opening the session channel alone opens nothing.
func TestRecordingOpensOnePerChannel(t *testing.T) {
	for _, policy := range []string{sessioncert.RecPolicyStrict, sessioncert.RecPolicyBestEffort} {
		t.Run(policy, func(t *testing.T) {
			client := &captureClient{opens: make(chan capturedOpen, 2)}
			f, keySum, spoolDir := recordingFixture(t, client)
			o := f.defaults()
			o.kind = "ssh"
			o.rec = &sessioncert.Rec{Policy: policy, PubSHA256: keySum}
			signer, cert := f.mint(t, o)
			c, err := f.dial(t, 42, signer, nil)
			if err != nil {
				t.Fatal(err)
			}
			first, err := c.NewSession()
			if err != nil {
				t.Fatalf("first channel: %v", err)
			}
			select {
			case got := <-client.opens:
				t.Fatalf("a channel with no shell or exec opened a recording: %+v", got)
			case <-time.After(100 * time.Millisecond):
			}
			second, err := c.NewSession()
			if err != nil {
				t.Fatalf("a second channel on a recorded connection: %v", err)
			}
			for _, s := range []*ssh.Session{first, second} {
				var stderr bytes.Buffer
				s.Stderr = &stderr
				var exitErr *ssh.ExitError
				if err := s.Run("ls -l /tmp"); !errors.As(err, &exitErr) || exitErr.ExitStatus() != 3 {
					t.Fatalf("run on a recorded channel: %v", err)
				}
				if !strings.HasPrefix(stderr.String(), recordedNotice) {
					t.Fatalf("stderr %q does not open with the recording notice", stderr.String())
				}
			}
			session := uuidText([16]byte{0x01, 0x9a})
			ids := map[string]bool{}
			for range 2 {
				select {
				case got := <-client.opens:
					if !bytes.Equal(got.cert, cert.Marshal()) || got.sessionID != session || got.id == session {
						t.Fatalf("open %+v, want the admitting certificate, session %s and its own id", got, session)
					}
					ids[got.id] = true
				case <-time.After(5 * time.Second):
					t.Fatal("a channel opened no recording")
				}
			}
			if len(ids) != 2 {
				t.Fatalf("recording ids %v, want one per channel", ids)
			}
			if len(f.launcher.requests) != 2 {
				t.Fatalf("launcher requests %d, want 2", len(f.launcher.requests))
			}
			if entries, _ := os.ReadDir(spoolDir); len(entries) > 2 {
				t.Fatalf("spool entries %v, want at most one per channel", entries)
			}
		})
	}
}

// A recorded sftp channel records its file events only: the protocol bytes
// it relays, file contents included, never become output events.
func TestSFTPRecordingHoldsFileEventsOnly(t *testing.T) {
	client := &captureClient{opens: make(chan capturedOpen, 1)}
	f, keySum, _ := recordingFixture(t, client)
	o := f.defaults()
	o.kind = "ssh"
	o.rec = &sessioncert.Rec{Policy: sessioncert.RecPolicyBestEffort, PubSHA256: keySum}
	sess, err := f.connect(t, o).NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	_, _ = stdin.Write([]byte("file contents"))
	readFor(t, stdout, "file contents")
	_, _ = stdin.Write([]byte("bye"))
	// The helper exits; the channel closes, which ends the stdout stream.
	if _, err := io.Copy(io.Discard, stdout); err != nil {
		t.Fatalf("sftp channel end: %v", err)
	}
	open := <-client.opens
	text := client.plaintext(t, open.id)
	if strings.Contains(text, "file contents") || strings.Contains(text, `"o"`) {
		t.Fatalf("the sftp recording holds output events:\n%s", text)
	}
	if !strings.Contains(text, `"f"`) {
		t.Fatalf("the sftp recording holds no file event:\n%s", text)
	}
}

// A Best effort open that fails leaves the channel running unrecorded, with
// no spool entry.
func TestBestEffortRecordingOpenFailureRunsUnrecorded(t *testing.T) {
	client := &captureClient{block: true, opens: make(chan capturedOpen, 1)}
	f, keySum, spoolDir := recordingFixture(t, client)
	f.srv.cfg.timeouts.strictOpen = 200 * time.Millisecond
	o := f.defaults()
	o.kind = "ssh"
	o.rec = &sessioncert.Rec{Policy: sessioncert.RecPolicyBestEffort, PubSHA256: keySum}
	c := f.connect(t, o)
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("channel: %v", err)
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	var exitErr *ssh.ExitError
	if err := sess.Run("ls -l /tmp"); !errors.As(err, &exitErr) || exitErr.ExitStatus() != 3 {
		t.Fatalf("run after a failed Best effort open: %v", err)
	}
	if strings.Contains(stderr.String(), recordedNotice) {
		t.Fatal("an unrecorded channel shows the recording notice")
	}
	if entries, _ := os.ReadDir(spoolDir); len(entries) != 0 {
		t.Fatalf("spool holds %v", entries)
	}
}

// An open refused as recording_not_found (the session's device was deleted
// after admission) is final: Best effort runs the channel unrecorded and
// Strict refuses it, both with no spool entry.
func TestRecordingOpenRefusedAsNotFound(t *testing.T) {
	for _, policy := range []string{sessioncert.RecPolicyBestEffort, sessioncert.RecPolicyStrict} {
		t.Run(policy, func(t *testing.T) {
			client := &captureClient{
				opens:  make(chan capturedOpen, 1),
				refuse: &recording.Refusal{Status: 404, Code: recording.CodeNotFound},
			}
			f, keySum, spoolDir := recordingFixture(t, client)
			o := f.defaults()
			o.kind = "ssh"
			o.rec = &sessioncert.Rec{Policy: policy, PubSHA256: keySum}
			c := f.connect(t, o)
			sess, err := c.NewSession()
			if err != nil {
				t.Fatalf("channel: %v", err)
			}
			if policy == sessioncert.RecPolicyStrict {
				stderr, _ := sess.StderrPipe()
				if err := sess.Start("ls -l /tmp"); err != nil {
					t.Fatalf("exec request = %v, want accepted with the refusal on the channel", err)
				}
				expectRefusal(t, sess, stderr, "localport: "+CodeRecordingUnavailable+"\r\n")
				if len(f.launcher.requests) != 0 {
					t.Fatal("a session started")
				}
			} else {
				var exitErr *ssh.ExitError
				if err := sess.Run("ls -l /tmp"); !errors.As(err, &exitErr) || exitErr.ExitStatus() != 3 {
					t.Fatalf("run after a refused Best effort open: %v", err)
				}
			}
			if len(client.opens) != 1 {
				t.Fatalf("opens %d, want 1", len(client.opens))
			}
			if entries, _ := os.ReadDir(spoolDir); len(entries) != 0 {
				t.Fatalf("spool holds %v", entries)
			}
		})
	}
}

// A Strict open that does not answer within the strictOpen timeout refuses that
// channel before its helper starts and leaves no spool entry; the connection
// stays and its next channel tries its own recording.
func TestStrictRecordingLateOpenRefusesTheChannel(t *testing.T) {
	client := &captureClient{block: true, opens: make(chan capturedOpen, 2)}
	f, keySum, spoolDir := recordingFixture(t, client)
	f.srv.cfg.timeouts.strictOpen = 200 * time.Millisecond
	o := f.defaults()
	o.kind = "ssh"
	o.rec = &sessioncert.Rec{Policy: sessioncert.RecPolicyStrict, PubSHA256: keySum}
	c := f.connect(t, o)
	for i := range 2 {
		sess, err := c.NewSession()
		if err != nil {
			t.Fatalf("channel %d: %v", i+1, err)
		}
		stderr, _ := sess.StderrPipe()
		if err := sess.Start("ls -l /tmp"); err != nil {
			t.Fatalf("channel %d: exec request = %v, want accepted with the refusal on the channel", i+1, err)
		}
		expectRefusal(t, sess, stderr, "localport: "+CodeRecordingUnavailable+"\r\n")
	}
	if len(client.opens) != 2 {
		t.Fatalf("opens %d, want one per channel", len(client.opens))
	}
	if len(f.launcher.requests) != 0 {
		t.Fatal("a session started")
	}
	if entries, _ := os.ReadDir(spoolDir); len(entries) != 0 {
		t.Fatalf("spool holds %v", entries)
	}
}

func TestUUIDText(t *testing.T) {
	var id [16]byte
	binary.BigEndian.PutUint64(id[:8], 0x0192_3456_789a_7bcd)
	binary.BigEndian.PutUint64(id[8:], 0x8123_4567_89ab_cdef)
	if got := uuidText(id); got != "01923456-789a-7bcd-8123-456789abcdef" {
		t.Fatalf("uuidText = %s", got)
	}
}

// A certificate whose window is open-ended, past int64 seconds or empty is
// refused before the window is compared with the clock.
func TestCertValidityWindowMalformed(t *testing.T) {
	f := newSSHFixture(t, nil)
	cas := f.cfg.CAKeys()
	caSigner, err := ssh.NewSignerFromKey(f.ca)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	nowU := uint64(now.Unix())
	for name, tc := range map[string]struct {
		after, before uint64
		ok            bool
	}{
		"valid":           {nowU - 30, nowU + 60, true},
		"infinity":        {nowU - 30, ssh.CertTimeInfinity, false},
		"past 1<<62":      {nowU - 30, 1<<62 + 1, false},
		"after == before": {nowU, nowU, false},
		"after > before":  {nowU + 1, nowU, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, cert := f.mint(t, f.defaults())
			cert.ValidAfter, cert.ValidBefore = tc.after, tc.before
			if err := cert.SignCert(rand.Reader, caSigner); err != nil {
				t.Fatal(err)
			}
			_, err := sessioncert.Verify(cert, testLogin, cas, f.device, 42, now)
			if tc.ok {
				if err != nil {
					t.Fatalf("Verify = %v", err)
				}
				return
			}
			if !errors.Is(err, sessioncert.ErrRefused) || !strings.Contains(err.Error(), "validity window malformed") {
				t.Fatalf("Verify = %v, want the malformed window refusal", err)
			}
		})
	}
}

// A connection's certificate is checked at admission only: after its
// ValidBefore the connection still opens channels and rekeys.
func TestAdmittedConnectionOutlivesItsCertificate(t *testing.T) {
	clock := &manualClock{}
	f := newSSHFixture(t, func(c *ServerConfig) { c.clock = clock })
	o := f.defaults()
	o.kind = "ssh" // a terminal certificate serves one channel
	signer, cert := f.mint(t, o)
	// The smallest threshold x/crypto allows: a few echoes force a key exchange.
	client, err := f.dial(t, o.serial, signer, func(c *ssh.ClientConfig) { c.RekeyThreshold = 256 })
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	clock.advance(time.Until(time.Unix(int64(cert.ValidBefore), 0)) + time.Hour)
	before := f.contexts.hostSigns.Load()
	for i := range 2 {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatalf("session %d after expiry: %v", i, err)
		}
		if err := sess.RequestPty("xterm", 24, 80, nil); err != nil {
			t.Fatalf("session %d pty-req: %v", i, err)
		}
		in, _ := sess.StdinPipe()
		out, _ := sess.StdoutPipe()
		if err := sess.Shell(); err != nil {
			t.Fatalf("session %d shell: %v", i, err)
		}
		line := strings.Repeat("x", 512)
		_, _ = in.Write([]byte(line))
		readFor(t, out, line)
		// Kept open: the connection ends with its last channel.
		defer sess.Close()
	}
	if after := f.contexts.hostSigns.Load(); after <= before {
		t.Fatalf("host signatures %d before and %d after the traffic, want a rekey after expiry", before, after)
	}
}
