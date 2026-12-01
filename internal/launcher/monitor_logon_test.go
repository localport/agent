package launcher

import (
	"context"
	"crypto/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/prelude"
)

// fakeToken is a logon token whose duplicates are distinct handle values.
type fakeToken struct {
	dups   atomic.Int32
	closed atomic.Bool
}

func (f *fakeToken) Duplicate() (uintptr, error) { return uintptr(100 + f.dups.Add(1)), nil }

func (f *fakeToken) Close() error {
	f.closed.Store(true)
	return nil
}

// fakeLogon accepts the password "s3cret", recording each login it logs on,
// and refuses any other password as the OS refuses a wrong one.
type fakeLogon struct {
	mu     sync.Mutex
	logins []string
	tokens []*fakeToken
}

func (f *fakeLogon) logon(login string, password []byte) (LogonToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins = append(f.logins, login)
	if string(password) != "s3cret" {
		return nil, Refusal(CodeAccountRefused)
	}
	tok := &fakeToken{}
	f.tokens = append(f.tokens, tok)
	return tok, nil
}

// A logon on an admitted context logs the admitted login on, a refused one
// leaves the context open for another, and each helper start then gets its
// own duplicate of the token until the context ends, which closes it.
func TestMonitorLogon(t *testing.T) {
	h := newMonitorHarness(t)
	fl := &fakeLogon{}
	h.svc.logon = fl.logon
	m := h.monitor(t)
	c, _, name := h.admitted(t, m, h.mint(t, nil))
	start := Request{Kind: KindTerminal, Device: h.key.Ref.String(), Login: "alice", Context: name}

	wantRefusal(t, "wrong password", c.Logon([]byte("wrong")), CodeAccountRefused)
	if err := c.Logon([]byte("s3cret")); err != nil {
		t.Fatalf("logon after a refused one: %v", err)
	}
	if len(fl.logins) != 2 || fl.logins[0] != "alice" || fl.logins[1] != "alice" {
		t.Fatalf("logged on %q, want the admitted login twice", fl.logins)
	}
	first, err := h.svc.checkStart(start)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.svc.checkStart(start)
	if err != nil {
		t.Fatal(err)
	}
	if first == 0 || first == second {
		t.Fatalf("starts got tokens %d and %d, want two distinct duplicates", first, second)
	}
	if err := c.End(); err != nil {
		t.Fatal(err)
	}
	if !fl.tokens[0].closed.Load() {
		t.Fatal("the context's end left its token open")
	}
	tok, err := h.svc.checkStart(start)
	wantRefusal(t, "start after the context's end", err, CodeContextUnknown)
	if tok != 0 {
		t.Fatalf("a refused start got token %d", tok)
	}
}

// A second logon after a token, and a logon before admission, end the
// connection; the connection's close ends the context and closes its token.
func TestMonitorLogonOutOfSequence(t *testing.T) {
	h := newMonitorHarness(t)
	fl := &fakeLogon{}
	h.svc.logon = fl.logon

	m := h.monitor(t)
	c, _, _ := h.admitted(t, m, h.mint(t, nil))
	if err := c.Logon([]byte("s3cret")); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, "second logon", c.Logon([]byte("s3cret")), m)
	waitFor(t, "the closed connection's token to close", fl.tokens[0].closed.Load)

	m = h.monitor(t)
	early, err := m.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	wantClosed(t, "logon before admission", early.Logon([]byte("s3cret")), m)
	if len(fl.logins) != 1 {
		t.Fatalf("logons %q: an out-of-sequence logon reached the logon function", fl.logins)
	}
}

// A launcher without a logon function (Unix) refuses a logon and keeps the connection.
func TestMonitorLogonUnsupported(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	c, _ := h.openContext(t, m)
	wantRefusal(t, "logon without a logon function", c.Logon([]byte("s3cret")), CodeUnsupportedKind)
	if _, err := c.HostSigner().Sign(rand.Reader, make([]byte, 32)); err != nil {
		t.Fatalf("host signature after the refusal: %v", err)
	}
}

// A logon whose password trailer is malformed or missing ends the connection
// before the request is handled.
func TestMonitorLogonTrailer(t *testing.T) {
	h := newMonitorHarness(t)
	fl := &fakeLogon{}
	h.svc.logon = fl.logon
	for _, tc := range []struct {
		name    string
		trailer func(net.Conn)
	}{
		{"empty password", func(conn net.Conn) { writeRaw(t, conn, nil) }},
		{"no trailer", func(conn net.Conn) { _ = conn.Close() }},
	} {
		conn, done := h.connect(t)
		writeRaw(t, conn, mustJSON(t, MonitorRequest{V: MonitorVersion, Logon: &LogonRequest{Context: 1}}))
		tc.trailer(conn)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the connection is still served", tc.name)
		}
	}
	if len(fl.logins) != 0 {
		t.Fatalf("logons %q reached the logon function", fl.logins)
	}
}

// A monitor connection carries one context: a second is refused, so no
// connection's request waits behind another connection's.
func TestMonitorOneContextPerConnection(t *testing.T) {
	h := newMonitorHarness(t)
	m := h.monitor(t)
	if _, err := m.OpenContext(h.key.Leaf); err != nil {
		t.Fatal(err)
	}
	_, err := m.OpenContext(h.key.Leaf)
	wantRefusal(t, "second context on one connection", err, CodeContextLimit)
}

// Each context SessionMonitors opens has a monitor connection of its own: a
// logon that waits in the launcher delays no other connection's requests,
// and End closes the context's connection.
func TestSessionMonitorsOwnConnections(t *testing.T) {
	h := newMonitorHarness(t)
	release := make(chan struct{})
	entered := make(chan struct{})
	h.svc.logon = func(string, []byte) (LogonToken, error) {
		close(entered)
		<-release
		return &fakeToken{}, nil
	}
	var mu sync.Mutex
	var served []<-chan struct{}
	p := NewSessionMonitors(func(context.Context) (*Monitor, error) {
		conn, done := h.connect(t)
		mu.Lock()
		served = append(served, done)
		mu.Unlock()
		return newMonitor(conn), nil
	})
	t.Cleanup(func() { _ = p.Close() })

	slow, err := p.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	cl := h.mint(t, nil)
	hello, key, handle := cl.hello(t), agentKey(t), make([]byte, prelude.HandleLen)
	nonce, _, err := slow.SignHelloReply(hello, key, handle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slow.Admit(cl.finish(t, hello, hostKey(t, h.key), nonce, key, handle), testSerial); err != nil {
		t.Fatal(err)
	}
	logon := make(chan error, 1)
	go func() { logon <- slow.Logon([]byte("s3cret")) }()
	<-entered

	other, err := p.OpenContext(h.key.Leaf)
	if err != nil {
		t.Fatalf("context while another connection's logon waits: %v", err)
	}
	if _, _, err := other.SignHelloReply(h.mint(t, nil).hello(t), key, handle); err != nil {
		t.Fatalf("hello reply while another connection's logon waits: %v", err)
	}
	close(release)
	if err := <-logon; err != nil {
		t.Fatalf("the waiting logon: %v", err)
	}

	if err := other.End(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	otherServed := served[1]
	mu.Unlock()
	select {
	case <-otherServed:
	case <-time.After(5 * time.Second):
		t.Fatal("End left the context's monitor connection open")
	}
	if n := h.openContexts(); n != 1 {
		t.Fatalf("%d contexts open after one End, want 1", n)
	}
}
