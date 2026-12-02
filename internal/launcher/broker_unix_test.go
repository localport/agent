//go:build linux || darwin

package launcher

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
)

// brokerServer is a per-run launcher over h and load serving a broker until
// the test ends; it returns the child's Broker, the Server, a cancel that
// ends ServeBroker and a wait for its result.
func brokerServer(t *testing.T, h *StoreHolder, load func() (*config.LocalConfig, error)) (*Broker, *Server, context.CancelFunc, func() error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		SessionAccount: SessionAccount, LoadConfig: load, HelperPath: exe, Holder: h,
		Probe: func() Probe { return Probe{PAM: true, FullDiskAccess: FullDiskAccessDenied} },
		Log:   t.Logf,
	}
	// Set before ServeBroker, which keeps it, so admitted can register
	// admissions without racing the serving goroutine.
	s.monitor = serverMonitor(s.Keys, s.Holder, s.Log)
	parent, child, err := NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeBroker(ctx, parent) }()
	wait := sync.OnceValue(func() error { return <-done })
	b, err := BrokerOn(child)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = wait()
		s.wg.Wait()
	})
	return b, s, cancel, wait
}

// brokered is brokerServer over h with an empty device config, returning the
// child's monitor opener.
func brokered(t *testing.T, h *StoreHolder) (MonitorOpener, context.CancelFunc, func() error) {
	t.Helper()
	b, _, cancel, wait := brokerServer(t, h, testConfig(t, config.LocalDevice{}))
	return b.Open, cancel, wait
}

// Each request on the broker answers its own monitor connection to the
// holder; a link reopens through it after its connection ends; the broker's
// end stops the monitor and later requests fail.
func TestBrokerOpensAConnectionPerRequest(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	open, cancel, wait := brokered(t, h)
	a, err := open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*Monitor{a, b} {
		if _, err := m.signature(tlsRequest(k.Leaf)); err != nil {
			t.Fatalf("a signature through a brokered connection = %v", err)
		}
	}
	_ = a.Close()
	_ = b.Close()

	link := NewMonitorLink(open)
	defer link.Close()
	if _, err := link.signature(tlsRequest(k.Leaf)); err != nil {
		t.Fatal(err)
	}
	_ = link.m.Close()
	if _, err := link.signature(tlsRequest(k.Leaf)); err != nil {
		t.Fatalf("a signature after the link's connection ended = %v, want a reopened connection", err)
	}

	cancel()
	if err := wait(); err != nil {
		t.Fatalf("ServeBroker after its context ended = %v", err)
	}
	if _, err := open(context.Background()); err == nil {
		t.Fatal("the broker opened a connection after it ended")
	}
}

// The child's end closing (its exit) ends ServeBroker cleanly.
func TestBrokerEndsWhenTheChildCloses(t *testing.T) {
	h, _ := newStoreHolder(t)
	b, _, _, wait := brokerServer(t, h, testConfig(t, config.LocalDevice{}))
	_ = b.conn.Close()
	if err := wait(); err != nil {
		t.Fatalf("ServeBroker after the child's end closed = %v, want nil", err)
	}
}

// A launcher that never answers a broker request fails it ErrUnavailable
// within its timeout and closes the broker, so later requests fail at once
// instead of reading a late answer as theirs.
func TestBrokerRequestIsBounded(t *testing.T) {
	parent, child, err := NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	b, err := BrokerOn(child)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := b.Open(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open against a silent launcher = %v, want ErrUnavailable", err)
	}
	if d := time.Since(start); d < requestTimeout || d > requestTimeout+2*time.Second {
		t.Fatalf("Open failed after %v, want about %v", d, requestTimeout)
	}
	start = time.Now()
	if _, err := b.Client().Probe(context.Background()); !errors.Is(err, ErrUnavailable) || time.Since(start) > time.Second {
		t.Fatalf("Probe after the broken exchange = %v after %v, want ErrUnavailable at once", err, time.Since(start))
	}
}

// A child watching through the broker drives the launcher's lifecycle, and
// its exit (every connection it opened closes) ends it.
func TestBrokerChildExitEndsTheLifecycle(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	open, _, _ := brokered(t, h)
	links := NewDeviceLinks(open)
	if _, err := links.Watch([]WatchedDevice{{Device: k.Ref.String()}}); err != nil {
		t.Fatal(err)
	}
	if lifecycles(h) != 1 {
		t.Fatal("the child's watch started no lifecycle in the launcher")
	}
	if _, err := links.TLSSigner(k.Leaf).(crypto.MessageSigner).SignMessage(rand.Reader, tlsRequest(k.Leaf).TLS.Content, crypto.SHA256); err != nil {
		t.Fatalf("a signature through the broker = %v", err)
	}
	_ = links.Close()
	waitFor(t, "the child's exit to end the lifecycle", func() bool { return lifecycles(h) == 0 })
}

// A request past maxMonitors gets the typed refusal and no descriptor, and
// the broker keeps serving.
func TestBrokerRefusesPastTheMonitorCap(t *testing.T) {
	h, _ := newStoreHolder(t)
	open, _, _ := brokered(t, h)
	var held []*Monitor
	t.Cleanup(func() {
		for _, m := range held {
			_ = m.Close()
		}
	})
	for range maxMonitors {
		m, err := open(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, m)
	}
	_, err := open(context.Background())
	wantRefusal(t, "a connection past the cap", err, CodeMonitorLimit)
	_ = held[0].Close()
	waitFor(t, "the closed connection's slot", func() bool {
		m, err := open(context.Background())
		if err != nil {
			return false
		}
		held = append(held, m)
		return true
	})
}

// A brokered launcher connection answers a probe and refuses a monitor, which
// has its own broker request. A launcher without a status endpoint also
// refuses a status publication, which belongs to the installed launcher.
func TestBrokerConnectServesProbeOnly(t *testing.T) {
	h, _ := newStoreHolder(t)
	b, _, _, _ := brokerServer(t, h, testConfig(t, config.LocalDevice{}))
	c := b.Client()
	p, err := c.Probe(context.Background())
	if err != nil || !p.PAM || p.FullDiskAccess != FullDiskAccessDenied {
		t.Fatalf("Probe through the broker = %+v, %v; want the launcher's probe", p, err)
	}
	if _, err := c.OpenMonitor(context.Background()); err == nil {
		t.Fatal("a monitor opened over a brokered launcher connection")
	} else {
		wantRefusal(t, "a monitor over a brokered connection", err, CodeUnsupportedKind)
	}
	if _, err := c.OpenStatus(context.Background()); err == nil {
		t.Fatal("a status publication opened over a brokered launcher connection")
	} else {
		wantRefusal(t, "a status publication over a brokered connection", err, CodeUnsupportedKind)
	}
}

// A launcher knows only the contexts its own monitor admitted: through the
// broker a per-run context passes the context check (the config then refuses
// the kind), and a context from the other launcher is unknown on either side.
func TestBrokerStartsUseTheirOwnContexts(t *testing.T) {
	h, _ := newStoreHolder(t)
	load := testConfig(t, config.LocalDevice{Logins: []string{"pi"}})
	b, run, _, _ := brokerServer(t, h, load)
	installed, socket := serve(t, uint32(os.Getuid()), load, withKeys(&testKeys{keys: []HeldKey{newHeldKey(t)}}))

	own := admitted(run, terminalRequest("pi"))
	other := admitted(socket, terminalRequest("pi"))
	for _, tc := range []struct {
		name   string
		client Client
		req    Request
		code   string
	}{
		{"own context through the broker", b.Client(), own, CodeKindNotEnabled},
		{"the installed launcher's context through the broker", b.Client(), other, CodeContextUnknown},
		{"a per-run context on the installed launcher", installed, own, CodeContextUnknown},
	} {
		ours, theirs, err := SocketPair()
		if err != nil {
			t.Fatal(err)
		}
		_, err = tc.client.Start(context.Background(), tc.req, theirs)
		_ = theirs.Close()
		_ = ours.Close()
		wantRefusal(t, tc.name, err, tc.code)
	}
}

// No launcher socket takes a broker's connect request.
func TestConnectIsRefusedOnTheLauncherSocket(t *testing.T) {
	c, _ := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{}))
	conn, err := c.dial(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := sendMessage(conn, Request{V: Version, Kind: KindConnect}, nil); err != nil {
		t.Fatal(err)
	}
	resp, err := readResponse(conn)
	if err != nil || resp.Refused == nil || resp.Refused.Code != CodeBadRequest || resp.Connected {
		t.Fatalf("connect on the launcher socket = %+v, %v; want a %s refusal", resp, err, CodeBadRequest)
	}
}

// A descriptor that is not a Unix stream socket is refused as a broker.
func TestBrokerRefusesANonSocket(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := BrokerOn(r); !errors.Is(err, errNotBrokerSocket) {
		t.Fatalf("BrokerOn(pipe) = %v, want errNotBrokerSocket", err)
	}
}
