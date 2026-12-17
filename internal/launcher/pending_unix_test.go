//go:build linux || darwin

package launcher

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
)

// idleConns dials n connections to path that never send a request, and waits
// until the server holds a pending slot for each. Batches stay under the
// macOS listen backlog (128), past which a connect is refused.
func idleConns(t *testing.T, s *Server, path string, n int) []*net.UnixConn {
	t.Helper()
	const batch = 32
	conns := make([]*net.UnixConn, 0, n)
	for len(conns) < n {
		for range min(batch, n-len(conns)) {
			c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			conns = append(conns, c)
		}
		waitFor(t, "a pending slot for every idle connection", func() bool { return len(s.pending) == len(conns) })
	}
	return conns
}

// wantPendingLimit fails unless err is the pending_limit refusal wrapping
// ErrUnavailable, which the agent reports as launcher_unavailable.
func wantPendingLimit(t *testing.T, what string, err error) {
	t.Helper()
	wantRefusal(t, what, err, CodePendingLimit)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%s: %v does not wrap ErrUnavailable", what, err)
	}
}

// Past maxPending connections that sent no request, the next one is refused
// pending_limit before it is closed; a slot frees once a held connection's
// request is read.
func TestServeRefusesPastThePendingCap(t *testing.T) {
	c, s := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{}))
	conns := idleConns(t, s, c.Path, maxPending)

	_, err := c.Probe(ctx(t))
	wantPendingLimit(t, "a probe past the pending cap", err)

	// A held connection sends its request: its slot frees with the read.
	if err := sendMessage(conns[0], Request{V: Version, Kind: KindProbe}, nil); err != nil {
		t.Fatal(err)
	}
	if resp, err := readResponse(conns[0]); err != nil || resp.Probe == nil {
		t.Fatalf("probe on a held connection = %+v, %v", resp, err)
	}
	waitFor(t, "the answered connection's slot", func() bool { return len(s.pending) == maxPending-1 })
	if _, err := c.Probe(ctx(t)); err != nil {
		t.Fatalf("probe after a slot freed: %v", err)
	}
}

// A held connection that never sends its request frees its slot when the
// request timeout ends it.
func TestServePendingSlotFreesAtTheRequestTimeout(t *testing.T) {
	const bound = 300 * time.Millisecond
	c, s := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{}), func(s *Server) { s.requestTimeout = bound })
	idleConns(t, s, c.Path, maxPending)
	_, err := c.Probe(ctx(t))
	wantPendingLimit(t, "a probe past the pending cap", err)
	deadline := time.Now().Add(bound + 2*time.Second)
	for len(s.pending) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d pending slots held past the request timeout", len(s.pending))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := c.Probe(ctx(t)); err != nil {
		t.Fatalf("probe after the idle connections timed out: %v", err)
	}
}

// Past maxPending brokered connections that sent no request, a connect is
// refused pending_limit on the broker stream and the broker keeps serving.
func TestBrokerRefusesPastThePendingCap(t *testing.T) {
	h, _ := newStoreHolder(t)
	b, s, _, _ := brokerServer(t, h, testConfig(t, config.LocalDevice{}))
	client := b.Client()
	held := make([]*net.UnixConn, 0, maxPending)
	for range maxPending {
		conn, err := client.dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		held = append(held, conn)
	}
	_, err := client.Probe(context.Background())
	wantPendingLimit(t, "a brokered connect past the pending cap", err)

	_ = held[0].Close()
	waitFor(t, "the closed connection's slot", func() bool { return len(s.pending) == maxPending-1 })
	if _, err := client.Probe(context.Background()); err != nil {
		t.Fatalf("probe through the broker after a slot freed: %v", err)
	}
}
