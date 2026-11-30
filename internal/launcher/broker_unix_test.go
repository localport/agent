//go:build linux || darwin

package launcher

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"os"
	"testing"
)

// brokered serves a broker over h and returns the child's opener.
func brokered(t *testing.T, h *StoreHolder) (MonitorOpener, *InProcess, <-chan error) {
	t.Helper()
	served := ServeInProcess(h, t.Logf)
	t.Cleanup(served.Close)
	parent, child, err := NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- served.ServeBroker(parent) }()
	open, err := BrokerOpenerOn(child)
	if err != nil {
		t.Fatal(err)
	}
	return open, served, done
}

// Each request on the broker answers its own monitor connection to the
// holder; a link reopens through it after its connection ends; the service's
// close ends the broker and later requests fail.
func TestBrokerOpensAConnectionPerRequest(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	open, served, done := brokered(t, h)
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

	served.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeBroker after the service closed = %v", err)
	}
	if _, err := open(context.Background()); err == nil {
		t.Fatal("the broker opened a connection after the service closed")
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

// A descriptor that is not a Unix stream socket is refused as a broker.
func TestBrokerOpenerRefusesANonSocket(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := BrokerOpenerOn(r); !errors.Is(err, errNotBrokerSocket) {
		t.Fatalf("BrokerOpenerOn(pipe) = %v, want errNotBrokerSocket", err)
	}
}
