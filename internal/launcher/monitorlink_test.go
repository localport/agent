package launcher

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// Close returns while a call is in flight on the link's connection and a
// second call waits behind it; both calls then end with ErrMonitorClosed.
func TestMonitorLinkCloseReturnsWhileACallIsInFlight(t *testing.T) {
	launcherEnd, agentEnd := net.Pipe()
	t.Cleanup(func() { _ = launcherEnd.Close() })
	link := NewMonitorLink(func(context.Context) (*Monitor, error) { return newMonitor(agentEnd), nil })
	received := make(chan struct{})
	go func() {
		// Read the first request and never answer it.
		if _, err := readBodyLimit(launcherEnd, MaxMonitorMessage); err == nil {
			close(received)
		}
	}()
	leaf := newHeldKey(t).Leaf
	errs := make(chan error, 2)
	go func() { _, err := link.signature(tlsRequest(leaf)); errs <- err }()
	<-received
	go func() { _, err := link.signature(tlsRequest(leaf)); errs <- err }()
	// Let the second call reach the link while the first holds the connection.
	time.Sleep(50 * time.Millisecond)

	closed := make(chan error, 1)
	go func() { closed <- link.Close() }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked behind the call in flight")
	}
	for range 2 {
		if err := <-errs; !errors.Is(err, ErrMonitorClosed) {
			t.Fatalf("call after Close = %v, want ErrMonitorClosed", err)
		}
	}
}

// A connection opened while Close ran is closed at once and not kept.
func TestMonitorLinkClosesAConnectionOpenedAfterClose(t *testing.T) {
	_, agentEnd := net.Pipe()
	release := make(chan struct{})
	started := make(chan struct{})
	var opened *Monitor
	link := NewMonitorLink(func(context.Context) (*Monitor, error) {
		close(started)
		<-release
		opened = newMonitor(agentEnd)
		return opened, nil
	})
	errc := make(chan error, 1)
	go func() { _, err := link.monitor(); errc <- err }()
	<-started
	if err := link.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-errc; !errors.Is(err, ErrMonitorClosed) {
		t.Fatalf("open across Close = %v, want ErrMonitorClosed", err)
	}
	if !opened.ended() {
		t.Fatal("the connection opened after Close is still open")
	}
}
