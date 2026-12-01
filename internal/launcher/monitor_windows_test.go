//go:build windows

package launcher

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// serveMonitorPipe serves a launcher with key on a test pipe; clientSID, when
// set, replaces the pipe client's SID.
func serveMonitorPipe(t *testing.T, key HeldKey, clientSID func(*os.File) (*windows.SID, error)) (string, *windows.SID) {
	t.Helper()
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	s := &Server{AgentSID: me, Keys: &testKeys{keys: []HeldKey{key}}, Log: t.Logf, clientSID: clientSID}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(sctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return name, me
}

// openMonitorPipe opens a monitor with Client.OpenMonitor on the test pipe
// owned by owner.
func openMonitorPipe(t *testing.T, name string, owner *windows.SID) (*Monitor, error) {
	t.Helper()
	return Client{Path: name, owner: owner}.OpenMonitor(ctx(t))
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestMonitorOverThePipe(t *testing.T) {
	key := newHeldKey(t)
	name, me := serveMonitorPipe(t, key, nil)
	m, err := openMonitorPipe(t, name, me)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	req := tlsRequest(key.Leaf)
	sig, err := m.signature(req)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(req.TLS.Content)
	verifyDigest(t, "TLS signature", key, sum[:], sig)
}

// Serve returns at shutdown only after a monitor request in flight finished.
func TestMonitorEndsAtLauncherShutdown(t *testing.T) {
	key := newHeldKey(t)
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	keys := &blockingKeys{testKeys: &testKeys{keys: []HeldKey{key}}, entered: make(chan struct{}), release: make(chan struct{})}
	s := &Server{AgentSID: me, Keys: keys, Log: t.Logf}
	sctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(sctx, l) }()
	m, err := openMonitorPipe(t, name, me)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	go func() { _, _ = m.signature(tlsRequest(key.Leaf)) }()
	<-keys.entered
	cancel()
	select {
	case err := <-done:
		t.Fatalf("Serve returned (%v) while a monitor request was in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(keys.release)
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if n := s.monitor.openMonitors(); n != 0 {
		t.Fatalf("%d monitor connections open after Serve returned", n)
	}
}

// Over the launcher's pipe, the agent's close of its monitor ends a watch in
// flight at once on both ends: the read deadline interrupts the launcher's
// pending pipe read, the device's lifecycle stops, and shutdown does not wait
// out the watch.
func TestWatchOverThePipeEndsOnTheAgentsClose(t *testing.T) {
	h, keys := newStoreHolder(t)
	ref := anyKey(keys).Ref
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	s := &Server{AgentSID: me, Holder: h, Log: t.Logf}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(sctx, l) }()
	m, err := openMonitorPipe(t, name, me)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	watched := make(chan error, 1)
	go func() {
		_, err := m.Watch([]WatchedDevice{{Device: ref.String(), Version: currentVersion(t, h, ref)}})
		watched <- err
	}()
	waitFor(t, "the watch to start the lifecycle", func() bool { return lifecycles(h) == 1 })
	start := time.Now()
	_ = m.Close()
	select {
	case err := <-watched:
		if !errors.Is(err, ErrMonitorClosed) {
			t.Errorf("Watch after Close = %v, want ErrMonitorClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Close did not end the watch in flight")
	}
	waitFor(t, "the launcher to end the closed pipe's watch", func() bool { return lifecycles(h) == 0 })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("close and shutdown took %v, want no wait for the watch", took)
	}
}

// A pipe client whose SID is not the device service's gets no monitor.
func TestMonitorServesOnlyTheDeviceService(t *testing.T) {
	other, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	name, me := serveMonitorPipe(t, newHeldKey(t), func(*os.File) (*windows.SID, error) { return other, nil })
	if m, err := openMonitorPipe(t, name, me); err == nil {
		m.Close()
		t.Fatal("a client of another SID got a monitor")
	}
}
