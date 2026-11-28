//go:build windows

package launcher

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/identity"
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
	nonce := bytes.Repeat([]byte{1}, 32)
	sig, err := m.SignKeyFetch(key.Leaf, nonce)
	if err != nil {
		t.Fatal(err)
	}
	verifyDigest(t, "key fetch", key, identity.DeviceKeysDigest(nonce, key.Leaf.SerialNumber.Text(16)), sig)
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
	go func() { _, _ = m.SignKeyFetch(key.Leaf, make([]byte, 32)) }()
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
