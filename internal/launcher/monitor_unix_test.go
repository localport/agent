//go:build linux || darwin

package launcher

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
)

func withKeys(k KeyHolder) func(*Server) { return func(s *Server) { s.Keys = k } }

// A peer whose uid is not the agent account gets no monitor.
func TestMonitorServesOnlyTheAgentAccount(t *testing.T) {
	keys := &testKeys{keys: []HeldKey{newHeldKey(t)}}
	c, _ := serve(t, uint32(os.Getuid())+1, testConfig(t, config.LocalDevice{}), withKeys(keys))
	if _, err := c.OpenMonitor(ctx(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("OpenMonitor from another uid = %v, want ErrUnavailable", err)
	}
}

func TestMonitorWithoutKeysIsRefused(t *testing.T) {
	c, _ := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{}))
	_, err := c.OpenMonitor(ctx(t))
	wantRefusal(t, "monitor of a launcher without keys", err, CodeUnsupportedKind)
}

func TestMonitorOverTheLauncherSocket(t *testing.T) {
	key := newHeldKey(t)
	c, s := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{}), withKeys(&testKeys{keys: []HeldKey{key}}))
	var monitors []*Monitor
	for range maxMonitors {
		m, err := c.OpenMonitor(ctx(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		monitors = append(monitors, m)
	}
	nonce := bytes.Repeat([]byte{1}, 32)
	sig, err := monitors[0].SignKeyFetch(key.Leaf, nonce)
	if err != nil {
		t.Fatal(err)
	}
	verifyDigest(t, "key fetch", key, identity.DeviceKeysDigest(nonce, key.Leaf.SerialNumber.Text(16)), sig)
	_, err = c.OpenMonitor(ctx(t))
	wantRefusal(t, "monitor past the cap", err, CodeMonitorLimit)
	if err := monitors[0].Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the closed monitor's slot", func() bool { return s.monitor.openMonitors() == maxMonitors-1 })
	m, err := c.OpenMonitor(ctx(t))
	if err != nil {
		t.Fatalf("monitor after a close: %v", err)
	}
	_ = m.Close()
}

// The launcher's shutdown ends its monitor connections, and Serve returns
// only after a request in flight finished.
func TestMonitorEndsAtLauncherShutdown(t *testing.T) {
	key := newHeldKey(t)
	dir, err := os.MkdirTemp("/tmp", "lp-launcher-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	keys := &blockingKeys{testKeys: &testKeys{keys: []HeldKey{key}}, entered: make(chan struct{}), release: make(chan struct{})}
	s := &Server{AgentUID: uint32(os.Getuid()), Keys: keys, Log: t.Logf}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(sctx, ln) }()
	m, err := Client{Path: path}.OpenMonitor(ctx(t))
	if err != nil {
		cancel()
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
	s.wg.Wait()
	if _, err := m.SignKeyFetch(key.Leaf, make([]byte, 32)); !errors.Is(err, ErrMonitorClosed) {
		t.Fatalf("call after shutdown = %v, want ErrMonitorClosed", err)
	}
}
