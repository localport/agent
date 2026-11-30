package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/localport/agent/internal/agent"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/session"
	"github.com/localport/agent/internal/tunnel"
)

// endHarness serves one stored device as the service does (reload set), its
// edge a closed address so the tunnel keeps retrying, and hands the test the
// runner and agent.
type endHarness struct {
	store  *identity.Store
	home   deviceHome
	ref    identity.Ref
	runner *deviceRunner
	agent  *agent.Agent
	cancel context.CancelFunc
	done   chan error
}

func serveOneDevice(t *testing.T, d config.LocalDevice, storeIt bool) *endHarness {
	t.Helper()
	edge := closedAddr(t)
	prev := resolveEdge
	resolveEdge = func(string) string { return edge }
	t.Cleanup(func() { resolveEdge = prev })

	base := t.TempDir()
	h := &endHarness{store: &identity.Store{Root: filepath.Join(base, "identity"), Base: base, BaseChosen: true}, ref: d.Identity, done: make(chan error, 1)}
	if storeIt {
		storeDevice(t, h.store, h.ref, "http://"+closedAddr(t))
	}
	h.home = custodyHome(t, testHome(t, h.store))
	serving := make(chan struct{})
	runnerServing = func(r *deviceRunner, a *agent.Agent) {
		h.runner, h.agent = r, a
		close(serving)
	}
	t.Cleanup(func() { runnerServing = nil })

	var ctx context.Context
	ctx, h.cancel = context.WithCancel(context.Background())
	reload := func() ([]config.LocalDevice, error) { return []config.LocalDevice{d}, nil }
	go func() { h.done <- serveDevices(ctx, "test", h.home, []config.LocalDevice{d}, true, false, reload) }()
	select {
	case <-serving:
	case err := <-h.done:
		t.Fatalf("serveDevices returned %v before serving", err)
	case <-time.After(15 * time.Second):
		t.Fatal("serveDevices did not serve within 15 s")
	}
	t.Cleanup(func() {
		h.cancel()
		select {
		case <-h.done:
		case <-time.After(15 * time.Second):
			t.Error("serveDevices did not return within 15 s of its parent ending")
		}
	})
	return h
}

// tunnel is the device's running tunnel, waited for.
func (h *endHarness) tunnel(t *testing.T) *tunnel.Tunnel {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if tn := deviceTunnel(h.agent.Tunnels(), h.ref.Identity); tn != nil {
			return tn
		}
		if time.Now().After(deadline) {
			t.Fatal("the device tunnel did not start")
		}
	}
}

// alive fails the test when serveDevices has returned.
func (h *endHarness) alive(t *testing.T) {
	t.Helper()
	select {
	case err := <-h.done:
		t.Fatalf("serveDevices returned %v; the service must keep running", err)
	case <-time.After(100 * time.Millisecond):
	}
}

// scheduledRetry is one registration retry the runner scheduled.
type scheduledRetry struct {
	delay time.Duration
	run   func()
}

// captureRetries makes the runner hand its registration retries to the
// returned channel instead of a timer. Set before the end is queued, which
// orders it before the owner goroutine reads it.
func (h *endHarness) captureRetries() <-chan scheduledRetry {
	retries := make(chan scheduledRetry, 4)
	h.runner.after = func(d time.Duration, f func()) func() bool {
		retries <- scheduledRetry{d, f}
		return func() bool { return true }
	}
	return retries
}

// removedAfter waits for the retry scheduled after a removal and checks its
// delay is the hibernation backoff of attempt.
func removedAfter(t *testing.T, retries <-chan scheduledRetry, attempt int) scheduledRetry {
	t.Helper()
	select {
	case r := <-retries:
		base := min(5*time.Minute<<attempt, time.Hour)
		if r.delay > base || r.delay < base-base/4 {
			t.Fatalf("retry %d in %v, want within (%v, %v]", attempt, r.delay, base-base/4, base)
		}
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the removal scheduled no retry")
		return scheduledRetry{}
	}
}

func testDeviceRef() identity.Ref {
	return identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}
}

// The service keeps running with no device that can start and waits for a
// reload. A foreground run refuses (TestRunRefusesWhenNoDeviceCanStart).
func TestServiceIdlesWithNoDeviceThatCanStart(t *testing.T) {
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, false)
	h.alive(t)
	if n := len(h.agent.Tunnels()); n != 0 {
		t.Fatalf("%d tunnels run with no credential", n)
	}
}

// A removal refusal (SE018) of the device's tunnel stops the device, releases
// its sessions lock and deletes nothing (credential kept, recordings still
// accepted). A registration retry on the hibernation backoff serves it again;
// a second removal doubles the delay.
func TestRemovedDeviceKeepsItsCredentialAndRetries(t *testing.T) {
	d := config.LocalDevice{Identity: testDeviceRef(), Enable: []config.Capability{config.CapabilityDesktop}, RDP: "127.0.0.1:3389"}
	h := serveOneDevice(t, d, true)
	tn := h.tunnel(t)
	retries := h.captureRetries()
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: tn,
		err: &tunnel.RegistrationError{Code: identity.CodeDeviceUnknown, Serial: "07"}})
	first := removedAfter(t, retries, 0)
	if deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil {
		t.Fatal("the removed device's tunnel still runs")
	}
	lockDir, err := h.home.state.EnsureIdentityDir(h.ref)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := session.LockSessions(lockDir)
	if err != nil {
		t.Fatalf("sessions lock of the removed device: %v, want it released", err)
	}
	_ = lock.Close()
	if _, err := h.store.Load(h.ref); err != nil {
		t.Fatalf("credential after removal: %v, want kept", err)
	}
	if !h.runner.isConfigured(h.ref.Identity) {
		t.Fatal("the uploader rejects the removed device's recordings")
	}
	h.alive(t)

	first.run()
	again := h.tunnel(t)
	if again == tn {
		t.Fatal("the retry did not start the device again")
	}
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: again,
		err: &tunnel.RegistrationError{Code: identity.CodeDeviceCertRevoked, Serial: "07"}})
	removedAfter(t, retries, 1)
}

// A removal the renewer or key refresher reports (no tunnel in the end) also
// stops the device's tunnel, keeps its credential and schedules a retry.
func TestRemovalFromRenewalMarksTheDeviceRemoved(t *testing.T) {
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	h.tunnel(t)
	retries := h.captureRetries()
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity,
		err: &identity.RemovedError{Code: identity.CodeDeviceCertRevoked, Serial: "07", Err: errors.New("revoked")}})
	removedAfter(t, retries, 0)
	if deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil {
		t.Fatal("the removed device's tunnel still runs")
	}
	if _, err := h.store.Load(h.ref); err != nil {
		t.Fatalf("credential after removal: %v, want kept", err)
	}
	h.alive(t)
}

// A reload retries a removed device at once; the retry scheduled before it
// then does nothing.
func TestRemovedDeviceIsRetriedAtReload(t *testing.T) {
	sig := make(chan os.Signal, 1)
	prev := notifyReload
	notifyReload = func() (<-chan os.Signal, func()) { return sig, func() {} }
	t.Cleanup(func() { notifyReload = prev })
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	tn := h.tunnel(t)
	retries := h.captureRetries()
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: tn,
		err: &tunnel.RegistrationError{Code: identity.CodeDeviceUnknown, Serial: "07"}})
	stale := removedAfter(t, retries, 0)
	sig <- os.Interrupt // any value: the channel is the reload signal
	again := h.tunnel(t)
	if again == tn {
		t.Fatal("reload kept the ended tunnel")
	}
	stale.run()
	// A restart replaces the tunnel within milliseconds of the retry.
	time.Sleep(200 * time.Millisecond)
	if tunnels := h.agent.Tunnels(); len(tunnels) != 1 || tunnels[0] != again {
		t.Fatalf("%d tunnels after a retry scheduled before the reload, want the reloaded one alone", len(tunnels))
	}
	h.alive(t)
}

// Any other refusal for good (SE031 not pending) parks the device: its tunnel
// stops and nothing is deleted.
func TestRefusedDeviceIsParked(t *testing.T) {
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	tn := h.tunnel(t)
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: tn,
		err: &tunnel.RegistrationError{Code: "SE031", Serial: "07"}})
	for deadline := time.Now().Add(10 * time.Second); deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the parked device's tunnel still runs")
		}
	}
	h.alive(t)
	if _, err := h.store.Load(h.ref); err != nil {
		t.Fatalf("credential after parking: %v, want kept", err)
	}
}

// A device parked by a refusal that carried no code is retried at reload, as
// any parked device is.
func TestCodelessParkedDeviceIsRetriedAtReload(t *testing.T) {
	sig := make(chan os.Signal, 1)
	prev := notifyReload
	notifyReload = func() (<-chan os.Signal, func()) { return sig, func() {} }
	t.Cleanup(func() { notifyReload = prev })
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	tn := h.tunnel(t)
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: tn, err: errors.New("refused without a code")})
	for deadline := time.Now().Add(10 * time.Second); deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the parked device's tunnel still runs")
		}
	}
	sig <- os.Interrupt // any value: the channel is the reload signal
	if again := h.tunnel(t); again == tn {
		t.Fatal("reload kept the ended tunnel")
	}
	h.alive(t)
}
