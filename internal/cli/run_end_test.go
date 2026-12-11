package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/agent"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/session"
	"github.com/localport/agent/internal/status"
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
	// reloaded is what a reload reads as the configured devices.
	reloaded atomic.Pointer[[]config.LocalDevice]
	// board receives the run's device rows.
	board *status.Board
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
	h.reloaded.Store(&[]config.LocalDevice{d})
	reload := func() ([]config.LocalDevice, error) { return *h.reloaded.Load(), nil }
	h.board = status.NewBoard(os.Getpid())
	go func() {
		h.done <- serveDevicesOn(ctx, "test", h.home, []config.LocalDevice{d}, true, false, reload, nil, h.board)
	}()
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

// A device the watch sees enrolled again (another enrolment value) is ended
// and built again on its new credential, removed before or not; the build
// resets its state directory, so the previous enrolment's pins are gone. A
// report of the enrolment the device already serves restarts nothing.
func TestReenrolledDeviceRestartsOnAResetState(t *testing.T) {
	for _, removedFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("removed first %v", removedFirst), func(t *testing.T) {
			d := config.LocalDevice{Identity: testDeviceRef(), Enable: []config.Capability{config.CapabilityDesktop}, RDP: "127.0.0.1:3389"}
			h := serveOneDevice(t, d, true)
			tn := h.tunnel(t)
			// Read before any end is queued: the owner goroutine is idle.
			s := h.runner.served[h.ref]
			if !s.servesSessions || s.enrolment != testEnrolment {
				t.Fatalf("served device serves sessions %v with enrolment %q, want true and %q", s.servesSessions, s.enrolment, testEnrolment)
			}
			pins := filepath.Join(h.home.state.IdentityDir(h.ref), "desktop_pins.json")
			if err := os.WriteFile(pins, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if removedFirst {
				retries := h.captureRetries()
				h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: tn,
					err: &tunnel.RegistrationError{Code: identity.CodeDeviceCertRevoked, Serial: "07"}})
				removedAfter(t, retries, 0)
			}
			const next = "BBBBBBBBBBBBBBBBBBBBBA"
			metaPath := filepath.Join(h.store.Dir(h.ref), "meta.json")
			raw, err := os.ReadFile(metaPath)
			if err != nil {
				t.Fatal(err)
			}
			// Replaced as Store.Save does: the served device's credential may be
			// reading it, and on Windows that read refuses an in-place write.
			if err := security.WritePrivateFileAtomic(metaPath, bytes.ReplaceAll(raw, []byte(testEnrolment), []byte(next))); err != nil {
				t.Fatal(err)
			}
			s.onReplaced(next)
			again := h.tunnel(t)
			for deadline := time.Now().Add(5 * time.Second); again == tn; again = h.tunnel(t) {
				if time.Now().After(deadline) {
					t.Fatal("the re-enrolled device was not restarted")
				}
				time.Sleep(10 * time.Millisecond)
			}
			requireGone(t, pins)
			stamp, err := os.ReadFile(filepath.Join(h.home.state.IdentityDir(h.ref), "enrolment"))
			if err != nil || string(stamp) != next {
				t.Fatalf("state stamp = %q, %v; want %q", stamp, err, next)
			}
			// The stale report of the replaced device restarts nothing.
			s.onReplaced(next)
			h.alive(t)
			if now := h.tunnel(t); now != again {
				t.Fatal("a report for the replaced device restarted the new one")
			}
		})
	}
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

// A device whose expired certificate's renewal stands refused (AG188) stops
// and is published expired with the renewal refusal's code, which status
// describes as needing a new enrolment.
func TestExpiredUnrenewedDeviceIsPublishedExpired(t *testing.T) {
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	tn := h.tunnel(t)
	refusal := &identity.APIError{Status: http.StatusForbidden, Code: "SE042"}
	h.runner.queueEnd(deviceEnd{identifier: h.ref.Identity, tunnel: tn, err: identity.ErrExpiredNotRenewed.With(refusal, h.ref.String())})
	var row *status.Device
	for deadline := time.Now().Add(10 * time.Second); row == nil || row.State != status.StateExpired; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("row %+v, want state expired", row)
		}
		doc, err := status.Decode(h.board.Latest())
		if err != nil {
			t.Fatal(err)
		}
		for i := range doc.Devices {
			if doc.Devices[i].Identity == h.ref.Identity {
				row = &doc.Devices[i]
			}
		}
	}
	if row.Code != "SE042" || deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil {
		t.Fatalf("row %+v with the tunnel still running = %t; want code SE042 and no tunnel", row, deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil)
	}
	if text := describeRow(row); !strings.Contains(text, "enrol it again") || !strings.Contains(text, "SE042") {
		t.Fatalf("status text %q, want the re-enrol remedy and the code", text)
	}
	if _, err := h.store.Load(h.ref); err != nil {
		t.Fatalf("credential after the stop: %v, want kept", err)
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

// failSpecReads makes the first n credential reads of build fail with err and
// counts every read.
func failSpecReads(t *testing.T, n int32, err error) *atomic.Int32 {
	t.Helper()
	var reads atomic.Int32
	prev := buildDeviceSpec
	buildDeviceSpec = func(device *identity.HeldDevice, d config.LocalDevice, probe sessionProbe, logEvent func(string)) (config.DeviceSpec, error) {
		if reads.Add(1) <= n {
			return config.DeviceSpec{}, fmt.Errorf("device %s: %w", d.Identity, err)
		}
		return prev(device, d, probe, logEvent)
	}
	t.Cleanup(func() { buildDeviceSpec = prev })
	return &reads
}

// A device whose credential read finds no launcher (it starts after the
// agent, or restarts) waits and starts once the launcher answers, no reload.
func TestDeviceWaitsForALauncherThatIsNotReady(t *testing.T) {
	reads := failSpecReads(t, 2, fmt.Errorf("%w: connection refused", launcher.ErrUnavailable))
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	h.tunnel(t)
	if n := reads.Load(); n != 3 {
		t.Fatalf("%d credential reads, want 3: two waits, then the start", n)
	}
	h.alive(t)
}

// Any other credential read failure still skips the device: no retry.
func TestUnreadableCredentialIsNotRetried(t *testing.T) {
	reads := failSpecReads(t, 1, errors.New("the stored credential cannot be read"))
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	time.Sleep(2 * launcherRetryFirst)
	if n := reads.Load(); n != 1 {
		t.Fatalf("%d credential reads, want 1", n)
	}
	if deviceTunnel(h.agent.Tunnels(), h.ref.Identity) != nil {
		t.Fatal("a device whose credential cannot be read runs")
	}
	h.alive(t)
}

// A reload retries a launcher-waiting device at once.
func TestLauncherWaitingDeviceIsRetriedAtReload(t *testing.T) {
	sig := make(chan os.Signal, 1)
	prev := notifyReload
	notifyReload = func() (<-chan os.Signal, func()) { return sig, func() {} }
	t.Cleanup(func() { notifyReload = prev })
	reads := failSpecReads(t, 1<<20, fmt.Errorf("%w: connection refused", launcher.ErrUnavailable))
	serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	before := reads.Load()
	sig <- os.Interrupt // any value: the channel is the reload signal
	for deadline := time.Now().Add(launcherRetryFirst / 2); reads.Load() == before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the reload did not read the waiting device's credential again before its retry")
		}
	}
}

// heldRetry is one retry scheduled through retryAfter that never fires;
// stopped records its stop.
type heldRetry struct{ stopped atomic.Bool }

// holdRetries makes every retry the runner schedules a heldRetry sent on the
// returned channel. Set before serveOneDevice, so the first build uses it.
func holdRetries(t *testing.T) <-chan *heldRetry {
	t.Helper()
	held := make(chan *heldRetry, 16)
	prev := retryAfter
	retryAfter = func(time.Duration, func()) func() bool {
		r := &heldRetry{}
		held <- r
		return func() bool { return !r.stopped.Swap(true) }
	}
	t.Cleanup(func() { retryAfter = prev })
	return held
}

// launcherWaitingDevice serves one device whose credential reads find no
// launcher and returns its harness and the retry its first wait scheduled.
func launcherWaitingDevice(t *testing.T) (*endHarness, *heldRetry) {
	t.Helper()
	held := holdRetries(t)
	failSpecReads(t, 1<<20, fmt.Errorf("%w: connection refused", launcher.ErrUnavailable))
	h := serveOneDevice(t, config.LocalDevice{Identity: testDeviceRef()}, true)
	select {
	case r := <-held:
		return h, r
	case <-time.After(10 * time.Second):
		t.Fatal("the launcher wait scheduled no retry")
		return nil, nil
	}
}

// A reload that removes a launcher-waiting device stops its retry.
func TestReloadRemovingALauncherWaitingDeviceStopsItsRetry(t *testing.T) {
	sig := make(chan os.Signal, 1)
	prev := notifyReload
	notifyReload = func() (<-chan os.Signal, func()) { return sig, func() {} }
	t.Cleanup(func() { notifyReload = prev })
	h, retry := launcherWaitingDevice(t)
	h.reloaded.Store(&[]config.LocalDevice{})
	sig <- os.Interrupt // any value: the channel is the reload signal
	for deadline := time.Now().Add(10 * time.Second); !retry.stopped.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the reload removing the waiting device left its retry scheduled")
		}
	}
	h.alive(t)
}

// The run's end stops a launcher-waiting device's retry.
func TestRunEndStopsALauncherWaitingDevicesRetry(t *testing.T) {
	h, retry := launcherWaitingDevice(t)
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(15 * time.Second):
		t.Fatal("serveDevices did not return within 15 s of its parent ending")
	}
	h.done <- nil // the harness cleanup waits for one return
	if !retry.stopped.Load() {
		t.Fatal("the run ended with the waiting device's retry scheduled")
	}
}

// The launcher wait backs off from 1 s to 30 s, each delay in its upper quarter.
func TestLauncherRetryDelay(t *testing.T) {
	for attempt, base := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second} {
		for range 50 {
			if d := launcherRetryDelay(attempt); d > base || d <= base-base/4 {
				t.Fatalf("attempt %d: %v, want within (%v, %v]", attempt, d, base-base/4, base)
			}
		}
	}
}
