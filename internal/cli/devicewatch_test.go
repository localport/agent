package cli

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
)

// recordingWatcher answers each watch empty after a short wait and records
// how many devices it named.
type recordingWatcher struct {
	mu    sync.Mutex
	calls []int
}

func (w *recordingWatcher) Watch(devices []launcher.WatchedDevice) ([]launcher.WatchedMaterial, error) {
	time.Sleep(5 * time.Millisecond)
	w.mu.Lock()
	w.calls = append(w.calls, len(devices))
	w.mu.Unlock()
	return nil, nil
}

func (w *recordingWatcher) snapshot() []int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]int(nil), w.calls...)
}

// A watched removal refusal of the pending credential reaches the device
// once, with the pending serial.
func TestDeviceWatchReportsAPendingRemovalOnce(t *testing.T) {
	ref := identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}
	var reports []*identity.RemovedError
	w := &deviceWatch{devices: map[identity.Ref]*watchedDevice{ref: {
		device:    identity.NewHeldDevice(nil, ref),
		onRemoved: func(e *identity.RemovedError) { reports = append(reports, e) },
	}}}
	ch := launcher.WatchedMaterial{Device: ref.String(), Version: make([]byte, 32), Material: &identity.DeviceMaterial{
		Current: identity.DeviceCert{Meta: identity.Meta{Serial: "2a"}},
		Pending: &identity.DeviceCert{Meta: identity.Meta{Serial: "5b"}},
		Removed: &identity.Refusal{Status: 404, Code: identity.CodeDeviceUnknown, Serial: "5b"},
	}}
	w.apply(ch)
	w.apply(ch)
	if len(reports) != 1 || reports[0].Serial != "5b" || reports[0].Code != identity.CodeDeviceUnknown {
		t.Fatalf("removal reports = %+v, want one for the pending serial 5b", reports)
	}
}

// A new enrolment of a device that serves sessions reaches it once; the
// enrolment it was built with, a renewal (same enrolment, another serial)
// and a device without sessions report nothing.
func TestDeviceWatchReportsANewEnrolmentOnce(t *testing.T) {
	const built, next = "AAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBA"
	withSessions := identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}
	without := identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-02"}
	var reports []string
	report := func(e string) { reports = append(reports, e) }
	w := &deviceWatch{devices: map[identity.Ref]*watchedDevice{
		withSessions: {device: identity.NewHeldDevice(nil, withSessions), sessions: true, enrolment: built, onReplaced: report},
		without:      {device: identity.NewHeldDevice(nil, without), enrolment: built, onReplaced: report},
	}}
	material := func(ref identity.Ref, serial, enrolment string) launcher.WatchedMaterial {
		return launcher.WatchedMaterial{Device: ref.String(), Version: make([]byte, 32), Material: &identity.DeviceMaterial{
			Current: identity.DeviceCert{Meta: identity.Meta{Serial: serial, Enrolment: enrolment}},
		}}
	}
	w.apply(material(withSessions, "2a", built))
	w.apply(material(withSessions, "2b", built))
	// A material without an enrolment changes nothing: the next one with
	// the same enrolment is not a replacement.
	w.apply(material(withSessions, "2c", ""))
	w.apply(material(withSessions, "2d", built))
	w.apply(material(withSessions, "3a", next))
	w.apply(material(withSessions, "3b", next))
	w.apply(material(without, "3a", next))
	if len(reports) != 1 || reports[0] != next {
		t.Fatalf("enrolment reports = %q, want one of %q", reports, next)
	}
}

// Once the last device leaves the watch, the loop sends one watch of no
// device, which ends the holder's lifecycle for it, and then waits for the
// next device instead of watching.
func TestDeviceWatchSendsAnEmptyWatchAfterTheLastDevice(t *testing.T) {
	rec := &recordingWatcher{}
	w := startDeviceWatch(rec)
	defer func() { w.close(); w.wait() }()
	ref := identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}
	w.add(identity.NewHeldDevice(nil, ref), false, "", nil, nil)
	waitUntil(t, "a watch naming the device", func() bool {
		calls := rec.snapshot()
		return len(calls) > 0 && calls[len(calls)-1] == 1
	})
	w.remove(ref)
	waitUntil(t, "a watch of no device", func() bool {
		calls := rec.snapshot()
		return len(calls) > 0 && calls[len(calls)-1] == 0
	})
	n := len(rec.snapshot())
	time.Sleep(50 * time.Millisecond)
	if after := rec.snapshot(); len(after) != n {
		t.Fatalf("watches after the empty one: %v, want none until a device is added", after[n:])
	}
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for !done() {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		case <-time.After(time.Millisecond):
		}
	}
}
