package cli

import (
	"context"
	"sync"
	"time"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
)

// Backoff of the watch after a failed exchange: 1 second doubling to 30.
const (
	watchRetryFirst = time.Second
	watchRetryMax   = 30 * time.Second
)

// deviceWatcher is the holder's watch as the run uses it
// (launcher.DeviceLinks.Watch); tests replace it.
type deviceWatcher interface {
	Watch(devices []launcher.WatchedDevice) ([]launcher.WatchedMaterial, error)
}

// deviceWatch keeps the run's devices current through one long poll to the
// holder: each answer refreshes a device's cached material and reports a new
// removal refusal. The holder renews each device and refreshes its key set
// while a watch names it, so an added or removed device takes effect at the
// next watch, within the holder's watch timeout.
type deviceWatch struct {
	link deviceWatcher

	mu      sync.Mutex
	devices map[identity.Ref]*watchedDevice
	// wake, buffered by one, starts the first watch after a device is added.
	wake chan struct{}

	cancel context.CancelFunc
	done   sync.WaitGroup
}

// watchedDevice is one device the watch names. version is the material last
// seen, removal the last reported refusal (code/serial), and enrolment the
// last one reported to onReplaced, starting with the device's own.
type watchedDevice struct {
	device     *identity.HeldDevice
	sessions   bool
	onRemoved  func(*identity.RemovedError)
	onReplaced func(enrolment string)
	version    []byte
	removal    string
	enrolment  string
}

// startDeviceWatch runs the watch over link until close.
func startDeviceWatch(link deviceWatcher) *deviceWatch {
	ctx, cancel := context.WithCancel(context.Background())
	w := &deviceWatch{link: link, devices: map[identity.Ref]*watchedDevice{}, wake: make(chan struct{}, 1), cancel: cancel}
	w.done.Go(func() { w.run(ctx) })
	return w
}

// add names device in the watch; sessions means the run serves its sessions,
// so the holder refreshes its key set. onRemoved receives each new removal
// refusal. For a session device, onReplaced receives each enrolment its
// material names other than the last one seen, starting from enrolment: the
// device was enrolled again.
func (w *deviceWatch) add(device *identity.HeldDevice, sessions bool, enrolment string, onRemoved func(*identity.RemovedError), onReplaced func(string)) {
	w.mu.Lock()
	w.devices[device.Ref()] = &watchedDevice{device: device, sessions: sessions, enrolment: enrolment, onRemoved: onRemoved, onReplaced: onReplaced}
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *deviceWatch) remove(ref identity.Ref) {
	w.mu.Lock()
	delete(w.devices, ref)
	w.mu.Unlock()
}

// close stops the watch. The caller then closes link, which ends a watch in
// flight at once (launcher.Monitor.Close), and waits for the loop with wait.
func (w *deviceWatch) close() { w.cancel() }

// wait waits for the loop to return, after close and the link's close.
func (w *deviceWatch) wait() { w.done.Wait() }

func (w *deviceWatch) run(ctx context.Context) {
	backoff := watchRetryFirst
	// named is whether the holder's last watch from this loop named a
	// device: once none is left, one empty watch ends it, so the holder
	// stops their lifecycle.
	named := false
	for {
		entries := w.entries()
		if len(entries) == 0 && !named {
			select {
			case <-ctx.Done():
				return
			case <-w.wake:
			}
			continue
		}
		changes, err := w.link.Watch(entries)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			logEventf("device watch: %v; retrying in %v", err, backoff)
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			backoff = min(2*backoff, watchRetryMax)
			continue
		}
		backoff = watchRetryFirst
		named = len(entries) > 0
		for _, ch := range changes {
			w.apply(ch)
		}
	}
}

// entries is the watch request for the devices named now.
func (w *deviceWatch) entries() []launcher.WatchedDevice {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]launcher.WatchedDevice, 0, len(w.devices))
	for ref, d := range w.devices {
		out = append(out, launcher.WatchedDevice{Device: ref.String(), Version: d.version, Sessions: d.sessions})
	}
	return out
}

// apply caches a watched device's new material and reports a removal not
// reported yet. It skips a device removed from the watch meanwhile.
func (w *deviceWatch) apply(ch launcher.WatchedMaterial) {
	ref, err := identity.ParseDeviceRef(ch.Device)
	if err != nil {
		return
	}
	w.mu.Lock()
	d := w.devices[ref]
	var report *identity.RemovedError
	replaced := ""
	if d != nil {
		d.version = ch.Version
		removal := ""
		if r := ch.Material.Removed; r != nil {
			removal = r.Code + "/" + r.Serial
			if removal != d.removal {
				report = r.RemovedErr()
			}
		}
		d.removal = removal
		// A material without an enrolment names none; it never replaces one.
		if e := ch.Material.Current.Meta.Enrolment; d.sessions && e != "" && e != d.enrolment {
			d.enrolment, replaced = e, e
		}
	}
	w.mu.Unlock()
	if d == nil {
		return
	}
	d.device.Seen(ch.Material)
	if report != nil && d.onRemoved != nil {
		d.onRemoved(report)
	}
	if replaced != "" && d.onReplaced != nil {
		d.onReplaced(replaced)
	}
}
