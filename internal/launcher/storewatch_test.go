package launcher

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// fakeAPI answers renewals and key fetches of one device pinned to
// fixtureRoot and counts them; refuse, when set, answers every renewal 404
// with that code.
type fakeAPI struct {
	t       *testing.T
	ref     identity.Ref
	renews  atomic.Int32
	fetches atomic.Int32
	version atomic.Uint64
	refuse  atomic.Pointer[string]
}

func (a *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/v1/devices/renew":
		a.renews.Add(1)
		if code := a.refuse.Load(); code != nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": *code, "message": "device removed"})
			return
		}
		block, _ := pem.Decode([]byte(req["csr_pem"]))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write(renewalAnswer(a.t, a.ref, renewal{key: csr.PublicKey, prefix: "gw-01", docRoot: fixtureRoot}))
	case "/v1/devices/keys":
		a.fetches.Add(1)
		nonce, err := base64.RawURLEncoding.DecodeString(req["nonce"])
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write(keySetAnswer(a.t, fixtureRoot, a.ref, nonce, a.version.Add(1)+2))
	default:
		http.NotFound(w, r)
	}
}

// renewingHolder is a StoreHolder over one device, gw-01, pinned to
// fixtureRoot and due for renewal, whose lifecycle reaches api.
func renewingHolder(t *testing.T) (*StoreHolder, identity.Ref, *fakeAPI) {
	t.Helper()
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	ref := storeDevice(t, store, "gw-01", 0x2a)
	m, err := store.Load(ref)
	if err != nil {
		t.Fatal(err)
	}
	due := time.Now().Add(-time.Minute)
	m.Meta.RenewAfter = &due
	if _, err := store.Save(context.Background(), *m); err != nil {
		t.Fatal(err)
	}
	pinDevice(t, store, ref)
	api := &fakeAPI{t: t, ref: ref}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	h := NewStoreHolder(store, t.Logf)
	h.client = &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}
	t.Cleanup(h.Close)
	return h, ref, api
}

// watchUntil watches ref until done accepts an answered material, and
// returns that material.
func watchUntil(t *testing.T, h *StoreHolder, owner any, ref identity.Ref, sessions bool, done func(*identity.DeviceMaterial) bool) *identity.DeviceMaterial {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var version []byte
	for {
		changes, err := h.Watch(ctx, owner, []WatchEntry{{Ref: ref, Version: version, Sessions: sessions}})
		if err != nil {
			t.Fatalf("Watch = %v", err)
		}
		for _, ch := range changes {
			version = ch.Version
			if done(ch.Material) {
				return ch.Material
			}
		}
	}
}

func lifecycles(h *StoreHolder) int {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	return len(h.lives)
}

// The holder renews a device only while a watch names it; the watch answers
// with the stored renewal, and the watch's end stops the lifecycle.
func TestHolderRenewsOnlyAWatchedDevice(t *testing.T) {
	h, ref, api := renewingHolder(t)
	time.Sleep(200 * time.Millisecond)
	if n := api.renews.Load(); n != 0 || lifecycles(h) != 0 {
		t.Fatalf("before any watch: %d renewals, %d lifecycles; want none", n, lifecycles(h))
	}
	owner := new(int)
	m := watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Pending != nil })
	if api.renews.Load() != 1 {
		t.Fatalf("renewals = %d, want 1", api.renews.Load())
	}
	if m.Current.Meta.Serial != "2a" {
		t.Fatalf("current %s after the renewal, want the old certificate until promotion", m.Current.Meta.Serial)
	}
	h.Unwatch(owner)
	if lifecycles(h) != 0 {
		t.Fatal("the lifecycle runs after its last watch ended")
	}
}

// A watch with the current version and no change answers empty after the
// watch timeout; a version that differs is answered at once.
func TestWatchAnswersAtOnceOrAfterItsTimeout(t *testing.T) {
	h, ref, _ := renewingHolder(t)
	h.watchWait = 50 * time.Millisecond
	ctx := context.Background()
	changes, err := h.Watch(ctx, new(int), []WatchEntry{{Ref: ref, Version: []byte("stale")}})
	if err != nil || len(changes) != 1 {
		t.Fatalf("Watch with a stale version = %v, %v; want one change at once", changes, err)
	}
	// Renewal runs once the device is watched, so read the version after it
	// landed.
	m := watchUntil(t, h, new(int), ref, false, func(m *identity.DeviceMaterial) bool { return m.Pending != nil })
	v, err := MaterialVersion(m)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	changes, err = h.Watch(ctx, new(int), []WatchEntry{{Ref: ref, Version: v}})
	if err != nil || len(changes) != 0 {
		t.Fatalf("Watch with the current version = %v, %v; want an empty answer", changes, err)
	}
	if took := time.Since(start); took < h.watchWait {
		t.Fatalf("empty answer after %v, want the watch timeout %v", took, h.watchWait)
	}
}

// RefreshKeys returns at once, a fetch shows in the material while it runs,
// and the stored set and the fetch's end reach the watch.
func TestRefreshKeysEndsInTheWatchedMaterial(t *testing.T) {
	h, ref, api := renewingHolder(t)
	owner := new(int)
	watchUntil(t, h, owner, ref, true, func(*identity.DeviceMaterial) bool { return true })
	waitFor(t, "the key refresher to run", func() bool { return h.refresher(ref) != nil })
	var fetching bool
	waitFor(t, "a refresh to start", func() bool {
		var err error
		fetching, err = h.RefreshKeys(ref)
		return err == nil && fetching || api.fetches.Load() > 0
	})
	m := watchUntil(t, h, owner, ref, true, func(m *identity.DeviceMaterial) bool { return !m.Fetching && m.Keys.Version >= 3 })
	if api.fetches.Load() < 1 || m.Keys.Version < 3 {
		t.Fatalf("fetches %d, key set version %d; want a stored fetch", api.fetches.Load(), m.Keys.Version)
	}
	if fetching, err := h.RefreshKeys(ref); err != nil || fetching {
		t.Fatalf("RefreshKeys within the floor = %v, %v; want no fetch", fetching, err)
	}
}

// RenewPending refuses a serial that is not the pending one and renews from
// the pending key otherwise, without waiting.
func TestRenewPendingRenewsFromThePendingKey(t *testing.T) {
	h, ref, api := renewingHolder(t)
	owner := new(int)
	m := watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Pending != nil })
	if err := h.RenewPending(ref, "ff"); !errors.Is(err, identity.ErrPendingChanged) {
		t.Fatalf("RenewPending of another serial = %v, want ErrPendingChanged", err)
	}
	first := m.Pending.Meta.Serial
	if err := h.RenewPending(ref, first); err != nil {
		t.Fatalf("RenewPending = %v", err)
	}
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Pending != nil && m.Pending.Meta.Serial != first
	})
	if api.renews.Load() != 2 {
		t.Fatalf("renewals = %d, want 2", api.renews.Load())
	}
}

// A renewal refused with a removal code deletes nothing and reaches the
// watched material as the removal, with the refused serial.
func TestRenewalRemovalReachesTheMaterialAndDeletesNothing(t *testing.T) {
	h, ref, api := renewingHolder(t)
	code := identity.CodeDeviceUnknown
	api.refuse.Store(&code)
	m := watchUntil(t, h, new(int), ref, false, func(m *identity.DeviceMaterial) bool { return m.Removed != nil })
	if m.Removed.Code != code || m.Removed.Serial != "2a" {
		t.Fatalf("removal %+v, want %s for serial 2a", m.Removed, code)
	}
	if _, err := h.store.Load(ref); err != nil {
		t.Fatalf("the credential after a removal refusal: %v, want it kept", err)
	}
	if removed := m.Removed.RemovedErr(); removed.Code != code || !identity.IsRemovalCode(removed.Code) {
		t.Fatalf("RemovedErr = %+v", removed)
	}
}

// currentVersion is the version of ref's material in h.
func currentVersion(t *testing.T, h *StoreHolder, ref identity.Ref) []byte {
	t.Helper()
	m, err := h.Material(ref)
	if err != nil {
		t.Fatal(err)
	}
	v, err := MaterialVersion(m)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Closing the agent's links ends a watch in flight at once on both ends: the
// agent's call returns, the launcher's watch ends with its connection and stops
// the lifecycle, and the service closes without waiting out the watch.
func TestClosingTheLinksEndsAWatchInFlight(t *testing.T) {
	h, keys := newStoreHolder(t)
	ref := anyKey(keys).Ref
	served := ServeInProcess(h, t.Logf)
	t.Cleanup(served.Close)
	links := NewDeviceLinks(served.Open)
	watched := make(chan error, 1)
	go func() {
		_, err := links.Watch([]WatchedDevice{{Device: ref.String(), Version: currentVersion(t, h, ref)}})
		watched <- err
	}()
	waitFor(t, "the watch to start the lifecycle", func() bool { return lifecycles(h) == 1 })
	start := time.Now()
	if err := links.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-watched:
		if !errors.Is(err, ErrMonitorClosed) {
			t.Fatalf("Watch after Close = %v, want ErrMonitorClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not end the watch in flight")
	}
	waitFor(t, "the launcher to end the closed connection's watch", func() bool { return lifecycles(h) == 0 })
	served.Close()
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("close took %v, want no wait for the watch", took)
	}
}

// A watch of no device answers at once and ends the owner's earlier watch.
func TestAnEmptyWatchEndsTheOwnersWatch(t *testing.T) {
	h, keys := newStoreHolder(t)
	ref := anyKey(keys).Ref
	owner := new(int)
	if _, err := h.Watch(context.Background(), owner, []WatchEntry{{Ref: ref}}); err != nil {
		t.Fatal(err)
	}
	if lifecycles(h) != 1 {
		t.Fatal("no lifecycle for the watched device")
	}
	start := time.Now()
	changes, err := h.Watch(context.Background(), owner, nil)
	if err != nil || changes != nil || time.Since(start) > time.Second {
		t.Fatalf("empty watch = %v, %v after %v; want an empty answer at once", changes, err, time.Since(start))
	}
	if lifecycles(h) != 0 {
		t.Fatal("the lifecycle runs after an empty watch")
	}
}

// Over a served connection, an empty watch answers at once and ends the
// connection's earlier watch while the connection stays open.
func TestAnEmptyWatchOverTheWireEndsTheConnectionsWatch(t *testing.T) {
	h, keys := newStoreHolder(t)
	ref := anyKey(keys).Ref
	served := ServeInProcess(h, t.Logf)
	t.Cleanup(served.Close)
	m, err := served.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	// No version: the material differs, so the watch answers at once and the
	// connection is free for the next request.
	if _, err := m.Watch([]WatchedDevice{{Device: ref.String()}}); err != nil {
		t.Fatal(err)
	}
	if lifecycles(h) != 1 {
		t.Fatal("no lifecycle for the watched device")
	}
	start := time.Now()
	changes, err := m.Watch(nil)
	if err != nil || len(changes) != 0 || time.Since(start) > time.Second {
		t.Fatalf("empty watch = %v, %v after %v; want an empty answer at once", changes, err, time.Since(start))
	}
	if lifecycles(h) != 0 {
		t.Fatal("the lifecycle runs after an empty watch on an open connection")
	}
	if _, err := m.Material(ref); err != nil {
		t.Fatalf("Material after the empty watch = %v: the connection did not stay", err)
	}
}

// A watch past the caps is refused bad_input and the connection stays.
func TestMonitorRefusesAMalformedWatch(t *testing.T) {
	m, _, k := storeMonitor(t)
	many := make([]WatchedDevice, maxWatchDevices+1)
	for i := range many {
		many[i] = WatchedDevice{Device: k.Ref.String()}
	}
	for _, tc := range []struct {
		name    string
		devices []WatchedDevice
	}{
		{"more devices than the cap", many},
		{"a version longer than a SHA-256", []WatchedDevice{{Device: k.Ref.String(), Version: make([]byte, 33)}}},
		{"a malformed device", []WatchedDevice{{Device: "not a device"}}},
	} {
		_, err := m.Watch(tc.devices)
		wantRefusal(t, tc.name, err, CodeBadInput)
	}
	if _, err := m.Material(k.Ref); err != nil {
		t.Fatalf("Material after the refusals = %v: the connection did not stay", err)
	}
}

// A byte the agent sends while its watch waits ends the connection, so a
// request is never read half-consumed after the watch answers.
func TestMonitorEndsAConnectionThatSendsDuringAWatch(t *testing.T) {
	h, keys := newStoreHolder(t)
	ref := anyKey(keys).Ref
	harness := &monitorHarness{svc: &monitorService{keys: h, store: h, clock: newFakeClock(), log: t.Logf}}
	conn, done := harness.connect(t)
	writeRaw(t, conn, mustJSON(t, MonitorRequest{V: MonitorVersion, Watch: &WatchRequest{
		Devices: []WatchedDevice{{Device: ref.String(), Version: currentVersion(t, h, ref)}}}}))
	waitFor(t, "the watch to start the lifecycle", func() bool { return lifecycles(h) == 1 })
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	wantEnded(t, "a byte during a watch", conn, done)
}

// The agent ends the connection on a watch answer naming a device the watch
// did not name or carrying a version that is not a SHA-256.
func TestMonitorClientRefusesABadWatchAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply WatchedMaterial
	}{
		{"a device not named", WatchedMaterial{Device: "01kpq7x2abcd34/device/tun12345.gw-02", Version: make([]byte, 32), Material: &identity.DeviceMaterial{}}},
		{"a short version", WatchedMaterial{Device: "01kpq7x2abcd34/device/tun12345.gw-01", Version: make([]byte, 31), Material: &identity.DeviceMaterial{}}},
		{"no material", WatchedMaterial{Device: "01kpq7x2abcd34/device/tun12345.gw-01", Version: make([]byte, 32)}},
	} {
		launcherEnd, agentEnd := net.Pipe()
		go func() {
			if _, err := readBodyLimit(launcherEnd, MaxMonitorMessage); err == nil {
				_ = writeMonitorMessage(launcherEnd, MonitorReply{Watched: []WatchedMaterial{tc.reply}})
			}
		}()
		m := newMonitor(agentEnd)
		_, err := m.Watch([]WatchedDevice{{Device: "01kpq7x2abcd34/device/tun12345.gw-01"}})
		if !errors.Is(err, ErrMonitorClosed) {
			t.Errorf("%s: Watch = %v, want the connection ended", tc.name, err)
		}
		_ = launcherEnd.Close()
	}
}

// Over the agent's links, a material request on the store link completes
// while a watch waits on the watch link, on its own connection.
func TestWatchLinkDelaysNoStoreRequest(t *testing.T) {
	h, ref, _ := renewingHolder(t)
	served := ServeInProcess(h, t.Logf)
	t.Cleanup(served.Close)
	links := NewDeviceLinks(served.Open)
	t.Cleanup(func() { _ = links.Close() })
	m, err := links.Material(ref)
	if err != nil {
		t.Fatal(err)
	}
	v, err := MaterialVersion(m)
	if err != nil {
		t.Fatal(err)
	}
	watched := make(chan error, 1)
	go func() {
		_, err := links.Watch([]WatchedDevice{{Device: ref.String(), Version: v}})
		watched <- err
	}()
	waitFor(t, "the watch to start the lifecycle", func() bool { return lifecycles(h) == 1 })
	if _, err := links.Material(ref); err != nil {
		t.Fatalf("Material while a watch waits = %v", err)
	}
	if err := <-watched; err != nil {
		t.Fatalf("Watch = %v", err)
	}
	if links.watch.m == nil || links.watch.m == links.store.m {
		t.Fatal("the watch and store requests share one connection")
	}
}
