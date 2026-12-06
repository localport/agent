package launcher

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// fakeAPI answers renewals and key fetches of one device pinned to fixtureRoot
// and counts them. refuse, when set, answers every renewal 404 with that code;
// holdKeys holds each key fetch answer until it closes. A renewal's proof must
// verify with the key of the certificate it names, as the control plane does.
type fakeAPI struct {
	t        *testing.T
	ref      identity.Ref
	renews   atomic.Int32
	fetches  atomic.Int32
	version  atomic.Uint64
	refuse   atomic.Pointer[string]
	holdKeys atomic.Pointer[chan struct{}]

	mu   sync.Mutex
	from []string
}

// renewedFrom is the serial of the certificate whose key signed each renewal.
func (a *fakeAPI) renewedFrom() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.from)
}

// verifyRenewalProof checks req's signature over the renewal digest of its
// CSR with the key of its certificate, in this minute or the previous one,
// and returns that certificate's serial.
func verifyRenewalProof(req map[string]string) (string, error) {
	certBlock, _ := pem.Decode([]byte(req["cert_pem"]))
	csrBlock, _ := pem.Decode([]byte(req["csr_pem"]))
	if certBlock == nil || csrBlock == nil {
		return "", errors.New("renewal without a certificate or CSR")
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return "", err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("certificate key is %T, want ECDSA", leaf.PublicKey)
	}
	sig, err := base64.StdEncoding.DecodeString(req["signature"])
	if err != nil {
		return "", err
	}
	serial := leaf.SerialNumber.Text(16)
	minute := time.Now().Unix() / 60
	for _, bucket := range []int64{minute, minute - 1} {
		if ecdsa.VerifyASN1(pub, identity.RenewalDigest(csrBlock.Bytes, bucket, serial), sig) {
			return serial, nil
		}
	}
	return "", fmt.Errorf("the renewal proof does not verify with the key of certificate %s", serial)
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
		serial, err := verifyRenewalProof(req)
		if err != nil {
			a.t.Error(err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		a.mu.Lock()
		a.from = append(a.from, serial)
		a.mu.Unlock()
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
		if hold := a.holdKeys.Load(); hold != nil {
			select {
			case <-*hold:
			case <-r.Context().Done():
				return
			}
		}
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
	// Renewal runs once the device is watched and stores the pending
	// credential before the key set its answer carries (version 2), so read
	// the version once both landed.
	m := watchUntil(t, h, new(int), ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Pending != nil && m.Keys.Version >= 2
	})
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

// A watch that names a device with no stored credential leaves it out: no
// lifecycle starts for it, and the watched device next to it is answered.
func TestWatchLeavesOutADeviceWithNoCredential(t *testing.T) {
	h, ref, _ := renewingHolder(t)
	h.watchWait = 50 * time.Millisecond
	unknown, err := identity.ParseDeviceRef(strings.Replace(ref.String(), "gw-01", "gw-99", 1))
	if err != nil {
		t.Fatal(err)
	}
	var started []identity.Ref // written and read under h.lmu
	h.onLifeStart = func(r identity.Ref) { started = append(started, r) }
	changes, err := h.Watch(context.Background(), new(int), []WatchEntry{{Ref: unknown, Sessions: true}, {Ref: ref}})
	if err != nil || len(changes) != 1 || changes[0].Ref != ref {
		t.Fatalf("Watch = %v, %v; want only the stored device", changes, err)
	}
	h.lmu.Lock()
	got := slices.Clone(started)
	h.lmu.Unlock()
	if !slices.Equal(got, []identity.Ref{ref}) {
		t.Fatalf("lifecycles started for %v, want only %v", got, ref)
	}
}

// A watch answer carries only the changed materials one monitor message holds;
// the rest follow on later watches, and every encoded answer fits the bound.
func TestWatchAnswersFitOneMessage(t *testing.T) {
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	refs := []identity.Ref{storeDevice(t, store, "gw-01", 0x2a), storeDevice(t, store, "gw-02", 0x2b), storeDevice(t, store, "gw-03", 0x2c)}
	h := NewStoreHolder(store, t.Logf)
	t.Cleanup(h.Close)
	h.watchWait = 50 * time.Millisecond
	m, err := h.Material(refs[0])
	if err != nil {
		t.Fatal(err)
	}
	_, size, err := materialVersion(m)
	if err != nil {
		t.Fatal(err)
	}
	// Room for one material and its overhead, not two.
	h.replyBound = 2*watchEntryOverhead + size + size/2

	versions := map[identity.Ref][]byte{}
	owner := new(int)
	for answers := 1; len(versions) < len(refs); answers++ {
		if answers > len(refs) {
			t.Fatalf("%d answers delivered %d of %d devices", answers-1, len(versions), len(refs))
		}
		entries := make([]WatchEntry, 0, len(refs))
		for _, ref := range refs {
			entries = append(entries, WatchEntry{Ref: ref, Version: versions[ref]})
		}
		changes, err := h.Watch(context.Background(), owner, entries)
		if err != nil || len(changes) != 1 {
			t.Fatalf("answer %d = %d changes, %v; want one", answers, len(changes), err)
		}
		reply := MonitorReply{Watched: []WatchedMaterial{{Device: changes[0].Ref.String(), Version: changes[0].Version, Material: changes[0].Material}}}
		if b, err := json.Marshal(reply); err != nil || len(b) > h.replyBound {
			t.Fatalf("answer %d encodes to %d bytes, %v; bound %d", answers, len(b), err, h.replyBound)
		}
		versions[changes[0].Ref] = changes[0].Version
	}
}

// A credential removed under a watch ends its renewals and key refresh, and a
// later watch that still names it starts neither again.
func TestRemovedCredentialEndsItsLifecycle(t *testing.T) {
	h, ref, _ := renewingHolder(t)
	h.watchWait = 50 * time.Millisecond
	owner := new(int)
	watchUntil(t, h, owner, ref, true, func(*identity.DeviceMaterial) bool { return true })
	waitFor(t, "the key refresher to run", func() bool { return h.refresher(ref) != nil })
	if err := h.store.Remove(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Material(ref); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Material after the removal = %v, want fs.ErrNotExist", err)
	}
	if lifecycles(h) != 0 || h.refresher(ref) != nil {
		t.Fatalf("lifecycles %d after the removal, want 0", lifecycles(h))
	}
	if _, err := h.Watch(context.Background(), owner, []WatchEntry{{Ref: ref, Sessions: true}}); err != nil {
		t.Fatal(err)
	}
	if lifecycles(h) != 0 {
		t.Fatalf("a watch of the removed device started %d lifecycles, want 0", lifecycles(h))
	}
}

// RefreshKeys returns at once, a fetch shows in the material while it runs,
// and the stored set and the fetch's end reach the watch.
func TestRefreshKeysEndsInTheWatchedMaterial(t *testing.T) {
	h, ref, api := renewingHolder(t)
	owner := new(int)
	watchUntil(t, h, owner, ref, true, func(*identity.DeviceMaterial) bool { return true })
	waitFor(t, "the key refresher to run", func() bool { return h.refresher(ref) != nil })
	fetch := startedFetch(t, h, ref, 0)
	m := watchUntil(t, h, owner, ref, true, func(m *identity.DeviceMaterial) bool {
		return !m.Fetching && m.Fetched != nil && m.Fetched.Number >= fetch.Number
	})
	if api.fetches.Load() < 1 || m.Keys.Version < 3 {
		t.Fatalf("fetches %d, key set version %d; want a stored fetch", api.fetches.Load(), m.Keys.Version)
	}
	if again, err := h.RefreshKeys(ref); err != nil || again != *m.Fetched {
		t.Fatalf("RefreshKeys within the floor = %+v, %v; want the ended fetch %+v", again, err, *m.Fetched)
	}
}

// A RefreshKeys between the key refresher's start and its Run reserves Run's
// first fetch: the FetchID it answers is the fetch that then runs and ends,
// never the zero ID of a fetch that never runs.
func TestRefreshKeysBeforeTheRefresherRunsIsItsFirstFetch(t *testing.T) {
	h, ref, api := renewingHolder(t)
	held := make(chan struct{})
	release := make(chan struct{})
	h.onRefresherStart = func() {
		close(held)
		<-release
	}
	owner := new(int)
	watchUntil(t, h, owner, ref, true, func(*identity.DeviceMaterial) bool { return true })
	<-held
	fetch, err := h.RefreshKeys(ref)
	if err != nil || fetch.Number == 0 {
		close(release)
		t.Fatalf("RefreshKeys before Run = %+v, %v; want a fetch", fetch, err)
	}
	if api.fetches.Load() != 0 {
		close(release)
		t.Fatalf("fetches before Run = %d, want 0", api.fetches.Load())
	}
	close(release)
	m := watchUntil(t, h, owner, ref, true, func(m *identity.DeviceMaterial) bool {
		return m.Fetched != nil && m.Fetched.Number >= fetch.Number
	})
	if *m.Fetched != fetch || api.fetches.Load() < 1 {
		t.Fatalf("Fetched = %+v after %d fetches, want the reserved %+v", *m.Fetched, api.fetches.Load(), fetch)
	}
}

// startedFetch waits for ref's key refresher to run and returns the fetch
// RefreshKeys started. Until then RefreshKeys answers the last ended fetch, so
// after names that number and only a higher one is returned.
func startedFetch(t *testing.T, h *StoreHolder, ref identity.Ref, after uint64) identity.FetchID {
	t.Helper()
	var fetch identity.FetchID
	waitFor(t, "a key fetch to start", func() bool {
		var err error
		fetch, err = h.RefreshKeys(ref)
		return err == nil && fetch.Number > after
	})
	return fetch
}

// Key set fetches are numbered per device for the holder's life: a fetch
// started and one joined while it runs share a number, the floor path names
// the last ended fetch, the end reaches the material's Fetched, the numbers
// continue after a lifecycle restart, and an older lifecycle's fetch ending
// late does not lower Fetched.
func TestKeyFetchNumbersOutliveTheLifecycle(t *testing.T) {
	h, ref, api := renewingHolder(t)
	hold := make(chan struct{})
	api.holdKeys.Store(&hold)
	owner := new(int)
	watchUntil(t, h, owner, ref, true, func(*identity.DeviceMaterial) bool { return true })
	first := startedFetch(t, h, ref, 0)
	if first.Instance != h.instance {
		t.Fatalf("fetch %+v, want the holder's instance %d", first, h.instance)
	}
	if joined, err := h.RefreshKeys(ref); err != nil || joined != first {
		t.Fatalf("RefreshKeys while the fetch runs = %+v, %v; want %+v", joined, err, first)
	}
	close(hold)
	m := watchUntil(t, h, owner, ref, true, func(m *identity.DeviceMaterial) bool {
		return m.Fetched != nil && m.Fetched.Number >= first.Number
	})
	if *m.Fetched != first {
		t.Fatalf("Fetched = %+v, want %+v", *m.Fetched, first)
	}
	if floor, err := h.RefreshKeys(ref); err != nil || floor != first {
		t.Fatalf("RefreshKeys within the floor = %+v, %v; want the ended fetch %+v", floor, err, first)
	}

	oldEnd := h.refresher(ref).OnFetching
	h.Unwatch(owner)
	owner = new(int)
	watchUntil(t, h, owner, ref, true, func(*identity.DeviceMaterial) bool { return true })
	second := startedFetch(t, h, ref, first.Number)
	if second.Number != first.Number+1 || second.Instance != first.Instance {
		t.Fatalf("fetch after the lifecycle restart = %+v, want number %d", second, first.Number+1)
	}
	watchUntil(t, h, owner, ref, true, func(m *identity.DeviceMaterial) bool {
		return m.Fetched != nil && m.Fetched.Number >= second.Number
	})
	oldEnd(false, first.Number)
	if m, err := h.Material(ref); err != nil || m.Fetched.Number != second.Number {
		t.Fatalf("Fetched after the old lifecycle's fetch ended late = %+v, %v; want %d", m.Fetched, err, second.Number)
	}
}

// A material read that took the key set before a fetch stored its set and
// read the standing after the fetch ended names an earlier fetch, never the
// one whose set it lacks.
func TestAMaterialNamesNoFetchWhoseKeysItLacks(t *testing.T) {
	h, ref, api := renewingHolder(t)
	// The lifecycle reads material too: only the test's reader is held.
	var reader atomic.Uint64
	entered, release := make(chan struct{}), make(chan struct{})
	h.onMaterialKeys = func() {
		if id := goroutineID(); id == reader.Load() {
			close(entered)
			<-release
		}
	}
	hold := make(chan struct{})
	api.holdKeys.Store(&hold)
	owner := new(int)
	before := watchUntil(t, h, owner, ref, true, func(m *identity.DeviceMaterial) bool {
		return m.Pending != nil && m.Keys.Version >= 2
	})
	fetch := startedFetch(t, h, ref, 0)

	read := make(chan *identity.DeviceMaterial, 1)
	go func() {
		reader.Store(goroutineID())
		m, err := h.Material(ref)
		if err != nil {
			t.Errorf("Material = %v", err)
		}
		read <- m
	}()
	<-entered
	close(hold)
	waitFor(t, "the fetch to end", func() bool {
		h.lmu.Lock()
		defer h.lmu.Unlock()
		s := h.standings[ref]
		return s != nil && s.fetchEnded >= fetch.Number
	})
	close(release)
	m := <-read
	if m == nil {
		t.FailNow()
	}
	if m.Keys.Version != before.Keys.Version {
		t.Fatalf("the held read's key set version %d, want the set before the fetch, %d", m.Keys.Version, before.Keys.Version)
	}
	if m.Fetched.Number >= fetch.Number {
		t.Fatalf("material with the key set before fetch %d names fetch %d", fetch.Number, m.Fetched.Number)
	}
}

// goroutineID is the calling goroutine's number, from its stack header
// "goroutine N [".
func goroutineID() uint64 {
	buf := make([]byte, 32)
	buf = buf[:runtime.Stack(buf, false)]
	id, _ := strconv.ParseUint(string(bytes.Fields(buf)[1]), 10, 64)
	return id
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

// SE031 on the pending certificate, refused by an edge, reaches the holder
// over the device service's monitor links, and the holder renews from the
// pending key: the registrar then presents the new pending certificate.
func TestRegistrarRefusalRenewsFromThePendingKey(t *testing.T) {
	h, ref, api, _, m := renewedHolder(t)
	served := ServeInProcess(h, t.Logf)
	links := NewDeviceLinks(served.Open)
	t.Cleanup(func() {
		_ = links.Close()
		served.Close()
	})
	reg := identity.NewDeviceRegistrar(identity.NewHeldDevice(links, ref), nil)
	p, err := reg.Present()
	if err != nil || !p.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", p, err)
	}
	if retry, err := reg.Refused(context.Background(), p, "SE031"); !retry || err != nil {
		t.Fatalf("Refused(SE031) = %v, %v; want a retry", retry, err)
	}
	var again *identity.Presentation
	waitFor(t, "the renewal from the pending key", func() bool {
		again, err = reg.Present()
		return err == nil && again.Pending && again.Serial != p.Serial
	})
	// The first renewal was signed by the current key, the one after SE031 by
	// the pending key, each verified by fakeAPI.
	if from, want := api.renewedFrom(), []string{m.Current.Meta.Serial, p.Serial}; !slices.Equal(from, want) {
		t.Fatalf("renewals signed by the keys of %v, want the current then the pending certificate %v", from, want)
	}
}

// A renewal request that fails abandons the renewal in the holder, so the
// renewal lock is free at once, not at the holder's hold expiry.
func TestAFailedRenewalReleasesTheLockAtOnce(t *testing.T) {
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	ref := storeDevice(t, store, "gw-01", 0x2a)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(refusing.Close)
	h := NewStoreHolder(store, t.Logf)
	t.Cleanup(h.Close)
	r := &identity.Renewer{Device: identity.NewCustodyDevice(h, ref), Ref: ref, Client: &identity.Client{BaseURL: refusing.URL, HTTP: refusing.Client()}}
	if _, err := r.RenewOnce(context.Background()); err == nil {
		t.Fatal("the refused renewal succeeded")
	}
	h.mu.Lock()
	renewing := h.renewals[ref] != nil
	h.mu.Unlock()
	if renewing {
		t.Fatal("the holder still holds the failed renewal")
	}
	release, held, err := store.TryRenewalLock(ref)
	if err != nil || !held {
		t.Fatalf("renewal lock after the failed renewal: held=%v err=%v, want free", held, err)
	}
	release()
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

// standingOf is a copy of ref's standing, the zero one when it has none.
func standingOf(h *StoreHolder, ref identity.Ref) deviceStanding {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if s := h.standings[ref]; s != nil {
		return *s
	}
	return deviceStanding{}
}

// pendingRequest is the latest serial a RenewPending run of ref renews, and
// whether a run is recorded.
func pendingRequest(h *StoreHolder, ref identity.Ref) (string, bool) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	serial, ok := h.pendingRuns[ref]
	return serial, ok
}

// renewedHolder is renewingHolder watched by owner until its first renewal
// landed, with the material then.
func renewedHolder(t *testing.T) (*StoreHolder, identity.Ref, *fakeAPI, any, *identity.DeviceMaterial) {
	t.Helper()
	h, ref, api := renewingHolder(t)
	owner := new(int)
	m := watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Pending != nil })
	return h, ref, api, owner, m
}

// holdRenewal begins a renewal of m's current credential in h, which holds
// the device's renewal lock until it is stored or abandoned. A watch sees a
// stored renewal before StoreRenewal releases its lock, so a begin that finds
// the lock still held is retried.
func holdRenewal(t *testing.T, h *StoreHolder, m *identity.DeviceMaterial) (*x509.Certificate, []byte) {
	t.Helper()
	leaf, err := m.Current.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	var csr []byte
	waitFor(t, "the renewal lock to be free", func() bool {
		csr, err = h.BeginRenewal(leaf)
		if err != nil && !errors.Is(err, identity.ErrRenewalInProgress) {
			t.Fatal(err)
		}
		return err == nil
	})
	return leaf, csr
}

func wantWait(t *testing.T, waits <-chan bool, woke bool) {
	t.Helper()
	select {
	case got := <-waits:
		if got != woke {
			t.Fatalf("RenewPending wait reported woke=%v, want %v", got, woke)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for the RenewPending run to report woke=%v", woke)
	}
}

// A RenewPending that finds a renewal in flight waits for it to end and then
// renews from the pending key.
func TestRenewPendingWaitsOutARenewalInFlight(t *testing.T) {
	h, ref, api, owner, m := renewedHolder(t)
	waits := make(chan bool, 4)
	h.onPendingWait = func(woke bool) { waits <- woke }
	leaf, csr := holdRenewal(t, h, m)
	first := m.Pending.Meta.Serial
	if err := h.RenewPending(ref, first); err != nil {
		t.Fatal(err)
	}
	wantWait(t, waits, false)
	if err := h.AbandonRenewal(leaf, csr); err != nil {
		t.Fatal(err)
	}
	wantWait(t, waits, true)
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Pending != nil && m.Pending.Meta.Serial != first
	})
	if n := api.renews.Load(); n != 2 {
		t.Fatalf("renewals = %d, want 2", n)
	}
}

// A renewal in flight that stores a new pending credential, with no request
// for it, ends the RenewPending run without a renewal from the replaced key.
func TestRenewPendingEndsWhenTheRenewalInFlightReplacesThePending(t *testing.T) {
	h, ref, api, _, m := renewedHolder(t)
	waits := make(chan bool, 4)
	h.onPendingWait = func(woke bool) { waits <- woke }
	_, csr := holdRenewal(t, h, m)
	if err := h.RenewPending(ref, m.Pending.Meta.Serial); err != nil {
		t.Fatal(err)
	}
	wantWait(t, waits, false)
	stored, err := h.StoreRenewal(ref, renewalAnswer(t, ref, renewal{key: csrKey(t, csr), prefix: "gw-01", docRoot: fixtureRoot}))
	if err != nil {
		t.Fatal(err)
	}
	wantWait(t, waits, true)
	waitFor(t, "the RenewPending request to clear", func() bool { _, ok := pendingRequest(h, ref); return !ok })
	if n := api.renews.Load(); n != 1 {
		t.Fatalf("renewals = %d, want only the first", n)
	}
	if got, err := h.Material(ref); err != nil || got.Pending.Meta.Serial != stored.Pending.Meta.Serial {
		t.Fatalf("pending after the run = %+v, %v; want the stored renewal %s", got.Pending, err, stored.Pending.Meta.Serial)
	}
}

// A request for the new pending credential made while the run waits is
// renewed by the same run.
func TestRenewPendingRenewsTheLatestRequest(t *testing.T) {
	h, ref, api, owner, m := renewedHolder(t)
	waits := make(chan bool, 4)
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	// Before the holder's Close, which waits for the held run.
	t.Cleanup(free)
	h.onPendingWait = func(woke bool) {
		waits <- woke
		if woke {
			<-release
		}
	}
	_, csr := holdRenewal(t, h, m)
	first := m.Pending.Meta.Serial
	if err := h.RenewPending(ref, first); err != nil {
		t.Fatal(err)
	}
	wantWait(t, waits, false)
	stored, err := h.StoreRenewal(ref, renewalAnswer(t, ref, renewal{key: csrKey(t, csr), prefix: "gw-01", docRoot: fixtureRoot}))
	if err != nil {
		t.Fatal(err)
	}
	second := stored.Pending.Meta.Serial
	wantWait(t, waits, true)
	if err := h.RenewPending(ref, second); err != nil {
		t.Fatal(err)
	}
	if serial, ok := pendingRequest(h, ref); !ok || serial != second {
		t.Fatalf("request = %q, %v; want %s on the running run", serial, ok, second)
	}
	free()
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Pending != nil && m.Pending.Meta.Serial != first && m.Pending.Meta.Serial != second
	})
	if n := api.renews.Load(); n != 2 {
		t.Fatalf("renewals = %d, want the first and one from %s", n, second)
	}
}

// A removal refusal outlives the watch: a new lifecycle reports it and waits
// out its backoff before any renewal.
func TestARemovalOutlivesTheWatch(t *testing.T) {
	h, ref, api := renewingHolder(t)
	h.removedDelay = func(int) time.Duration { return time.Hour }
	backoffs := make(chan time.Duration, 4)
	h.onBackoff = func(d time.Duration) { backoffs <- d }
	code := identity.CodeDeviceUnknown
	api.refuse.Store(&code)
	owner := new(int)
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Removed != nil })
	h.Unwatch(owner)
	m := watchUntil(t, h, new(int), ref, false, func(*identity.DeviceMaterial) bool { return true })
	if m.Removed == nil || m.Removed.Serial != "2a" {
		t.Fatalf("removal after the watch restart = %+v, want the one of 2a", m.Removed)
	}
	select {
	case d := <-backoffs:
		if d < 59*time.Minute {
			t.Fatalf("backoff left %v, want about an hour", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the new lifecycle did not wait out the removal backoff")
	}
	if n := api.renews.Load(); n != 1 {
		t.Fatalf("renewals = %d, want none after the removal", n)
	}
}

// A renewal that lands during a removal backoff ends the lifecycle's wait at
// once, not when the backoff would have ended.
func TestALandedRenewalEndsTheRemovalBackoffWait(t *testing.T) {
	h, ref, _ := renewingHolder(t)
	h.setStanding(func() { h.standingLocked(ref).backoffEnd = time.Now().Add(time.Hour) })
	done := make(chan bool, 1)
	go func() { done <- h.waitRemovalBackoff(context.Background(), ref) }()
	select {
	case <-done:
		t.Fatal("the wait ended during the backoff")
	case <-time.After(50 * time.Millisecond):
	}
	h.setStanding(func() { h.standingLocked(ref).landed() })
	select {
	case live := <-done:
		if !live {
			t.Fatal("waitRemovalBackoff = false, want true with a live context")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait went on after a renewal landed")
	}
}

// A landed renewal resets the removal count: the loop's removal of the current
// serial backs off with attempt 0, a RenewPending renewal lands, and the
// RenewPending removal of the new pending serial backs off with attempt 0 again.
func TestALandedRenewalResetsTheRemovalCount(t *testing.T) {
	h, ref, api := renewingHolder(t)
	attempts := make(chan int, 4)
	h.removedDelay = func(n int) time.Duration { attempts <- n; return time.Hour }
	wantAttempt := func(what string) {
		t.Helper()
		select {
		case n := <-attempts:
			if n != 0 {
				t.Fatalf("%s backs off with attempt %d, want 0", what, n)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no removal backoff for %s", what)
		}
	}
	// A pending renewal already due, so the loop renews from the current
	// credential at once.
	cur, err := h.Material(ref)
	if err != nil {
		t.Fatal(err)
	}
	_, csr := holdRenewal(t, h, cur)
	var answer map[string]any
	if err := json.Unmarshal(renewalAnswer(t, ref, renewal{key: csrKey(t, csr), prefix: "gw-01", docRoot: fixtureRoot}), &answer); err != nil {
		t.Fatal(err)
	}
	answer["renew_after"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	stored, err := h.StoreRenewal(ref, mustMarshal(t, answer))
	if err != nil {
		t.Fatal(err)
	}
	first := stored.Pending.Meta.Serial

	code := identity.CodeDeviceUnknown
	api.refuse.Store(&code)
	owner := new(int)
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Removed != nil && m.Removed.Serial == "2a"
	})
	wantAttempt("the loop's removal of 2a")
	api.refuse.Store(nil)
	if err := h.RenewPending(ref, first); err != nil {
		t.Fatal(err)
	}
	m := watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Removed == nil && m.Pending != nil && m.Pending.Meta.Serial != first
	})
	second := m.Pending.Meta.Serial
	api.refuse.Store(&code)
	if err := h.RenewPending(ref, second); err != nil {
		t.Fatal(err)
	}
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Removed != nil && m.Removed.Serial == second
	})
	wantAttempt("the removal of " + second + " after a renewal landed")
}

// A definitive refusal outlives the watch and clears when a renewal lands.
func TestADefinitiveRefusalOutlivesTheWatch(t *testing.T) {
	h, ref, api, owner, m := renewedHolder(t)
	code := "SE100"
	api.refuse.Store(&code)
	first := m.Pending.Meta.Serial
	if err := h.RenewPending(ref, first); err != nil {
		t.Fatal(err)
	}
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Refused != nil })
	h.Unwatch(owner)
	owner = new(int)
	m = watchUntil(t, h, owner, ref, false, func(*identity.DeviceMaterial) bool { return true })
	if m.Refused == nil || m.Refused.Code != code {
		t.Fatalf("refusal after the watch restart = %+v, want %s", m.Refused, code)
	}
	api.refuse.Store(nil)
	if err := h.RenewPending(ref, first); err != nil {
		t.Fatal(err)
	}
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool {
		return m.Refused == nil && m.Pending != nil && m.Pending.Meta.Serial != first
	})
}

// A credential replaced with a new serial reports no refusal of the old one.
func TestAReplacedCredentialReportsNoOldRefusal(t *testing.T) {
	h, ref, api := renewingHolder(t)
	code := identity.CodeDeviceUnknown
	api.refuse.Store(&code)
	owner := new(int)
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Removed != nil })
	h.Unwatch(owner)
	if again := storeDevice(t, h.store, "gw-01", 0x5b); again != ref {
		t.Fatalf("re-enrolled ref %s, want %s", again, ref)
	}
	m, err := h.Material(ref)
	if err != nil {
		t.Fatal(err)
	}
	if m.Current.Meta.Serial != "5b" || m.Removed != nil {
		t.Fatalf("material of the replaced credential: serial %s, removal %+v; want 5b and none", m.Current.Meta.Serial, m.Removed)
	}
}

// Deleting a credential's files drops its standing at the next material read.
func TestADeletedCredentialDropsItsStanding(t *testing.T) {
	h, ref, api := renewingHolder(t)
	code := identity.CodeDeviceUnknown
	api.refuse.Store(&code)
	owner := new(int)
	watchUntil(t, h, owner, ref, false, func(m *identity.DeviceMaterial) bool { return m.Removed != nil })
	h.Unwatch(owner)
	if err := h.store.Remove(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Material(ref); err == nil {
		t.Fatal("Material of a removed credential succeeded")
	}
	if s := standingOf(h, ref); s.removed != nil || s.removals != 0 || !s.backoffEnd.IsZero() {
		t.Fatalf("standing after the credential was deleted = %+v, want no removal", s)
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

// A connection that ends while a watch waits ends the watch and the
// connection: without a log line when its read fails (the agent's close, the
// launcher's own side closed at shutdown, as on the in-process and Windows
// links), with one for a byte the agent sent before the answer.
func TestMonitorEndsAWatchQuietlyWhenTheConnectionCloses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		end    func(launcherEnd, agentEnd net.Conn) error
		logged bool
	}{
		{"the agent closes", func(_, agentEnd net.Conn) error { return agentEnd.Close() }, false},
		{"the launcher's side closes", func(launcherEnd, _ net.Conn) error { return launcherEnd.Close() }, false},
		{"a byte out of sequence", func(_, agentEnd net.Conn) error { _, err := agentEnd.Write([]byte{0}); return err }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, keys := newStoreHolder(t)
			ref := anyKey(keys).Ref
			var mu sync.Mutex
			var logged []string
			logf := func(format string, args ...any) {
				mu.Lock()
				defer mu.Unlock()
				logged = append(logged, fmt.Sprintf(format, args...))
			}
			svc := &monitorService{keys: h, store: h, clock: newFakeClock(), log: logf}
			launcherEnd, agentEnd := net.Pipe()
			defer agentEnd.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer launcherEnd.Close()
				svc.serve(context.Background(), launcherEnd)
			}()
			writeRaw(t, agentEnd, mustJSON(t, MonitorRequest{V: MonitorVersion, Watch: &WatchRequest{
				Devices: []WatchedDevice{{Device: ref.String(), Version: currentVersion(t, h, ref)}}}}))
			waitFor(t, "the watch to start the lifecycle", func() bool { return lifecycles(h) == 1 })
			if err := tc.end(launcherEnd, agentEnd); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection did not end")
			}
			mu.Lock()
			defer mu.Unlock()
			if (len(logged) != 0) != tc.logged {
				t.Fatalf("logged %q, want a log line %v", logged, tc.logged)
			}
		})
	}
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
