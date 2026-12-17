package identity_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// refresherFixture is a device store, a refresher reaching srv and a fake
// clock. seed, when given, is stored as the key set before Run starts.
type refresherFixture struct {
	store *identity.Store
	clock *identity.FakeKeyClock
	r     *identity.KeyRefresher
	keys  *identity.TicketKeys
	stop  context.CancelFunc
	done  chan struct{}
}

func startKeyRefresher(t *testing.T, srv *httptest.Server, seed ...identity.TicketKey) *refresherFixture {
	t.Helper()
	return newRefresherFixture(t, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}, seed...)
}

// newRefresherFixture is startKeyRefresher with the refresher reaching the
// control plane through client.
func newRefresherFixture(t *testing.T, client *identity.Client, seed ...identity.TicketKey) *refresherFixture {
	t.Helper()
	store := identity.DeviceTicketKeys(t)
	keys := store.MustTicketKeys(identity.DeviceRef)
	// An empty seed still pins the test root, as enrolment does.
	if err := keys.Replace(context.Background(), keys.HintMark(), identity.KeySet(seed...)); err != nil {
		t.Fatal(err)
	}
	f := &refresherFixture{store: store, clock: identity.NewFakeKeyClock(), keys: keys, done: make(chan struct{})}
	device := custodyDevice(t, store, identity.DeviceRef)
	// Run reads the cached set, which the device's first Material fills.
	if _, err := device.Material(); err != nil {
		t.Fatal(err)
	}
	f.r = &identity.KeyRefresher{
		Device:  device,
		OnEvent: func(line string) { t.Log(line) },
		Client:  client,
	}
	f.r.SetClock(f.clock)
	return f
}

func (f *refresherFixture) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f.stop = cancel
	go func() {
		f.r.Run(ctx)
		close(f.done)
	}()
	t.Cleanup(func() {
		cancel()
		<-f.done
	})
}

func TestFetchDeviceKeysSendsTheCertificateAndASignedProof(t *testing.T) {
	store, key := identity.SavedDevice(t, identity.NewTestCA(t), time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	cur, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	srv := identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/devices/keys" {
			t.Errorf("request = %s %s, want POST /v1/devices/keys", r.Method, r.URL.Path)
		}
		var body struct {
			CertPEM   string `json:"cert_pem"`
			Nonce     string `json:"nonce"`
			Signature string `json:"signature"`
		}
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			t.Errorf("body: %v", err)
		}
		leaf, err := identity.LeafOf([]byte(body.CertPEM))
		if err != nil {
			t.Fatal(err)
		}
		want, _ := identity.LeafOf(cur.CertPEM)
		if !leaf.Equal(want) {
			t.Error("cert_pem is not the current certificate")
		}
		sig, err := base64.StdEncoding.DecodeString(body.Signature)
		if err != nil {
			t.Errorf("signature is not standard base64: %v", err)
		}
		nonce, err := identity.DecodeB64(body.Nonce)
		if err != nil || len(nonce) != identity.KeyFetchNonceSize {
			t.Errorf("nonce %q is not 32 bytes of unpadded base64url", body.Nonce)
		}
		if !ecdsa.VerifyASN1(&key.PublicKey, identity.DeviceKeysDigest(nonce, leaf.SerialNumber.Text(16)), sig) {
			t.Error("signature does not verify over the device keys digest")
		}
		identity.KeysHandler(new(atomic.Int32), identity.TestKeys)(w, r)
	})

	if err := fetchAndStoreKeys(t, store, cur, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	keys := store.MustTicketKeys(identity.DeviceRef)
	for _, k := range identity.TestKeys.TicketKeys {
		if _, ok := keys.Lookup(k.KID); !ok {
			t.Fatalf("the fetched key %s was not stored", k.KID)
		}
	}
	if _, _, ok := keys.RecordingKey(); ok != (identity.TestKeys.RecordingKey != "") {
		t.Fatalf("recording key stored = %v, want %v", ok, identity.TestKeys.RecordingKey != "")
	}
}

// fetchAndStoreKeys fetches cur's key set through client with a proof signed
// by a holder over store, and has the holder verify and store the answer.
func fetchAndStoreKeys(t *testing.T, store *identity.Store, cur *identity.Material, client *identity.Client) error {
	t.Helper()
	leaf, err := identity.LeafOf(cur.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	holder := newStoreHolder(t, store)
	nonce, body, err := client.FetchDeviceKeys(context.Background(), leaf, func(n []byte) ([]byte, error) { return holder.SignKeyFetch(leaf, n) })
	if err != nil {
		return err
	}
	_, err = holder.StoreKeySet(identity.DeviceRef, nonce, body)
	return err
}

// A response without a session CA key set must not reach Replace, which would
// empty the set; an empty array is a valid set.
func TestFetchDeviceKeysRefusesAResponseWithoutKeys(t *testing.T) {
	store, _ := identity.SavedDevice(t, identity.NewTestCA(t), time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	cur, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{}`, `{"key_set":null}`} {
		srv := identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		})
		if err := fetchAndStoreKeys(t, store, cur, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); !errors.Is(err, identity.ErrNoTicketKeys) {
			t.Errorf("key fetch answered %s = %v, want ErrNoTicketKeys", body, err)
		}
	}
	srv := identity.NewServer(t, identity.KeysHandler(new(atomic.Int32), identity.DeviceKeys{}))
	if err := fetchAndStoreKeys(t, store, cur, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatalf("key fetch of an empty set = %v, want it stored", err)
	}
}

func TestKeyRefresherFetchesAtStartOnlyWhenTheSetIsEmpty(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		var hits atomic.Int32
		f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk1))))
		f.run(t)
		identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))
		if hits.Load() != 1 {
			t.Fatalf("fetches = %d, want 1", hits.Load())
		}
		if _, ok := f.keys.Lookup("k1"); !ok {
			t.Fatal("the fetched set was not stored")
		}
	})
	t.Run("not empty", func(t *testing.T) {
		var hits atomic.Int32
		f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk1))), identity.Tk2)
		f.run(t)
		identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))
		if hits.Load() != 0 {
			t.Fatalf("fetches = %d, want none", hits.Load())
		}
	})
}

// Callers arriving while a fetch is in flight wait for it and get its result.
func TestRefreshNowSharesOneFetch(t *testing.T) {
	const callers = 5
	var hits atomic.Int32
	entered, release := make(chan struct{}, callers), make(chan struct{})
	f := startKeyRefresher(t, identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusForbidden)
	}), identity.Tk1)
	decided := make(chan struct{}, callers)
	f.r.SetDecided(func() { decided <- struct{}{} })
	f.run(t)
	identity.Within(t, f.clock.Armed())

	errs := make(chan error, callers)
	refresh := func() { errs <- f.r.RefreshNow(context.Background()) }
	go refresh()
	identity.Within(t, entered)
	identity.Within(t, decided)
	for range callers - 1 {
		go refresh()
	}
	for range callers - 1 {
		identity.Within(t, decided)
	}
	close(release)

	for range callers {
		var apiErr *identity.APIError
		if err := identity.Within(t, errs); !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
			t.Errorf("RefreshNow = %v, want the shared fetch's 403", err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", hits.Load())
	}
}

func TestRefreshNowFetchesAtMostOncePerFloor(t *testing.T) {
	var hits atomic.Int32
	f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk2))), identity.Tk1)
	f.run(t)
	identity.Within(t, f.clock.Armed())

	if err := f.r.RefreshNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	identity.Within(t, f.clock.Armed())
	f.clock.Advance(identity.KeyRefreshFloor - time.Second)
	if err := f.r.RefreshNow(context.Background()); err != nil {
		t.Fatalf("RefreshNow inside the floor = %v, want the last fetch's nil", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("fetches inside the floor = %d, want 1", hits.Load())
	}
	f.clock.Advance(time.Second)
	if err := f.r.RefreshNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("fetches after the floor = %d, want 2", hits.Load())
	}
}

// A caller giving up does not cancel the fetch it shares: the result is stored.
func TestRefreshNowCallerCancelLeavesTheFetchRunning(t *testing.T) {
	var hits atomic.Int32
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f := startKeyRefresher(t, identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		identity.KeysHandler(&hits, identity.KeySet(identity.Tk2))(w, r)
	}), identity.Tk1)
	f.run(t)
	identity.Within(t, f.clock.Armed())

	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() { errs <- f.r.RefreshNow(ctx) }()
	identity.Within(t, entered)
	cancel()
	if err := identity.Within(t, errs); !errors.Is(err, context.Canceled) {
		t.Fatalf("RefreshNow = %v, want context.Canceled", err)
	}
	close(release)
	identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))

	if hits.Load() != 1 {
		t.Fatalf("fetches answered = %d, want 1", hits.Load())
	}
	if _, ok := f.keys.Lookup("k2"); !ok {
		t.Fatal("the shared fetch's set was not stored")
	}
	if _, ok := f.keys.Lookup("k1"); ok {
		t.Fatal("the replaced set is still held")
	}
}

// Failures keep the set and back off 1m, 2m...; a success resets the backoff.
func TestKeyRefresherBacksOffAndASuccessResetsIt(t *testing.T) {
	var mu sync.Mutex
	script := []int{http.StatusForbidden, http.StatusForbidden, http.StatusOK, http.StatusForbidden}
	f := startKeyRefresher(t, identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		status := script[0]
		script = script[1:]
		mu.Unlock()
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		identity.KeysHandler(new(atomic.Int32), identity.KeySet(identity.Tk2))(w, r)
	}), identity.Tk1)
	f.run(t)

	d := identity.Within(t, f.clock.Armed())
	identity.AssertRefreshWait(t, d)
	f.clock.Advance(d)
	d = identity.Within(t, f.clock.Armed())
	identity.AssertBackoff(t, d, identity.MinKeyRetry)
	if _, ok := f.keys.Lookup("k1"); !ok {
		t.Fatal("a failed fetch dropped the set")
	}
	var apiErr *identity.APIError
	if err := f.r.RefreshNow(context.Background()); !errors.As(err, &apiErr) {
		t.Fatalf("RefreshNow inside the floor = %v, want the failed fetch's error", err)
	}

	f.clock.Advance(d)
	d = identity.Within(t, f.clock.Armed())
	identity.AssertBackoff(t, d, 2*identity.MinKeyRetry)

	f.clock.Advance(d)
	d = identity.Within(t, f.clock.Armed())
	identity.AssertRefreshWait(t, d)
	if _, ok := f.keys.Lookup("k2"); !ok {
		t.Fatal("the fetched set was not stored")
	}

	f.clock.Advance(d)
	identity.AssertBackoff(t, identity.Within(t, f.clock.Armed()), identity.MinKeyRetry)
}

// OnEvent runs without the refresher's lock, so it may call RefreshNow.
func TestKeyRefresherOnEventMayCallRefreshNow(t *testing.T) {
	f := startKeyRefresher(t, identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	got := make(chan error, 4)
	f.r.OnEvent = func(string) { got <- f.r.RefreshNow(context.Background()) }
	f.run(t)
	var apiErr *identity.APIError
	if err := identity.Within(t, got); !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("RefreshNow from OnEvent = %v, want the failed fetch's 403", err)
	}
}

// An unreadable ticket_keys.json holds no usable pin: the holder keeps the
// stored set and returns the file remedy, and the refresher backs off.
func TestKeyRefresherReplaceFailureBacksOffWithTheRemedy(t *testing.T) {
	var hits atomic.Int32
	f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk2))), identity.Tk1)
	f.run(t)
	identity.Within(t, f.clock.Armed())
	identity.WriteUnreadableTicketKeys(t, f.store, "malformed kid")

	err := f.r.RefreshNow(context.Background())
	if !errors.Is(err, identity.ErrTicketKeysUnreadable) || !strings.Contains(errcode.Verbose(err), identity.TicketKeysRemedy) {
		t.Fatalf("RefreshNow = %v, want ErrTicketKeysUnreadable with the remedy", err)
	}
	identity.AssertBackoff(t, identity.Within(t, f.clock.Armed()), identity.MinKeyRetry)
	if hits.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", hits.Load())
	}
}

// An unreadable ticket_keys.json at start counts as empty: Run refreshes at
// once, the holder refuses to store the answer on the file, and the backoff
// paces the retries.
func TestKeyRefresherFetchesAtStartWhenTheFileIsUnreadable(t *testing.T) {
	var hits atomic.Int32
	f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk2))))
	identity.WriteUnreadableTicketKeys(t, f.store, "malformed kid")
	f.run(t)
	identity.AssertBackoff(t, identity.Within(t, f.clock.Armed()), identity.MinKeyRetry)
	if hits.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", hits.Load())
	}
	if err := f.r.RefreshNow(context.Background()); !errors.Is(err, identity.ErrTicketKeysUnreadable) {
		t.Fatalf("RefreshNow inside the floor = %v, want the failed store's ErrTicketKeysUnreadable", err)
	}
}

// A key fetch refused with SE041 reports the refused serial to OnRemoved.
func TestKeyRefresherReportsARemovalRefusal(t *testing.T) {
	f := startKeyRefresher(t, identity.NewServer(t, identity.RefuseWith(t, http.StatusForbidden, identity.CodeDeviceCertRevoked)), identity.Tk1)
	cur, err := f.store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	removed := make(chan *identity.RemovedError, 1)
	f.r.OnRemoved = func(e *identity.RemovedError) { removed <- e }
	f.run(t)
	identity.Within(t, f.clock.Armed())
	go func() { _ = f.r.RefreshNow(context.Background()) }()
	got := identity.Within(t, removed)
	if got.Code != identity.CodeDeviceCertRevoked || got.Serial != cur.Meta.Serial {
		t.Fatalf("OnRemoved(%s, %s), want (%s, %s)", got.Code, got.Serial, identity.CodeDeviceCertRevoked, cur.Meta.Serial)
	}
}

// A hint brings the refresher's next fetch to the earliest time the floor
// allows: at once before any fetch, then keyRefreshFloor after the last start.
func TestKeyRefresherHintBringsTheNextFetchToTheFloor(t *testing.T) {
	var hits atomic.Int32
	f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk1))), identity.Tk1)
	f.run(t)
	identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))

	// With no fetch run yet the hint fetches at once; its end arms the refresh.
	f.r.Hint()
	identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))
	if hits.Load() != 1 {
		t.Fatalf("fetches = %d, want 1", hits.Load())
	}

	f.r.Hint()
	if d := identity.Within(t, f.clock.Armed()); d != identity.KeyRefreshFloor {
		t.Fatalf("after a hint inside the floor the wait is %s, want %s", d, identity.KeyRefreshFloor)
	}
}

// A hint while a fetch is in flight: that fetch does not settle it, and its
// end schedules the next fetch at the floor rather than in keyRefreshInterval.
func TestKeyRefresherHintDuringAFetchKeepsTheNextFetchAtTheFloor(t *testing.T) {
	var hits atomic.Int32
	reached, release := make(chan struct{}), make(chan struct{})
	handler := identity.KeysHandler(&hits, identity.KeySet(identity.Tk1, identity.Tk2))
	f := startKeyRefresher(t, identity.NewServer(t, func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
		<-release
		handler(w, r)
	}), identity.Tk1, identity.Tk2)
	f.run(t)
	identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))

	fetched := make(chan error, 1)
	go func() { fetched <- f.r.RefreshNow(context.Background()) }()
	identity.Within(t, reached)
	if added, err := f.keys.Hint([]string{"k1"}); err != nil || !added {
		t.Fatalf("Hint = %v, %v", added, err)
	}
	f.r.Hint()
	close(release)
	if err := identity.Within(t, fetched); err != nil {
		t.Fatal(err)
	}
	identity.AssertKIDs(t, f.keys, []string{"k2"}, []string{"k1"})
	if d := identity.Within(t, f.clock.Armed()); d != identity.KeyRefreshFloor {
		t.Fatalf("next fetch after a hinted fetch in %s, want %s", d, identity.KeyRefreshFloor)
	}
}

// A hint given before Run starts, as from a RegisterAck that arrives before
// the refresher's goroutine runs, makes Run fetch at once.
func TestKeyRefresherHintBeforeRunFetchesAtOnce(t *testing.T) {
	var hits atomic.Int32
	f := startKeyRefresher(t, identity.NewServer(t, identity.KeysHandler(&hits, identity.KeySet(identity.Tk1))), identity.Tk1)
	f.r.Hint()
	f.run(t)
	identity.AssertRefreshWait(t, identity.Within(t, f.clock.Armed()))
	if hits.Load() != 1 {
		t.Fatalf("fetches = %d, want 1 at start", hits.Load())
	}
}

// Start before Run (the holder's RefreshKeys can call it in that gap) returns
// the number of the fetch Run starts first, not a refusal.
func TestKeyRefresherStartBeforeRunIsItsFirstFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		failing := identity.RoundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, errors.New("fetch refused by the test")
		})
		f := newRefresherFixture(t, &identity.Client{BaseURL: "https://control.invalid", HTTP: &http.Client{Transport: failing}}, identity.Tk1)
		ended := make(chan uint64, 4)
		f.r.OnFetching = func(fetching bool, fetch uint64) {
			if !fetching {
				ended <- fetch
			}
		}
		n, err := f.r.Start()
		if err != nil || n == 0 {
			t.Fatalf("Start before Run = %d, %v, want a fetch number", n, err)
		}
		waited := make(chan error, 1)
		go func() { waited <- f.r.RefreshNow(context.Background()) }()
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatalf("fetches before Run = %d, want 0", calls.Load())
		}
		f.run(t)
		if got := <-ended; got != n {
			t.Fatalf("first fetch ended = %d, want the reserved %d", got, n)
		}
		if err := <-waited; err == nil {
			t.Fatal("a RefreshNow before Run did not wait for the reserved fetch's failure")
		}
		if calls.Load() == 0 {
			t.Fatal("Run did not start the reserved fetch")
		}
	})
}

// Run does not return on cancel until its fetch ends. The transport ignores the
// request's context, so the fetch outlives the cancel until released.
func TestKeyRefresherRunJoinsItsFetchOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		held := identity.RoundTripFunc(func(*http.Request) (*http.Response, error) {
			close(entered)
			<-release
			return nil, errors.New("fetch released after Run's cancel")
		})
		f := newRefresherFixture(t, &identity.Client{BaseURL: "https://control.invalid", HTTP: &http.Client{Transport: held}}, identity.Tk1)
		f.run(t)
		// Cleanups run last in, first out: a failed test releases the fetch
		// before f.run's cleanup waits for Run.
		releaseFetch := sync.OnceFunc(func() { close(release) })
		t.Cleanup(releaseFetch)
		<-f.clock.Armed()

		errs := make(chan error, 1)
		go func() { errs <- f.r.RefreshNow(context.Background()) }()
		<-entered
		f.stop()
		synctest.Wait()
		select {
		case <-f.done:
			t.Fatal("Run returned while its fetch was in flight")
		default:
		}

		releaseFetch()
		<-f.done
		if err := <-errs; err == nil {
			t.Fatal("the fetch cut short by Run's cancel reported success")
		}
		if f.r.FetchInFlight() {
			t.Fatal("Run returned with a fetch in flight")
		}
		if err := f.r.RefreshNow(context.Background()); !errors.Is(err, identity.ErrKeyRefresherStopped) {
			t.Fatalf("RefreshNow after Run = %v, want ErrKeyRefresherStopped", err)
		}
	})
}
