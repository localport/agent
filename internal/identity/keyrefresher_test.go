package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeKeyClock is a keyClock whose time moves only on Advance. Every armed
// timer's duration is sent on armed, so a test knows when Run is waiting.
type fakeKeyClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeKeyTimer
	armed  chan time.Duration
}

type fakeKeyTimer struct {
	at   time.Time
	c    chan time.Time
	done bool
}

func newFakeKeyClock() *fakeKeyClock {
	return &fakeKeyClock{now: time.Unix(1_800_000_000, 0), armed: make(chan time.Duration, 256)}
}

func (c *fakeKeyClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeKeyClock) NewTimer(d time.Duration) (<-chan time.Time, func() bool) {
	c.mu.Lock()
	t := &fakeKeyTimer{at: c.now.Add(d), c: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	c.mu.Unlock()
	c.armed <- d
	return t.c, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.done
		t.done = true
		return was
	}
}

// Advance moves the clock and fires every timer now due.
func (c *fakeKeyClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if !t.done && !t.at.After(c.now) {
			t.done = true
			t.c <- c.now
		}
	}
}

// within returns the next value from ch, failing the test after 10 seconds.
func within[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting")
		var zero T
		return zero
	}
}

func assertRefreshWait(t *testing.T, d time.Duration) {
	t.Helper()
	if d < keyRefreshInterval*9/10 || d > keyRefreshInterval*11/10 {
		t.Fatalf("scheduled wait = %s, want 6h ±10%%", d)
	}
}

func assertBackoff(t *testing.T, d, base time.Duration) {
	t.Helper()
	if d < base*4/5 || d > base*6/5 {
		t.Fatalf("backoff wait = %s, want %s ±20%%", d, base)
	}
}

func TestBackoffWaitJitterIsProportional(t *testing.T) {
	for _, base := range []time.Duration{minKeyRetry, maxKeyRetry} {
		lo, hi := base, base
		for range 1000 {
			d := backoffWait(base)
			assertBackoff(t, d, base)
			lo, hi = min(lo, d), max(hi, d)
		}
		// 1000 uniform draws over ±20 % cover more than ±15 %.
		if lo > base*85/100 || hi < base*115/100 {
			t.Fatalf("backoffWait(%s) drew only [%s, %s], want a spread near ±20%%", base, lo, hi)
		}
	}
}

// keysHandler answers /v1/devices/keys with set, signed by the test root for
// the request's nonce under a new version, and counts requests.
func keysHandler(hits *atomic.Int32, set DeviceKeys) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var body struct {
			Nonce string `json:"nonce"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		set.Version = nextTestVersion()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(keySetFields(deviceRef, mustB64(body.Nonce), set))
	}
}

func newServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// The digest is built byte by byte as the control plane builds it: context,
// the nonce as a u32 length and its bytes, then the serial's hex text.
func TestDeviceKeysDigestMatchesTheServerConstruction(t *testing.T) {
	msg := []byte("localport-device-keys-v1")
	msg = append(msg, 0, 0, 0, 3, 'n', 'o', 'n')
	msg = append(msg, "beef"...)
	want := sha256.Sum256(msg)
	if got := DeviceKeysDigest([]byte("non"), "beef"); !bytes.Equal(got, want[:]) {
		t.Fatalf("digest = %x, want %x", got, want)
	}
}

// roundTripFunc is an http.RoundTripper made of a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
