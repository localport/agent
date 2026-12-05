package identity

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/localport/agent/internal/securitytest"
)

// A save after a spent one-time secret lands even when ctx is cancelled while
// a renewal holds the lock.
func TestSaveIssuedLandsAfterTheContextEnds(t *testing.T) {
	ca := newTestCA(t)
	store, _ := savedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	release, held, err := store.tryLock(deviceRef)
	if err != nil || !held {
		t.Fatalf("lock: held=%v err=%v", held, err)
	}
	key := testKey(t)
	m := Material{
		CertPEM: ca.sign(t, &key.PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)),
		Key:     fileKey{key},
		Meta:    Meta{APIURL: "https://api.localport.io", Source: SourceToken},
	}
	ctx, cancel := context.WithCancel(context.Background())
	saved := make(chan error, 1)
	go func() {
		_, err := store.SaveIssued(ctx, m)
		saved <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	time.Sleep(2 * lockPollInterval)
	release()
	select {
	case err := <-saved:
		if err != nil {
			t.Fatalf("SaveIssued = %v, want the save to land", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SaveIssued did not finish after the lock freed")
	}
	got, err := store.Load(deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := leafOf(m.CertPEM)
	if got.Meta.Serial != leaf.SerialNumber.Text(16) {
		t.Fatal("the issued credential was not saved")
	}
}

// A device credential cannot be opened as a consumer credential.
func TestOpenRefRefusesADeviceCredential(t *testing.T) {
	store, _, _ := renewedDevice(t)
	if _, err := OpenRef(store, deviceRef); !errors.Is(err, ErrDeviceCredential) {
		t.Fatalf("OpenRef(device) = %v, want ErrDeviceCredential", err)
	}
}

// The system store sits beside the config directory and never follows it;
// the identity directory is its own walk base on every OS.
func TestSystemStoreRootsBesideTheConfigDirectory(t *testing.T) {
	t.Setenv(HomeEnv, t.TempDir())
	dir := filepath.Join(t.TempDir(), "Localport")
	s, err := SystemStore(dir)
	if err != nil || s.Root != filepath.Join(dir, "identity") || s.Base != s.Root || s.BaseChosen {
		t.Fatalf("SystemStore = %+v, %v", s, err)
	}
	if err := s.EnsureRoot(); err != nil {
		t.Fatal(err)
	}
	// Go derives no mode bits from a DACL, so Windows checks the DACL.
	if runtime.GOOS == "windows" {
		securitytest.RequireOwnerOnly(t, s.Root)
	} else if info, err := os.Stat(s.Root); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("store root = %v, %v; want a 0700 directory", info, err)
	}
	if _, err := SystemStore("relative"); err == nil {
		t.Fatal("a relative system directory accepted")
	}
}

// A renewal still running under its idempotency key, or rate limited, may
// yet succeed, so neither stops re-registration; other 4xx answers do.
func TestDefinitiveRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"in flight", &APIError{Status: http.StatusConflict, Code: codeIdempotencyInFlight}, false},
		{"rate limited", &APIError{Status: http.StatusTooManyRequests}, false},
		{"server error", &APIError{Status: http.StatusBadGateway}, false},
		{"forbidden", &APIError{Status: http.StatusForbidden}, true},
		{"other conflict", &APIError{Status: http.StatusConflict, Code: "SE038"}, true},
		{"disconnected by an admin", &APIError{Status: http.StatusForbidden, Code: CodeDeviceDisabled}, false},
		{"not renewable", ErrNotRenewable, true},
	} {
		if got := DefinitiveRefusal(tc.err); got != tc.want {
			t.Errorf("%s: DefinitiveRefusal = %v, want %v", tc.name, got, tc.want)
		}
	}
}
