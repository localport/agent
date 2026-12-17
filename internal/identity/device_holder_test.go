package identity_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// An expired device certificate is due now and renews at the device route.
// The result is pending; the expired one stays current until Promote.
func TestExpiredDeviceCertificateRenewsAtTheDeviceRoute(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))
	srv, paths := identity.RenewServer(t, ca, oldKey)
	r := &identity.Renewer{Device: custodyDevice(t, store, identity.DeviceRef), Ref: identity.DeviceRef, Client: &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}}

	cur, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	due, ok := scheduledRenewal(t, r)
	if !ok || time.Until(due) > 0 {
		t.Fatalf("due = %s ok=%v, want now", due, ok)
	}

	next, err := r.RenewOnce(context.Background())
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if len(*paths) != 1 || (*paths)[0] != "/v1/devices/renew" {
		t.Fatalf("requests = %v, want one to /v1/devices/renew", *paths)
	}

	still, err := store.Load(identity.DeviceRef)
	if err != nil || still.Meta.Serial != cur.Meta.Serial {
		t.Fatalf("current changed before promotion: %v", err)
	}
	pending, err := store.LoadPending(identity.DeviceRef)
	if err != nil {
		t.Fatalf("LoadPending: %v", err)
	}
	if pending.Meta.Serial != next.Meta.Serial {
		t.Fatalf("pending serial = %s, want %s", pending.Meta.Serial, next.Meta.Serial)
	}
	if d := pending.Meta.Device; d == nil || d.Region != "eu" {
		t.Fatalf("pending device details = %+v: host and region carry over", d)
	}
	identity.AssertNoKeysIn(t, filepath.Join(store.Dir(identity.DeviceRef), identity.PendingFile))
	if pub, ok := store.MustTicketKeys(identity.DeviceRef).Lookup("k1"); !ok || pub == nil {
		t.Fatal("the renewal response's keys must reach TicketKeys")
	}
	if _, err := pending.TLSCertificate(); err != nil {
		t.Fatalf("pending credential is unusable: %v", err)
	}

	// The pending credential's renew_after sets the schedule.
	due, ok = scheduledRenewal(t, r)
	if !ok || time.Until(due) < 24*time.Hour {
		t.Fatalf("due after renewal = %s ok=%v, want the pending renew_after", due, ok)
	}
}

// scheduledRenewal is when r renews next, from the credential Renewer.schedule reads.
func scheduledRenewal(t *testing.T, r *identity.Renewer) (time.Time, bool) {
	t.Helper()
	_, effective, err := r.Schedule()
	if err != nil {
		t.Fatal(err)
	}
	return identity.RenewalDue(effective)
}

// A device always renews, so an enrolment or renewal answer without
// renew_after is refused and nothing is stored.
func TestDeviceAnswerWithoutRenewalTimeIsRefused(t *testing.T) {
	if _, err := identity.EnrolWith(t, map[string]any{"renew_after": nil}); !errors.Is(err, errcode.New(errcode.ControlPlaneAnswer)) {
		t.Fatalf("enrolment without renew_after = %v, want %s", err, errcode.ControlPlaneAnswer)
	}
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-40*24*time.Hour), time.Now().Add(time.Hour))
	srv, _ := identity.RenewServerWith(t, ca, oldKey, map[string]any{"renew_after": nil})
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); !errors.Is(err, errcode.New(errcode.ControlPlaneAnswer)) {
		t.Fatalf("renewal without renew_after = %v, want %s", err, errcode.ControlPlaneAnswer)
	}
	if _, err := store.LoadPending(identity.DeviceRef); err == nil {
		t.Fatal("a renewal without renew_after was stored as pending")
	}
}

// The Material a renewal returns names the certificate and key files it was
// stored under, for the pending (device) and the direct (user) branch.
func TestRenewalReturnsTheMaterialAsStored(t *testing.T) {
	for name, uri := range map[string]string{
		"device": identity.DeviceURI,
		"user":   "spiffe://01kpq7x2abcd34.mtls.localport.dev/user/0mkppnsc7lsdcv",
	} {
		t.Run(name, func(t *testing.T) {
			ca := identity.NewTestCA(t)
			ca.SetURI(uri)
			key := identity.TestKey(t)
			store := &identity.Store{Root: t.TempDir()}
			meta := identity.Meta{APIURL: identity.TestAPIURL, Source: identity.SourceToken, RenewAfter: new(time.Now().Add(20 * 24 * time.Hour)), SigningRoot: identity.TestRootPin}
			if name == "device" {
				meta.Device = &identity.DeviceInfo{Host: "gw-01.factory.eu.localport.dev", Region: "eu"}
			}
			ref, err := store.Save(context.Background(), identity.Material{
				CertPEM: ca.Sign(t, &key.PublicKey, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour)),
				Key:     identity.FileKeyOf(key),
				Meta:    meta,
			})
			if err != nil {
				t.Fatal(err)
			}
			srv, _ := identity.RenewServer(t, ca, key)
			client := &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}
			renewer := &identity.Renewer{Store: store, Ref: ref, Client: client}
			load := store.Load
			if name == "device" {
				if err := store.MustTicketKeys(ref).Replace(context.Background(), 0, identity.Verified(identity.DeviceKeys{Version: identity.NextTestVersion()})); err != nil {
					t.Fatal(err)
				}
				renewer = &identity.Renewer{Device: custodyDevice(t, store, ref), Ref: ref, Client: client}
				load = store.LoadPending
			}
			next, err := renewer.RenewOnce(context.Background())
			if err != nil {
				t.Fatalf("renew: %v", err)
			}
			stored, err := load(ref)
			if err != nil {
				t.Fatal(err)
			}
			if next.Meta.Cert == "" || next.Meta.Cert != stored.Meta.Cert || next.Meta.Key.File != stored.Meta.Key.File || next.Meta.Serial != stored.Meta.Serial {
				t.Fatalf("returned meta cert=%q key=%q serial=%q, stored cert=%q key=%q serial=%q",
					next.Meta.Cert, next.Meta.Key.File, next.Meta.Serial, stored.Meta.Cert, stored.Meta.Key.File, stored.Meta.Serial)
			}
		})
	}
}

func TestPromoteInstallsThePendingCredentialAndDropsTheOldKey(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	client := &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}

	if err := store.Promote(identity.DeviceRef, "abc"); !errors.Is(err, identity.ErrNoPending) {
		t.Fatalf("Promote with nothing pending = %v, want ErrNoPending", err)
	}

	old, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	first, err := renewHeld(t, store, identity.DeviceRef, client)
	if err != nil {
		t.Fatal(err)
	}
	// A second renewal before promotion replaces the pending one.
	second, err := renewHeld(t, store, identity.DeviceRef, client)
	if err != nil {
		t.Fatal(err)
	}
	dir := store.Dir(identity.DeviceRef)
	if _, err := os.Stat(filepath.Join(dir, "key-"+first.Meta.Serial+".pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a replaced pending key must be deleted")
	}
	if err := store.Promote(identity.DeviceRef, first.Meta.Serial); !errors.Is(err, identity.ErrPendingChanged) {
		t.Fatalf("Promote(replaced serial) = %v, want ErrPendingChanged", err)
	}

	if err := store.Promote(identity.DeviceRef, second.Meta.Serial); err != nil {
		t.Fatalf("Promote: %v", err)
	}
	cur, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Meta.Serial != second.Meta.Serial {
		t.Fatalf("current serial = %s, want the promoted %s", cur.Meta.Serial, second.Meta.Serial)
	}
	if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
		t.Fatalf("LoadPending after Promote = %v, want ErrNoPending", err)
	}
	for _, name := range []string{old.Meta.Key.File, old.Meta.Cert} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived promotion", name)
		}
	}
	// Repeating a completed promotion succeeds.
	if err := store.Promote(identity.DeviceRef, second.Meta.Serial); err != nil {
		t.Fatalf("repeated Promote = %v", err)
	}
}

// Promote and a renewal both rewrite the credential's files, so they share the
// renewal lock and Promote never interleaves with a renewal in flight.
func TestPromoteWaitsOutARenewalInFlight(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	next, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}

	release, held, err := store.TryRenewalLock(identity.DeviceRef)
	if err != nil || !held {
		t.Fatalf("lock: held=%v err=%v", held, err)
	}
	if err := store.Promote(identity.DeviceRef, next.Meta.Serial); !errors.Is(err, identity.ErrRenewalInProgress) {
		t.Fatalf("Promote during a renewal = %v, want ErrRenewalInProgress", err)
	}
	release()
	if err := store.Promote(identity.DeviceRef, next.Meta.Serial); err != nil {
		t.Fatalf("Promote after the renewal = %v", err)
	}
}

// A new enrolment replaces the whole credential, pending renewal included.
func TestSaveDiscardsAPendingRenewal(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	key := identity.TestKey(t)
	if _, err := store.Save(context.Background(), identity.Material{
		CertPEM: ca.Sign(t, &key.PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)),
		Key:     identity.FileKeyOf(key),
		Meta:    identity.Meta{APIURL: identity.TestAPIURL, Source: identity.SourceToken},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
		t.Fatalf("LoadPending after re-enrolment = %v, want ErrNoPending", err)
	}
	entries, err := os.ReadDir(store.Dir(identity.DeviceRef))
	if err != nil {
		t.Fatal(err)
	}
	var files int
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, "cert-") || strings.HasPrefix(n, "key-") {
			files++
		}
	}
	if files != 2 {
		t.Fatalf("%d certificate and key files remain, want the new pair only", files)
	}
	// The session CA keys the renewal stored are not credential files and stay.
	if _, ok := store.MustTicketKeys(identity.DeviceRef).Lookup("k1"); !ok {
		t.Fatal("Save without keys dropped the stored session CA keys")
	}
	if _, err := os.Stat(filepath.Join(store.Dir(identity.DeviceRef), identity.TicketKeysFile)); err != nil {
		t.Fatalf("%s did not survive Save: %v", identity.TicketKeysFile, err)
	}
}

// A crash after a re-enrolment committed meta.json but before pending.json
// was removed must not resurrect the old pending certificate.
func TestPendingOfAReplacedCredentialIsIgnored(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	pendingPath := filepath.Join(store.Dir(identity.DeviceRef), identity.PendingFile)
	stale, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	key := identity.TestKey(t)
	if _, err := store.Save(context.Background(), identity.Material{
		CertPEM: ca.Sign(t, &key.PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)),
		Key:     identity.FileKeyOf(key),
		Meta:    identity.Meta{APIURL: identity.TestAPIURL, Source: identity.SourceToken},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
		t.Fatalf("LoadPending = %v, want ErrNoPending", err)
	}
}

// Save waits for a renewal in flight instead of committing under it, so
// neither sweeps the other's files.
func TestSaveWaitsForARenewalInFlight(t *testing.T) {
	ca := identity.NewTestCA(t)
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var unblockOnce sync.Once
	release := func() { unblockOnce.Do(func() { close(unblock) }) }
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey, func() {
		close(entered)
		<-unblock
	})
	// Cleanups run last in, first out: this unblocks the handler before the
	// server's Close waits on it.
	t.Cleanup(release)

	// The holder holds the renewal lock from BeginRenewal, before the request,
	// until the answer is stored.
	renewed := make(chan error, 1)
	go func() {
		_, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()})
		renewed <- err
	}()
	select {
	case <-entered:
	case err := <-renewed:
		t.Fatalf("renewal ended before its request: %v", err)
	}

	key := identity.TestKey(t)
	replacement := identity.Material{
		CertPEM: ca.Sign(t, &key.PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)),
		Key:     identity.FileKeyOf(key),
		Meta:    identity.Meta{APIURL: identity.TestAPIURL, Source: identity.SourceToken},
	}
	saved := make(chan error, 1)
	go func() {
		_, err := store.Save(context.Background(), replacement)
		saved <- err
	}()
	select {
	case err := <-saved:
		t.Fatalf("Save returned (%v) while a renewal held the lock", err)
	case <-time.After(500 * time.Millisecond):
	}
	release()
	if err := <-renewed; err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if err := <-saved; err != nil {
		t.Fatalf("Save: %v", err)
	}

	cur, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := cur.TLSCertificate(); err != nil {
		t.Fatalf("the saved credential lost a file: %v", err)
	}
	if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
		t.Fatalf("LoadPending = %v, want ErrNoPending after the re-enrolment", err)
	}
}

// A renewal response must certify the generated key for the same credential.
func TestRenewRefusesACertificateForAnotherKeyOrIdentity(t *testing.T) {
	for name, broken := range map[string]func(*identity.TestCA){
		"another key": func(ca *identity.TestCA) { ca.CertifyAnotherKey() },
		"another identity": func(ca *identity.TestCA) {
			ca.SetURI("spiffe://01kpq7x2abcd34.mtls.localport.dev/device/tun12345/other")
		},
	} {
		t.Run(name, func(t *testing.T) {
			ca := identity.NewTestCA(t)
			store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
			broken(ca)
			srv, _ := identity.RenewServer(t, ca, oldKey)
			if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); !errors.Is(err, errcode.New(errcode.ControlPlaneAnswer)) {
				t.Fatalf("renewal = %v, want %s", err, errcode.ControlPlaneAnswer)
			}
			if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
				t.Fatalf("LoadPending = %v, want the refused answer unstored", err)
			}
		})
	}
}

// Promote refuses a pending credential whose files do not load and keeps the current one.
func TestPromoteRefusesAnUnusablePendingCredential(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	old, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	next, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(store.Dir(identity.DeviceRef), "key-"+next.Meta.Serial+".pem")); err != nil {
		t.Fatal(err)
	}
	if err := store.Promote(identity.DeviceRef, next.Meta.Serial); err == nil {
		t.Fatal("Promote must refuse a pending credential without its key")
	}
	cur, err := store.Load(identity.DeviceRef)
	if err != nil || cur.Meta.Serial != old.Meta.Serial {
		t.Fatalf("current changed: serial %v err %v", cur, err)
	}
}

// Repeating the Promote of the current serial after a later renewal must keep
// that renewal pending, not report it as a replaced pending credential.
func TestPromoteOfTheCurrentSerialKeepsALaterRenewalPending(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, _ := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, nil)
	client := &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}

	renew := func() *identity.Material {
		t.Helper()
		next, err := renewHeld(t, store, identity.DeviceRef, client)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	x := renew()
	if err := store.Promote(identity.DeviceRef, x.Meta.Serial); err != nil {
		t.Fatalf("Promote(X) = %v", err)
	}
	y := renew()

	if err := store.Promote(identity.DeviceRef, x.Meta.Serial); err != nil {
		t.Fatalf("repeated Promote(X) with Y pending = %v, want nil", err)
	}
	pending, err := store.LoadPending(identity.DeviceRef)
	if err != nil || pending.Meta.Serial != y.Meta.Serial {
		t.Fatalf("pending after the repeated Promote = %v, %v; want Y kept", pending, err)
	}
}
