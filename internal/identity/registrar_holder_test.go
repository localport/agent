package identity_test

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// The control plane promotes the pending certificate when the edge
// authenticates it, and the edge's RegisterClient then fails. The device must
// reconnect with the pending certificate, since the old one is superseded, and
// promote it locally only after the RegisterAck. A fresh registrar, as after a
// restart with pending.json present, also presents the pending certificate.
func TestPromotionFollowedByAFailedRegisterClientStillReconnects(t *testing.T) {
	store, old, next := identity.RenewedDevice(t)
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)

	first, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	if !first.Pending || first.Serial != next.Meta.Serial {
		t.Fatalf("first registration presents %s (pending %v), want the pending %s", first.Serial, first.Pending, next.Meta.Serial)
	}
	// RegisterClient failed: a retryable refusal, no RegisterAck, no Promote.
	retry, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	if retry.Serial != next.Meta.Serial {
		t.Fatalf("the reconnect presents %s, want the pending %s", retry.Serial, next.Meta.Serial)
	}
	if restarted, err := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil).Present(); err != nil || restarted.Serial != next.Meta.Serial {
		t.Fatalf("after a restart: %v, %v; want the pending certificate", restarted, err)
	}
	oldKey := filepath.Join(store.Dir(identity.DeviceRef), old.Meta.Key.File)
	if !fileExists(t, oldKey) {
		t.Fatal("the old key was deleted before a RegisterAck on the new one")
	}

	reg.Registered(retry)
	cur, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Meta.Serial != next.Meta.Serial {
		t.Fatalf("current = %s after the RegisterAck, want %s", cur.Meta.Serial, next.Meta.Serial)
	}
	if fileExists(t, oldKey) {
		t.Fatal("the old key survived the promotion")
	}
	after, err := reg.Present()
	if err != nil || after.Pending || after.Serial != next.Meta.Serial {
		t.Fatalf("after promotion: %+v, %v; want the promoted certificate as current", after, err)
	}
	if after.SessionCache != retry.SessionCache {
		t.Fatal("the same certificate must keep its TLS session cache")
	}
}

// Once the pending certificate was presented, the previous one is never
// presented again, even when the pending one disappears from the store.
func TestNoRegistrationWithTheOldCertificateAfterAPendingAttempt(t *testing.T) {
	store, old, _ := identity.RenewedDevice(t)
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	if p, err := reg.Present(); err != nil || !p.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", p, err)
	}
	if err := os.Remove(filepath.Join(store.Dir(identity.DeviceRef), identity.PendingFile)); err != nil {
		t.Fatal(err)
	}
	p, err := reg.Present()
	if !errors.Is(err, identity.ErrPendingLost) {
		t.Fatalf("Present = %+v, %v; want ErrPendingLost rather than the old certificate %s", p, err, old.Meta.Serial)
	}
}

// A re-enrolment by another process after a pending attempt replaces the
// credential the attempt was renewed from; the new certificate is presented.
func TestReEnrolmentAfterAPendingAttemptIsPresented(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	reenrolled := 0
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), func(event string) {
		if strings.Contains(event, "was enrolled again") {
			reenrolled++
		}
	})
	if p, err := reg.Present(); err != nil || !p.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", p, err)
	}

	key := identity.TestKey(t)
	if _, err := store.Save(context.Background(), identity.Material{
		CertPEM: ca.Sign(t, &key.PublicKey, time.Now().Add(-time.Minute), time.Now().Add(30*24*time.Hour)),
		Key:     identity.FileKeyOf(key),
		Meta:    identity.Meta{APIURL: identity.TestAPIURL, Source: identity.SourceToken, Device: &identity.DeviceInfo{Host: "gw-01.factory.eu.localport.dev", Region: "eu"}},
	}); err != nil {
		t.Fatal(err)
	}
	enrolled, err := store.Load(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}
	// The re-enrolment starts the attempt tracking over, so the next
	// registration is an ordinary one.
	for range 2 {
		p, err := reg.Present()
		if err != nil || p.Pending || p.Serial != enrolled.Meta.Serial {
			t.Fatalf("Present = %+v, %v; want the re-enrolled certificate %s", p, err, enrolled.Meta.Serial)
		}
	}
	if reenrolled != 1 {
		t.Fatalf("re-enrolment reported %d times over two registrations, want 1", reenrolled)
	}
}

// Each presented certificate has its own TLS session cache, so the handshake
// after the switch cannot resume a session bound to the old certificate.
func TestASwitchedCertificateGetsAFreshSessionCache(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	before, err := reg.Present()
	if err != nil || before.Pending {
		t.Fatalf("Present = %+v, %v", before, err)
	}
	srv, _ := identity.RenewServer(t, ca, oldKey)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	after, err := reg.Present()
	if err != nil || !after.Pending {
		t.Fatalf("Present = %+v, %v", after, err)
	}
	if after.SessionCache == before.SessionCache {
		t.Fatal("the pending certificate reuses the old certificate's session cache")
	}
}

// A promotion the renewal lock blocks is retried by Tick, not dropped.
func TestPromotionBlockedByARenewalIsRetried(t *testing.T) {
	store, _, next := identity.RenewedDevice(t)
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	p, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	release, held, err := store.TryRenewalLock(identity.DeviceRef)
	if err != nil || !held {
		t.Fatalf("lock: held=%v err=%v", held, err)
	}
	reg.Registered(p)
	release()
	if cur, _ := store.Load(identity.DeviceRef); cur.Meta.Serial == next.Meta.Serial {
		t.Fatal("promoted while the lock was held")
	}
	reg.Tick(p, time.Now())
	if cur, _ := store.Load(identity.DeviceRef); cur.Meta.Serial != next.Meta.Serial {
		t.Fatalf("current = %s after Tick, want %s", cur.Meta.Serial, next.Meta.Serial)
	}
}

// A session registered with the current certificate is due to switch once a
// renewal is pending, and forced to within RolloverDeadline of expiry.
func TestTickReportsARolloverAndItsDeadline(t *testing.T) {
	ca := identity.NewTestCA(t)
	notAfter := time.Now().Add(30 * 24 * time.Hour)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), notAfter)
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	p, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	if due, _ := reg.Tick(p, time.Now()); due {
		t.Fatal("due with nothing pending")
	}
	srv, _ := identity.RenewServer(t, ca, oldKey)
	cur, _ := store.Load(identity.DeviceRef)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	if due, force := reg.Tick(p, time.Now()); !due || force {
		t.Fatalf("Tick = due %v force %v, want due and not forced", due, force)
	}
	if due, force := reg.Tick(p, cur.Meta.NotAfter.Add(-time.Hour)); !due || !force {
		t.Fatalf("Tick near expiry = due %v force %v, want forced", due, force)
	}
	pending, err := reg.Present()
	if err != nil || !pending.Pending {
		t.Fatal("the next registration must present the pending certificate")
	}
	if due, _ := reg.Tick(pending, time.Now()); due {
		t.Fatal("a session on the pending certificate is not due to switch")
	}
}

// A store read error is returned for a retry and deletes nothing.
func TestAStoreReadErrorIsRetriedAndKeepsTheCredential(t *testing.T) {
	store, old, next := identity.RenewedDevice(t)
	dir := store.Dir(identity.DeviceRef)
	restore := identity.UntrustDir(t, dir)
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	if _, err := reg.Present(); err == nil {
		t.Fatal("Present succeeded on an untrusted credential directory")
	}
	restore()
	for _, f := range []string{old.Meta.Key.File, next.Meta.Key.File, identity.MetaFile, identity.PendingFile} {
		if !fileExists(t, filepath.Join(dir, f)) {
			t.Fatalf("%s was deleted after a read error", f)
		}
	}
	if p, err := reg.Present(); err != nil || p.Serial != next.Meta.Serial {
		t.Fatalf("Present = %+v, %v after the directory was fixed", p, err)
	}
}

// SE031 on the pending certificate has the holder renew from the pending key
// (launcher TestRegistrarRefusalRenewsFromThePendingKey) and retries until that
// renewal is refused for good; SE006 retries; other codes keep the edge's verdict.
func TestRefusalOfThePendingCertificateRetriesUntilARefusal(t *testing.T) {
	store, cur, _ := identity.RenewedDevice(t)
	device := heldDevice(t, store, identity.DeviceRef)
	reg := identity.NewDeviceRegistrar(device, nil)
	again, err := reg.Present()
	if err != nil || !again.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", again, err)
	}
	// The holder's renewal fails: the fixture's API URL does not answer.
	if retry, err := reg.Refused(context.Background(), again, identity.CodeDeviceCertRefused); !retry || err != nil {
		t.Fatalf("Refused(SE031) before a definitive refusal = %v, %v; want a retry", retry, err)
	}
	refuseInMaterial(t, device, &identity.Refusal{Status: http.StatusForbidden, Code: "SE999"})
	if retry, err := reg.Refused(context.Background(), again, identity.CodeDeviceCertRefused); retry || err == nil {
		t.Fatalf("Refused(SE031) with the renewal refused = %v, %v; want stop", retry, err)
	}
	refuseInMaterial(t, device, nil)
	if retry, _ := reg.Refused(context.Background(), again, identity.CodeCertExpired); !retry {
		t.Fatal("SE006 must be retried")
	}
	current := &identity.Presentation{Serial: cur.Meta.Serial}
	if retry, _ := reg.Refused(context.Background(), current, identity.CodeDeviceCertRefused); retry {
		t.Fatal("SE031 on the current certificate must stop")
	}
}

// A session that registered with a pending certificate keeps that
// presentation after the promotion; the next renewal must still roll it over.
func TestTwoConsecutiveRollovers(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, key0 := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	renew := func(key any) {
		t.Helper()
		srv, _ := identity.RenewServer(t, ca, key.(*ecdsa.PrivateKey))
		if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
			t.Fatal(err)
		}
	}

	p0, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	renew(key0)
	if due, _ := reg.Tick(p0, time.Now()); !due {
		t.Fatal("first rollover not due")
	}
	p1, err := reg.Present()
	if err != nil || !p1.Pending {
		t.Fatalf("Present = %+v, %v", p1, err)
	}
	reg.Registered(p1)
	if due, _ := reg.Tick(p1, time.Now()); due {
		t.Fatal("due right after the promotion, with nothing pending")
	}
	cur, err := store.Load(identity.DeviceRef)
	if err != nil || cur.Meta.Serial != p1.Serial {
		t.Fatalf("current = %v, %v; want the promoted %s", cur, err, p1.Serial)
	}
	renew(cur.Key.(identity.FileKey).PrivateKey)
	if due, _ := reg.Tick(p1, time.Now()); !due {
		t.Fatal("second rollover not due: the session registered with a since-promoted pending certificate")
	}
	if due, force := reg.Tick(p1, cur.Meta.NotAfter.Add(-time.Hour)); !due || !force {
		t.Fatalf("second rollover near expiry = due %v force %v, want forced", due, force)
	}
}

// SE006 stops being retried while the renewal loop reports a definitive
// refusal, and is retried again once a renewal lands.
func TestExpiredRefusalStopsAfterADefinitiveRenewalRefusal(t *testing.T) {
	store, _, _ := identity.RenewedDevice(t)
	device := heldDevice(t, store, identity.DeviceRef)
	reg := identity.NewDeviceRegistrar(device, nil)
	p, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	refuseInMaterial(t, device, &identity.Refusal{Status: http.StatusForbidden, Code: "SE999", Message: "renewal refused"})
	if retry, err := reg.Refused(context.Background(), p, identity.CodeCertExpired); retry || err == nil {
		t.Fatalf("Refused(SE006) after a refusal = %v, %v; want stop with the refusal", retry, err)
	} else if apiErr, ok := errors.AsType[*identity.APIError](err); !ok || apiErr.Code != "SE999" {
		t.Fatalf("Refused(SE006) error = %v, want the holder's refusal SE999", err)
	}
	refuseInMaterial(t, device, nil)
	if retry, _ := reg.Refused(context.Background(), p, identity.CodeCertExpired); !retry {
		t.Fatal("SE006 not retried after the refusal cleared")
	}
}

// RegisteredCertificate is false before any RegisterAck, returns the current
// certificate after one on it, and the renewed one after a RegisterAck on the
// pending certificate, even while the renewal lock blocks its promotion.
func TestRegisteredCertificateFollowsEveryAcknowledgement(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	if c, ok := reg.RegisteredCertificate(); ok || c != nil {
		t.Fatalf("RegisteredCertificate before any RegisterAck = %v, %v; want nil, false", c, ok)
	}
	current, err := reg.Present()
	if err != nil || current.Pending {
		t.Fatalf("Present = %+v, %v", current, err)
	}
	reg.Registered(current)
	if c, ok := reg.RegisteredCertificate(); !ok || c != current.Certificate {
		t.Fatalf("after the first RegisterAck = %v, %v; want the current certificate", c, ok)
	}

	srv, _ := identity.RenewServer(t, ca, oldKey)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	pending, err := reg.Present()
	if err != nil || !pending.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", pending, err)
	}
	release, held, err := store.TryRenewalLock(identity.DeviceRef)
	if err != nil || !held {
		t.Fatalf("lock: held=%v err=%v", held, err)
	}
	defer release()
	reg.Registered(pending)
	if loaded, _ := store.Load(identity.DeviceRef); loaded.Meta.Serial == pending.Serial {
		t.Fatal("promoted while the renewal lock was held")
	}
	if c, ok := reg.RegisteredCertificate(); !ok || c != pending.Certificate {
		t.Fatalf("after the pending RegisterAck = %v, %v; want the renewed certificate", c, ok)
	}
}

// A promotion that lands between the store reads of Present never reads as a
// lost pending certificate: Present returns the promoted one.
func TestPresentDuringAPromotionReturnsThePromotedCertificate(t *testing.T) {
	store, _, next := identity.RenewedDevice(t)
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), nil)
	if p, err := reg.Present(); err != nil || !p.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", p, err)
	}
	promoted := false
	store.SetBetweenPairReads(func() {
		if promoted {
			return
		}
		promoted = true
		if err := store.Promote(identity.DeviceRef, next.Meta.Serial); err != nil {
			t.Errorf("Promote: %v", err)
		}
	})
	p, err := reg.Present()
	if err != nil {
		t.Fatalf("Present during a promotion: %v", err)
	}
	if !promoted || p.Serial != next.Meta.Serial {
		t.Fatalf("Present = %s (promoted %v), want the promoted %s", p.Serial, promoted, next.Meta.Serial)
	}
}

// A promotion refused because a purge holds the store lock logs nothing and
// stays pending; Tick promotes it once the purge released the lock.
func TestRegistrarIsQuietWhileAPurgeHoldsTheStore(t *testing.T) {
	store, _, next := identity.RenewedDevice(t)
	var events []string
	reg := identity.NewDeviceRegistrar(heldDevice(t, store, identity.DeviceRef), func(e string) { events = append(events, e) })
	p, err := reg.Present()
	if err != nil || !p.Pending {
		t.Fatalf("Present = %+v, %v; want the pending certificate", p, err)
	}
	path, err := store.StoreLockPath()
	if err != nil {
		t.Fatal(err)
	}
	release, held, err := identity.TryLockFile(path, false)
	if err != nil || !held {
		t.Fatalf("taking the store lock as a purge does = %v, %v", held, err)
	}
	reg.Registered(p)
	if len(events) != 0 {
		t.Fatalf("events while the store was busy: %q, want none", events)
	}
	if cur, err := store.Load(identity.DeviceRef); err != nil || cur.Meta.Serial == next.Meta.Serial {
		t.Fatalf("current serial %v, %v; want it not promoted yet", cur, err)
	}
	release()
	reg.Tick(nil, time.Now())
	if cur, err := store.Load(identity.DeviceRef); err != nil || cur.Meta.Serial != next.Meta.Serial {
		t.Fatalf("after the purge: %v, %v; want %s promoted", cur, err, next.Meta.Serial)
	}
	if len(events) != 1 || !strings.Contains(events[0], "now registers with its renewed certificate") {
		t.Fatalf("events = %q, want one promotion line", events)
	}
}

// refuseInMaterial delivers device's material with refused as the holder's
// definitive renewal refusal, as a watch answer does; nil clears it.
func refuseInMaterial(t *testing.T, device *identity.HeldDevice, refused *identity.Refusal) {
	t.Helper()
	m, err := device.Material()
	if err != nil {
		t.Fatal(err)
	}
	m.Refused = refused
	device.Seen(m)
}
