package identity_test

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// A renewal refused with SE018 or SE041 reports the refused serial to OnRemoved and
// ends the loop instead of retrying.
func TestRenewerReportsARemovalRefusalAndEnds(t *testing.T) {
	for _, code := range []string{identity.CodeDeviceUnknown, identity.CodeDeviceCertRevoked} {
		t.Run(code, func(t *testing.T) {
			store, _ := identity.SavedDevice(t, identity.NewTestCA(t), time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))
			cur, err := store.Load(identity.DeviceRef)
			if err != nil {
				t.Fatal(err)
			}
			srv := identity.NewServer(t, identity.RefuseWith(t, http.StatusNotFound, code))
			removed := make(chan *identity.RemovedError, 1)
			r := &identity.Renewer{
				Device: custodyDevice(t, store, identity.DeviceRef), Ref: identity.DeviceRef,
				OnEvent:   func(l string) { t.Log(l) },
				OnRemoved: func(e *identity.RemovedError) { removed <- e },
				Client:    &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()},
			}
			done := make(chan struct{})
			go func() { defer close(done); r.Run(context.Background()) }()
			got := identity.Within(t, removed)
			if got.Code != code || got.Serial != cur.Meta.Serial {
				t.Fatalf("OnRemoved(%s, %s), want (%s, %s)", got.Code, got.Serial, code, cur.Meta.Serial)
			}
			identity.Within(t, done)
		})
	}
}

// An expired certificate whose renewal the control plane refused for good is
// not sent again: the loop re-reads the credential without a request until
// it names another serial, then renews that one.
func TestRefusedExpiredCertificateIsNotRetriedUntilTheCredentialChanges(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, _ := identity.SavedDevice(t, ca, time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))
	var requests atomic.Int32
	refuse := identity.RefuseWith(t, http.StatusForbidden, "SE999")
	srv := identity.NewServer(t, func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		refuse(w, req)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	refused := make(chan error, 8)
	r := &identity.Renewer{
		Device: custodyDevice(t, store, identity.DeviceRef), Ref: identity.DeviceRef,
		OnEvent:   func(l string) { t.Log(l) },
		OnRefused: func(err error) { refused <- err },
		Client:    &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()},
	}
	// The fake clock does not move, so after the change the loop only asks
	// to wait out the minimum interval before its next request.
	var waits []time.Duration
	r.SetSleep(func(ctx context.Context, d time.Duration) bool {
		waits = append(waits, d)
		switch len(waits) {
		case 10:
			// Another process enrols the device again: a new serial.
			identity.SavedDeviceIn(t, store, ca, time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))
		case 12:
			cancel()
		}
		return ctx.Err() == nil
	})
	r.Run(ctx)
	if n := requests.Load(); n != 1 || len(refused) != 1 {
		t.Fatalf("%d renewal requests, %d refusals; want 1 each", n, len(refused))
	}
	for i, d := range waits[:10] {
		if d != time.Hour {
			t.Fatalf("wait %d after the refusal = %s, want the hour between credential re-reads (no retry)", i, d)
		}
	}
	if d := waits[10]; d >= time.Minute {
		t.Fatalf("wait after the credential changed = %s, want the loop heading to a new request", d)
	}
}

// SE040 is not a removal: the renewal keeps retrying and OnRemoved is not called.
func TestRenewerDoesNotReportADisabledDeviceAsRemoved(t *testing.T) {
	store, _ := identity.SavedDevice(t, identity.NewTestCA(t), time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))
	srv := identity.NewServer(t, identity.RefuseWith(t, http.StatusForbidden, identity.CodeDeviceDisabled))
	_, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()})
	var removed *identity.RemovedError
	if err == nil || errors.As(err, &removed) {
		t.Fatalf("renewal refused with SE040 = %v, want an error that is not a RemovedError", err)
	}
}

// RenewPending reports a removal refusal of the pending certificate as
// removed, naming the pending serial, and deletes nothing.
func TestRenewPendingReportsARemovalOfThePendingCertificate(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-40*24*time.Hour), time.Now().Add(-time.Hour))
	srv, _ := identity.RenewServer(t, ca, oldKey)
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	pending, err := store.LoadPending(identity.DeviceRef)
	if err != nil {
		t.Fatal(err)
	}

	refusing := identity.NewServer(t, identity.RefuseWith(t, http.StatusNotFound, identity.CodeDeviceUnknown))
	_, err = (&identity.Renewer{Device: custodyDevice(t, store, identity.DeviceRef), Ref: identity.DeviceRef, Client: &identity.Client{BaseURL: refusing.URL, HTTP: refusing.Client()}}).RenewPending(context.Background(), pending.Meta.Serial)
	var removed *identity.RemovedError
	if !errors.As(err, &removed) || removed.Serial != pending.Meta.Serial {
		t.Fatalf("RenewPending refused with SE018 = %v, want a RemovedError for the pending serial", err)
	}
	if _, err := store.Load(identity.DeviceRef); err != nil {
		t.Fatalf("credential after the removal refusal: %v", err)
	}
	if _, err := store.LoadPending(identity.DeviceRef); err != nil {
		t.Fatalf("pending renewal after the removal refusal: %v", err)
	}
}
