package identity_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// A renewal whose request started before a hint does not settle it, though
// its set lists the kid: only a set requested after the hint does.
func TestRenewalStartedBeforeAHintDoesNotSettleIt(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	keys := store.MustTicketKeys(identity.DeviceRef)
	if err := keys.Replace(context.Background(), keys.HintMark(), identity.Verified(identity.Versioned(identity.TestKeys))); err != nil {
		t.Fatal(err)
	}
	srv, _ := identity.RenewServer(t, ca, oldKey, func() {
		if _, err := keys.Hint([]string{"k1"}); err != nil {
			t.Error(err)
		}
	})
	if _, err := renewHeld(t, store, identity.DeviceRef, &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	identity.AssertKIDs(t, keys, nil, []string{"k1"})
	if err := keys.Replace(context.Background(), keys.HintMark(), identity.Verified(identity.Versioned(identity.TestKeys))); err != nil {
		t.Fatal(err)
	}
	identity.AssertKIDs(t, keys, []string{"k1"}, nil)
}

// A ticket_keys.json the store cannot read refuses a device renewal with the
// file remedy and stores nothing.
func TestRenewalRefusedWhenTicketKeysAreUnreadable(t *testing.T) {
	for _, how := range []string{"malformed kid", "mode 0644"} {
		t.Run(how, func(t *testing.T) {
			ca := identity.NewTestCA(t)
			store, _ := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
			identity.WriteUnreadableTicketKeys(t, store, how)
			srv, _ := identity.RenewServer(t, ca, nil)
			holder := newStoreHolder(t, store)
			r := &identity.Renewer{Device: identity.NewCustodyDevice(holder, identity.DeviceRef), Ref: identity.DeviceRef, Client: &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}}

			// The pinned root lives in ticket_keys.json: without it the
			// renewed certificate's device-cert document cannot be verified.
			if _, err := r.RenewOnce(context.Background()); err == nil || !strings.Contains(errcode.Verbose(err), identity.TicketKeysRemedy) {
				t.Fatalf("RenewOnce = %v, want a refusal with the file remedy", err)
			}
			if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
				t.Fatalf("LoadPending after a refused renewal = %v, want ErrNoPending", err)
			}
		})
	}
}

// A refresh-equivalent Replace while a renewal waits on the control plane
// completes at once; the renewal's set, written last, is the one that stays.
func TestReplaceDuringARenewal(t *testing.T) {
	ca := identity.NewTestCA(t)
	store, oldKey := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	keys := store.MustTicketKeys(identity.DeviceRef)
	inFlight, proceed := make(chan struct{}, 1), make(chan struct{})
	srv, _ := identity.RenewServer(t, ca, oldKey, func() {
		inFlight <- struct{}{}
		<-proceed
	})
	r := &identity.Renewer{Device: custodyDevice(t, store, identity.DeviceRef), Ref: identity.DeviceRef, Client: &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}}
	renewed := make(chan error, 1)
	go func() {
		_, err := r.RenewOnce(context.Background())
		renewed <- err
	}()
	<-inFlight
	if err := keys.Replace(context.Background(), keys.HintMark(), identity.KeySet(identity.Tk2, identity.Tk3)); err != nil {
		t.Fatalf("Replace during a renewal: %v", err)
	}
	identity.AssertKIDs(t, keys, []string{"k2", "k3"}, []string{"k1"})
	close(proceed)
	if err := <-renewed; err != nil {
		t.Fatal(err)
	}
	rec := keys.Loaded(t)
	if !slices.Equal(identity.KidsOf(rec.Keys), []string{"k1"}) {
		t.Fatalf("after the renewal: %+v", rec)
	}
}
