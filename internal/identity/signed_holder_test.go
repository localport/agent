package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// A device renewal answer without a device-cert document, or with one for
// another certificate, is refused and leaves no pending credential.
func TestDeviceRenewalWithoutAValidDeviceCertStoresNothing(t *testing.T) {
	for name, signed := range map[string]any{
		"missing":             nil,
		"another certificate": identity.SignedDeviceCert(identity.DeviceRef, identity.NewTestCA(t).Sign(t, &identity.TestKey(t).PublicKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))),
	} {
		t.Run(name, func(t *testing.T) {
			ca := identity.NewTestCA(t)
			store, _ := identity.SavedDevice(t, ca, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
			srv, _ := identity.RenewServerWith(t, ca, nil, map[string]any{"signed": signed})
			r := &identity.Renewer{Device: identity.NewCustodyDevice(newStoreHolder(t, store), identity.DeviceRef), Ref: identity.DeviceRef, Client: &identity.Client{BaseURL: srv.URL, HTTP: srv.Client()}}
			if _, err := r.RenewOnce(context.Background()); !errors.Is(err, identity.ErrSignedDocument) {
				t.Fatalf("RenewOnce = %v, want ErrSignedDocument", err)
			}
			if _, err := store.LoadPending(identity.DeviceRef); !errors.Is(err, identity.ErrNoPending) {
				t.Fatalf("LoadPending = %v, want ErrNoPending", err)
			}
		})
	}
}
