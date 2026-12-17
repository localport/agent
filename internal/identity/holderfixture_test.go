package identity_test

import (
	"context"
	"testing"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
)

// newStoreHolder returns a launcher store holder over store, closed at cleanup.
func newStoreHolder(t testing.TB, store *identity.Store) *launcher.StoreHolder {
	t.Helper()
	h := launcher.NewStoreHolder(store, t.Logf)
	t.Cleanup(h.Close)
	return h
}

// custodyDevice is ref's custody in a launcher store holder over store, as
// the holder's lifecycle sees it.
func custodyDevice(t testing.TB, store *identity.Store, ref identity.Ref) *identity.CustodyDevice {
	t.Helper()
	return identity.NewCustodyDevice(newStoreHolder(t, store), ref)
}

// heldDevice is ref as the device service sees it: through monitor links to a
// launcher store holder over store, served in process.
func heldDevice(t testing.TB, store *identity.Store, ref identity.Ref) *identity.HeldDevice {
	t.Helper()
	served := launcher.ServeInProcess(newStoreHolder(t, store), t.Logf)
	links := launcher.NewDeviceLinks(served.Open)
	t.Cleanup(func() {
		_ = links.Close()
		served.Close()
	})
	return identity.NewHeldDevice(links, ref)
}

// renewHeld renews ref's device credential from its current certificate
// through client and a launcher store holder over store, as the holder's
// lifecycle does. The result is stored as pending and carries no key.
func renewHeld(t testing.TB, store *identity.Store, ref identity.Ref, client *identity.Client) (*identity.Material, error) {
	t.Helper()
	return (&identity.Renewer{Device: custodyDevice(t, store, ref), Ref: ref, Client: client}).RenewOnce(context.Background())
}
