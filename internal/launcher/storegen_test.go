package launcher

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/localport/agent/internal/identity"
)

// otherWriter is a second Store over h's root, as the root CLI or another
// process opens it.
func otherWriter(h *StoreHolder) *identity.Store { return &identity.Store{Root: h.store.Root} }

func leafOf(t *testing.T, store *identity.Store, ref identity.Ref) HeldKey {
	t.Helper()
	m, err := store.Load(ref)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := m.TLSCertificate()
	if err != nil {
		t.Fatal(err)
	}
	return HeldKey{Leaf: cert.Leaf, Ref: ref}
}

// A device another writer enrols is held at the holder's next lookup, and
// one it removes is gone at the next.
func TestStoreHolderSeesAnotherWritersCredentials(t *testing.T) {
	h, _ := newStoreHolder(t)
	other := otherWriter(h)
	ref := storeDevice(t, other, "gw-03", 0x4a)
	k := leafOf(t, other, ref)
	if _, err := h.Key(SPKIHash(k.Leaf)); err != nil {
		t.Fatalf("Key of a device another writer stored = %v", err)
	}
	if err := other.Remove(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	_, err := h.Key(SPKIHash(k.Leaf))
	wantRefusal(t, "a device another writer removed", err, CodeKeyUnknown)
}

// Material carries the store generation the holder read before it: a write
// raises the count in the next material, so the agent can order replies.
func TestStoreHolderMaterialCarriesTheGeneration(t *testing.T) {
	h, _ := newStoreHolder(t)
	other := otherWriter(h)
	ref := storeDevice(t, other, "gw-03", 0x4a)
	first, err := h.Material(ref)
	if err != nil || first.Generation == nil {
		t.Fatalf("Material = %+v, %v; want a generation", first, err)
	}
	storeDevice(t, other, "gw-04", 0x4b)
	next, err := h.Material(ref)
	if err != nil || next.Generation == nil || next.Generation.Epoch != first.Generation.Epoch || next.Generation.Count <= first.Generation.Count {
		t.Fatalf("after a write: %+v, %v; want the same epoch and a higher count than %+v", next.Generation, err, first.Generation)
	}
}

// A key set another writer stores is in the holder's next material.
func TestStoreHolderSeesAnotherWritersKeySet(t *testing.T) {
	h, keys := pinnedStoreHolder(t)
	var ref identity.Ref
	for ref = range keys {
		break
	}
	if m, err := h.Material(ref); err != nil || m.Keys.Version != 1 {
		t.Fatalf("Material = %+v, %v; want key set version 1", m, err)
	}
	set, err := otherWriter(h).TicketKeys(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Replace(context.Background(), 0, identity.DeviceKeys{Version: 2, SigningRoot: b64(fixtureRoot.Public().(ed25519.PublicKey))}); err != nil {
		t.Fatal(err)
	}
	m, err := h.Material(ref)
	if err != nil {
		t.Fatal(err)
	}
	if m.Keys.Version != 2 {
		t.Fatalf("key set version %d after another writer stored version 2", m.Keys.Version)
	}
}

// Lookups read the store only after a write changed its generation.
func TestStoreHolderLookupWithoutAWriteReadsNothing(t *testing.T) {
	h, keys := newStoreHolder(t)
	reloads := 0
	h.onReload = func() { reloads++ }
	for range 20 {
		for _, k := range keys {
			if _, err := h.Key(SPKIHash(k.Leaf)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if reloads != 0 {
		t.Fatalf("%d store reads for lookups with no write between them, want 0", reloads)
	}
	storeDevice(t, otherWriter(h), "gw-03", 0x4a)
	for _, k := range keys {
		if _, err := h.Key(SPKIHash(k.Leaf)); err != nil {
			t.Fatal(err)
		}
	}
	if reloads != 1 {
		t.Fatalf("%d store reads after one write, want 1", reloads)
	}
}
