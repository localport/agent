package identity

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Every store write changes the generation, a read does not, and a purge
// that empties the store leaves no generation file behind.
func TestEveryStoreWriteChangesTheGeneration(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	store, _ := savedDevice(t, ca, now.Add(-time.Hour), now.Add(time.Hour))
	gen := func() Generation {
		t.Helper()
		g, err := store.Generation()
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	cur, err := store.Load(deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	var pending Material
	for _, step := range []struct {
		name  string
		write func() error
	}{
		{"store a pending renewal", func() error {
			key := testKey(t)
			pending = Material{CertPEM: ca.sign(t, &key.PublicKey, now.Add(-time.Minute), now.Add(2*time.Hour)),
				Key: fileKey{key}, Meta: cur.Meta}
			_, err := store.savePending(&pending, cur.Meta.Serial)
			return err
		}},
		{"promote it", func() error { return store.Promote(deviceRef, pending.Meta.Serial) }},
		{"replace the key set", func() error {
			return store.mustTicketKeys(deviceRef).Replace(context.Background(), 0, verified(DeviceKeys{Version: nextTestVersion()}))
		}},
		{"save a credential", func() error {
			_, err := store.Save(context.Background(), *cur)
			return err
		}},
		{"remove it", func() error { return store.Remove(context.Background(), deviceRef) }},
	} {
		before := gen()
		if err := step.write(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if after := gen(); after.Same(before) {
			t.Fatalf("%s left the generation unchanged", step.name)
		}
	}

	before := gen()
	if _, err := store.List(); err != nil {
		t.Fatal(err)
	}
	if !gen().Same(before) {
		t.Fatal("a read changed the generation")
	}
	if _, err := store.Save(context.Background(), *cur); err != nil {
		t.Fatal(err)
	}
	before = gen()
	if _, err := store.PurgeDevices(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if gen().Same(before) {
		t.Fatal("a purge left the generation unchanged")
	}
}

// A purge that empties the store deletes the generation file with the store
// lock, so the identity directory can be removed.
func TestPurgeOfAnEmptiedStoreLeavesNoGeneration(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	store, _ := savedDevice(t, ca, now.Add(-time.Hour), now.Add(time.Hour))
	_, err := store.PurgeDevices(context.Background(), func() error {
		// The CLI's hook removes the emptied team directories.
		return os.Remove(filepath.Join(store.Root, deviceRef.Team))
	})
	if err != nil {
		t.Fatal(err)
	}
	if g, err := store.Generation(); err != nil || !g.Same(Generation{}) {
		t.Fatalf("Generation after the purge = %+v, %v; want no generation file", g, err)
	}
}
