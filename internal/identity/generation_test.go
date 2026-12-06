package identity

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Every store write changes the generation, a read does not, and a purge
// that empties the store leaves no generation file behind.
func TestEveryStoreWriteChangesTheGeneration(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	store, _ := savedDevice(t, ca, now.Add(-time.Hour), now.Add(time.Hour))
	gen := store.Generation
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
	if g := store.Generation(); !g.Same(Generation{}) {
		t.Fatalf("Generation after the purge = %+v; want no generation file", g)
	}
}

// A generation file deleted and created again (a purge, then a write) is
// never Same to the old one, even when the filesystem reuses its inode
// and the count is equal: the epoch differs.
func TestARecreatedGenerationIsNotSame(t *testing.T) {
	store := &Store{Root: t.TempDir()}
	if err := store.bumpGeneration(); err != nil {
		t.Fatal(err)
	}
	before := store.Generation()
	if _, count, ok := before.Known(); !ok || count != 1 {
		t.Fatalf("first write: %+v, want a known generation with count 1", before)
	}
	if err := os.Remove(filepath.Join(store.Root, generationFile)); err != nil {
		t.Fatal(err)
	}
	if err := store.bumpGeneration(); err != nil {
		t.Fatal(err)
	}
	after := store.Generation()
	_, count, _ := after.Known()
	if after.Same(before) || count != 1 {
		t.Fatalf("recreated generation %+v Same to %+v (count %d); want a new epoch", after, before, count)
	}
}

// Concurrent writers, the first ones racing to create the file, lose no
// write and leave one epoch.
func TestConcurrentBumpsLoseNone(t *testing.T) {
	store := &Store{Root: t.TempDir()}
	const writers, each = 8, 25
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range each {
				if err := store.bumpGeneration(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if _, count, ok := store.Generation().Known(); !ok || count != writers*each {
		t.Fatalf("count = %d (known %t), want %d", count, ok, writers*each)
	}
}

// A file shorter than its epoch, or one that cannot be read, is unknown:
// never Same, not even to itself, so a holder reloads; never an error.
func TestAShortGenerationFileIsUnknown(t *testing.T) {
	store := &Store{Root: t.TempDir()}
	if err := os.WriteFile(filepath.Join(store.Root, generationFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := store.Generation()
	if _, _, ok := g.Known(); ok || g.Same(g) || g.Same(Generation{}) {
		t.Fatalf("short file read as %+v, want unknown", g)
	}
}

// Promote's early returns write nothing and leave the generation Same: a
// later renewal still pending, nothing pending, another serial pending, and
// promoting the current serial again.
func TestPromoteThatWritesNothingKeepsTheGeneration(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	store, _ := savedDevice(t, ca, now.Add(-time.Hour), now.Add(time.Hour))
	cur, err := store.Load(deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	same := func(name string, promote func() error) {
		t.Helper()
		before := store.Generation()
		_ = promote()
		if !store.Generation().Same(before) {
			t.Fatalf("%s bumped the generation", name)
		}
	}
	same("nothing pending", func() error { return store.Promote(deviceRef, "beef") })
	same("the current serial again", func() error { return store.Promote(deviceRef, cur.Meta.Serial) })
	key := testKey(t)
	pending := Material{CertPEM: ca.sign(t, &key.PublicKey, now.Add(-time.Minute), now.Add(2*time.Hour)), Key: fileKey{key}, Meta: cur.Meta}
	if _, err := store.savePending(&pending, cur.Meta.Serial); err != nil {
		t.Fatal(err)
	}
	same("another serial pending", func() error { return store.Promote(deviceRef, "beef") })
	same("a later renewal still pending", func() error { return store.Promote(deviceRef, cur.Meta.Serial) })
}
