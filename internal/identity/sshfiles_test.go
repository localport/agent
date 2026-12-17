package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/security"
)

// writeSSHFile writes one client file into ref's SSH client directory.
func writeSSHFile(t *testing.T, store *Store, ref Ref) string {
	t.Helper()
	base, follow := store.StateRoot()
	dir := store.SSHClientDir(ref)
	if err := security.EnsurePrivateDir(base, dir, follow); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pi@gw-01.factory.eu.localport.dev")
	if err := security.WritePrivateFileAtomic(path, []byte("key")); err != nil {
		t.Fatal(err)
	}
	return path
}

// Remove waits on .ssh.lock while a mint holds the lock, deletes nothing
// meanwhile, and deletes the SSH client files and the credential once the
// mint releases the lock.
func TestRemoveWaitsForAnSSHFilesHolder(t *testing.T) {
	store, _ := savedDevice(t, newTestCA(t), time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	file := writeSSHFile(t, store, deviceRef)
	release, err := store.LockSSHFiles(context.Background(), deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	waiting := make(chan struct{})
	var once sync.Once
	store.sshLockAttempt = func(held bool) {
		if !held {
			once.Do(func() { close(waiting) })
		}
	}
	removed := make(chan error, 1)
	go func() { removed <- store.Remove(context.Background(), deviceRef) }()
	within(t, waiting)
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("client file while .ssh.lock is held: %v; want it kept", err)
	}
	if _, err := os.Stat(store.Dir(deviceRef)); err != nil {
		t.Fatalf("credential while .ssh.lock is held: %v; want it kept", err)
	}
	release()
	if err := within(t, removed); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(store.Dir(deviceRef)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential after the removal: %v; want it removed", err)
	}
}

// A holder of .ssh.lock past the wait makes Remove return ErrSSHFilesBusy
// unwrapped, not as an unusable store, and keep every file.
func TestRemoveReturnsBusyWhileSSHFilesAreHeld(t *testing.T) {
	saved := sshLockWait
	sshLockWait = 100 * time.Millisecond
	t.Cleanup(func() { sshLockWait = saved })
	store, _ := savedDevice(t, newTestCA(t), time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	file := writeSSHFile(t, store, deviceRef)
	release, err := store.LockSSHFiles(context.Background(), deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = store.Remove(context.Background(), deviceRef)
	if !errors.Is(err, ErrSSHFilesBusy) || errors.Is(err, errStoreUnusable) {
		t.Fatalf("Remove = %v; want ErrSSHFilesBusy unwrapped", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("client file after a busy removal: %v; want it kept", err)
	}
}
