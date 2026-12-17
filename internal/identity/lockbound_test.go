package identity

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// lockCredential's wait bounds the store share and the credential lock
// together: a purge holding the store for most of it leaves only the rest
// for a held credential lock, and the busy error arrives within the bound.
func TestLockCredentialBoundsBothWaitsTogether(t *testing.T) {
	store := &Store{Root: filepath.Join(t.TempDir(), "identity")}
	rel := deviceRef.Path()
	storeLock, err := store.storeLockPath()
	if err != nil {
		t.Fatal(err)
	}
	keysLock, err := store.lockFileAt(rel, ticketKeysLockFile)
	if err != nil {
		t.Fatal(err)
	}
	releaseKeys, held, err := tryLockFile(keysLock, false)
	if err != nil || !held {
		t.Fatalf("hold the key set lock: %v, %v", held, err)
	}
	defer releaseKeys()
	releaseStore, held, err := tryLockFile(storeLock, false)
	if err != nil || !held {
		t.Fatalf("hold the store lock: %v, %v", held, err)
	}
	const wait = time.Second
	purge := time.AfterFunc(wait*6/10, releaseStore)
	defer purge.Stop()

	start := time.Now()
	_, err = store.lockCredential(context.Background(), rel, ticketKeysLockFile, wait, ErrTicketKeysBusy, nil)
	took := time.Since(start)
	if !errors.Is(err, ErrTicketKeysBusy) {
		t.Fatalf("lockCredential = %v, want ErrTicketKeysBusy", err)
	}
	if took > wait+lockPollInterval {
		t.Fatalf("lockCredential returned after %v, past its bound %v", took, wait)
	}
}
