package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/security"
)

// createLockedRunLock creates the file already locked, so a concurrent sweep
// never finds a live run's copy unlocked.
func TestRunLockIsCreatedLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), runLockName)
	f, err := createLockedRunLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	other, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	held, err := security.TryLockFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if held {
		t.Fatal("a second open took the run lock; createLockedRunLock created it unlocked")
	}
}
