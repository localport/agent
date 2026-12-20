//go:build !windows

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/localport/agent/internal/service"
)

// Two writers of the service definitions never hold the lock together: a
// second one waits, refuses with AG091 past its wait, and takes the lock once
// the first releases it. Without a device directory no lock is taken.
func TestServiceDefinitionLockSerializesWriters(t *testing.T) {
	dir := t.TempDir()
	prevDir, prevWait := serviceLockDir, serviceConfigLockWait
	t.Cleanup(func() { serviceLockDir, serviceConfigLockWait = prevDir, prevWait })
	serviceLockDir = func() (string, error) { return dir, nil }

	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	serviceConfigLockWait = 0
	if second, err := lockServiceDefinitions(context.Background()); !errors.Is(err, errServiceConfigBusy) {
		if second != nil {
			second()
		}
		t.Fatalf("second writer while the first holds the lock = %v, want AG091", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	serviceConfigLockWait = time.Minute
	if _, err := lockServiceDefinitions(ctx); !errors.Is(err, errServiceConfigBusy) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second writer whose context ends while waiting = %v, want AG091 with the deadline", err)
	}
	unlock()
	again, err := lockServiceDefinitions(context.Background())
	if err != nil {
		t.Fatalf("writer after the release = %v, want the lock", err)
	}
	again()
	if fi, err := os.Stat(filepath.Join(dir, serviceLockName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file %v, %v; want mode 0600", fi, err)
	}

	serviceLockDir = func() (string, error) { return filepath.Join(dir, "missing"), nil }
	none, err := lockServiceDefinitions(context.Background())
	if err != nil {
		t.Fatalf("lock without a device directory = %v, want no lock and no error", err)
	}
	none()
	if _, err := os.Lstat(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the lock created the missing device directory")
	}
}

// `service uninstall --purge` holds the service-definition lock through the
// purge, so no setup step writes a setup record (the PAM service digest, the
// launcher socket digest) while the purge removes the records.
func TestPurgeHoldsTheServiceDefinitionLock(t *testing.T) {
	m := &fakeManager{uninstallErr: service.ErrNotInstalled}
	file := asRoot(t, m)
	writeDevices(t, file)
	prevDir, prevWait := serviceLockDir, serviceConfigLockWait
	t.Cleanup(func() { serviceLockDir, serviceConfigLockWait = prevDir, prevWait })
	serviceLockDir = func() (string, error) { return file.Base, nil }
	var purgeChecks int
	m.onInstalled = func() {
		purgeChecks++
		serviceConfigLockWait = 0
		unlock, err := lockServiceDefinitions(context.Background())
		if err == nil {
			unlock()
			t.Error("a setup step took the service-definition lock during the purge")
		} else if !errors.Is(err, errServiceConfigBusy) {
			t.Errorf("setup step during the purge = %v, want AG091", err)
		}
	}
	if err := runService("test", []string{"uninstall", "--purge"}); err != nil {
		t.Fatal(err)
	}
	if purgeChecks == 0 {
		t.Fatal("the purge never checked the service")
	}
	if _, err := os.Lstat(file.Path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("config after purge: %v, want it deleted", err)
	}
}
