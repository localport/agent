//go:build !windows

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

// useTestServiceLock moves the service-definition lock to a temp file for the
// test and returns its path.
func useTestServiceLock(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "localport-service.lock")
	prevPath, prevWait, prevPriv := serviceLockPath, serviceConfigLockWait, privilegedProcess
	t.Cleanup(func() { serviceLockPath, serviceConfigLockWait, privilegedProcess = prevPath, prevWait, prevPriv })
	serviceLockPath = func() string { return path }
	return path
}

// A second writer waits for the lock, refuses with AG091 when its wait ends, and
// takes the lock once the first releases it.
func TestServiceDefinitionLockSerializesWriters(t *testing.T) {
	path := useTestServiceLock(t)
	privilegedProcess = func() bool { return true }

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
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file %v, %v; want mode 0600", fi, err)
	}
}

// Root takes the lock without creating the device directory. An unprivileged
// caller writes no service definition and takes no lock.
func TestServiceLockNeedsNoDeviceDirectory(t *testing.T) {
	path := useTestServiceLock(t)
	serviceConfigLockWait = 0
	m := &fakeManager{}
	file := asRoot(t, m)
	for _, root := range []bool{false, true} {
		privilegedProcess = func() bool { return root }
		unlock, err := lockServiceDefinitions(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		second, err := lockServiceDefinitions(context.Background())
		if err == nil {
			second()
		}
		unlock()
		if errors.Is(err, errServiceConfigBusy) != root {
			t.Errorf("root %v: second lock = %v, want held %v", root, err, root)
		}
		if _, err := os.Lstat(file.Base); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("root %v: device directory %v, want none", root, err)
		}
		if _, err := os.Lstat(path); (err == nil) != root {
			t.Errorf("root %v: lock file %v, want created %v", root, err, root)
		}
	}
	privilegedProcess = func() bool { return true }
	prevOpen, prevEnsure := openServiceLock, ensureServiceLockDir
	t.Cleanup(func() { openServiceLock, ensureServiceLockDir = prevOpen, prevEnsure })
	openServiceLock = func(string) (*os.File, error) { return nil, fs.ErrPermission }
	if _, err := lockServiceDefinitions(context.Background()); !errors.Is(err, errServiceConfigBusy) {
		t.Fatalf("lock file that cannot be opened = %v, want AG091", err)
	}
	opened := false
	openServiceLock = func(p string) (*os.File, error) { opened = true; return prevOpen(p) }
	ensureServiceLockDir = func(string) error { return security.ErrUntrustedPath.With(nil, "lock directory owned by uid 1") }
	if _, err := lockServiceDefinitions(context.Background()); !errors.Is(err, errServiceConfigBusy) || !errors.Is(err, security.ErrUntrustedPath) || opened {
		t.Fatalf("lock in a refused directory = %v, opened %v; want AG091 before the open", err, opened)
	}
}

// service upgrade and uninstall take the lock and create no device directory.
func TestServiceCommandsTakeTheLock(t *testing.T) {
	path := useTestServiceLock(t)
	for _, sub := range []string{"upgrade", "uninstall"} {
		file := asRoot(t, &fakeManager{installed: true})
		os.Remove(path)
		if err := runService("test", []string{sub}); err != nil {
			t.Fatalf("service %s = %v", sub, err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("service %s took no lock: %v", sub, err)
		}
		if _, err := os.Lstat(file.Base); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("service %s created the device directory: %v", sub, err)
		}
	}
}

// --purge without a device directory creates none and reports nothing deleted.
func TestPurgeOnACleanHostCreatesNoDeviceDirectory(t *testing.T) {
	useTestServiceLock(t)
	file := asRoot(t, &fakeManager{uninstallErr: service.ErrNotInstalled})
	out := captureStderr(t, func() {
		if err := runService("test", []string{"uninstall", "--purge"}); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Lstat(file.Base); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("device directory after purge: %v, want none", err)
	}
	if strings.Contains(out, "deleted ") || !strings.Contains(out, "nothing to delete") {
		t.Errorf("purge output %q, want nothing to delete and no deleted line", out)
	}
	if err := os.Mkdir(file.Base, 0o700); err != nil {
		t.Fatal(err)
	}
	out = captureStderr(t, func() {
		if err := runService("test", []string{"uninstall", "--purge"}); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(out, "deleted "+file.Path) {
		t.Errorf("purge without a config printed %q, want no deleted line for %s", out, file.Path)
	}
}

// `service uninstall --purge` holds the service-definition lock through the
// purge, so no setup step writes a setup record (the PAM service digest, the
// launcher socket digest) while the purge removes the records.
func TestPurgeHoldsTheServiceDefinitionLock(t *testing.T) {
	m := &fakeManager{uninstallErr: service.ErrNotInstalled}
	file := asRoot(t, m)
	writeDevices(t, file)
	useTestServiceLock(t)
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
