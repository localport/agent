//go:build !windows

package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/localport/agent/internal/security"
)

// The service-definition lock file, root-owned 0600. It is never unlinked, so
// two writers never lock different files. macOS uses /var/db, since group
// daemon can write to its /var/run.
const (
	linuxServiceLockPath  = "/run/localport-service.lock"
	darwinServiceLockPath = "/var/db/localport/service.lock"
)

// serviceConfigLockWait bounds the wait for another writer.
var serviceConfigLockWait = 2 * time.Minute

// serviceLockPoll is how often a waiting writer tries the lock again: flock
// has no timed wait.
const serviceLockPoll = 200 * time.Millisecond

// Tests replace these.
var (
	serviceLockPath = func() string {
		if runtime.GOOS == "darwin" {
			return darwinServiceLockPath
		}
		return linuxServiceLockPath
	}
	ensureServiceLockDir = func(path string) error {
		if runtime.GOOS != "darwin" {
			return nil
		}
		return security.EnsureSystemLockDir(filepath.Dir(path), 0)
	}
	openServiceLock = func(path string) (*os.File, error) { return security.OpenSystemLock(path, 0, 0o600) }
)

// lockServiceDefinitions serializes every writer of the device service
// definitions (up, service install, uninstall and upgrade, and the package
// hooks that run them). It waits at most serviceConfigLockWait, then refuses
// with AG091. Only root writes a service definition, so an unprivileged caller
// takes no lock.
func lockServiceDefinitions(ctx context.Context) (func(), error) {
	if !privilegedProcess() {
		return func() {}, nil
	}
	path := serviceLockPath()
	if err := ensureServiceLockDir(path); err != nil {
		return nil, errServiceConfigBusy.With(err, "")
	}
	f, err := openServiceLock(path)
	if err != nil {
		return nil, errServiceConfigBusy.With(err, "")
	}
	deadline := time.Now().Add(serviceConfigLockWait)
	for {
		held, err := security.TryLockFile(f)
		if err != nil {
			f.Close()
			return nil, errServiceConfigBusy.With(err, path)
		}
		if held {
			// Closing the descriptor releases the flock.
			return func() { f.Close() }, nil
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, errServiceConfigBusy.With(nil, "another up, service command or package script holds "+path)
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, errServiceConfigBusy.With(ctx.Err(), path)
		case <-time.After(serviceLockPoll):
		}
	}
}
