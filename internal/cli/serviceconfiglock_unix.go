//go:build !windows

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

// serviceLockName is the service-definition lock file in the machine-wide
// device directory, root:root 0600, created on first use and kept.
const serviceLockName = "service.lock"

// serviceConfigLockWait bounds the wait for another writer.
var serviceConfigLockWait = 2 * time.Minute

// serviceLockPoll is how often a waiting writer tries the lock again: flock
// has no timed wait.
const serviceLockPoll = 200 * time.Millisecond

// serviceLockDir and openServiceLock are the device directory and
// security.OpenSystemLock as root:root 0600; tests replace them.
var (
	serviceLockDir = func() (string, error) {
		file, err := systemLocalConfig()
		if err != nil {
			return "", err
		}
		return filepath.Dir(file.Path), nil
	}
	// ensureServiceLockDir makes a root-only directory; prepareSystemLayout gives
	// it to the agent's group.
	ensureServiceLockDir = func(dir string) error { return security.EnsureSystemDir(dir, 0) }
	openServiceLock      = func(path string) (*os.File, error) { return security.OpenSystemLock(path, 0, 0o600) }
)

// lockServiceDefinitions serializes every writer of the device service
// definitions (up, service install, uninstall and upgrade, and the package
// hooks that run them). It waits at most serviceConfigLockWait, then refuses
// with AG091. Without a device directory there is no lock file and the lock is not taken:
// up and lockInstalledService create it first.
func lockServiceDefinitions(ctx context.Context) (func(), error) {
	dir, err := serviceLockDir()
	if err != nil {
		return nil, errServiceConfigBusy.With(err, "")
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return func() {}, nil
	} else if err != nil {
		return nil, errServiceConfigBusy.With(err, "")
	}
	path := filepath.Join(dir, serviceLockName)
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

// lockInstalledService is lockServiceDefinitions for a command on the service
// of m, nil without a supported manager. While m has a service, or a part of
// one, or an install asked for one, it creates a deleted device directory,
// which holds the lock file.
func lockInstalledService(ctx context.Context, m service.Manager) (func(), error) {
	dir, err := serviceLockDir()
	if err != nil {
		return nil, errServiceConfigBusy.With(err, "")
	}
	if _, err := os.Lstat(dir); m != nil && errors.Is(err, fs.ErrNotExist) {
		found, err := m.Installed()
		if err == nil && !found {
			found, err = m.StatusPathOwned()
		}
		if err == nil && !found {
			found = serviceIntended()
		}
		// Any other error is the command's to report.
		if err == nil && found || errors.Is(err, service.ErrOtherInstall) {
			if err := ensureServiceLockDir(dir); err != nil {
				return nil, errServiceConfigBusy.With(err, "")
			}
		}
	}
	return lockServiceDefinitions(ctx)
}
