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
	openServiceLock = func(path string) (*os.File, error) { return security.OpenSystemLock(path, 0, 0o600) }
)

// lockServiceDefinitions serializes every writer of the device service
// definitions (up, service install, uninstall and upgrade, and the package
// hooks that run them). It waits at most serviceConfigLockWait, then refuses
// with AG091. Without a device directory nothing is installed to lock.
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
