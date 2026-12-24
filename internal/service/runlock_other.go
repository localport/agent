//go:build !darwin

package service

import (
	"errors"
	"os"

	"github.com/localport/agent/internal/security"
)

// createLockedRunLock is for tests here. Only macOS makes run copies.
func createLockedRunLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	held, err := security.TryLockFile(f)
	if err == nil && !held {
		err = errors.New("the lock is held")
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
