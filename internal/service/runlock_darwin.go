package service

import (
	"os"

	"golang.org/x/sys/unix"
)

// createLockedRunLock creates and locks path in one step (O_EXLOCK), so a
// concurrent sweepRunCopies never finds it unlocked.
func createLockedRunLock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_EXLOCK|unix.O_NONBLOCK, 0o600)
}
