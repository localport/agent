//go:build !linux && !darwin && !windows

package recording

import (
	"errors"
	"fmt"
)

// Terminal sessions, and so recordings, do not run on these platforms.

func availableBytes(path string) (uint64, error) {
	return 0, fmt.Errorf("free space of %s: %w", path, errors.ErrUnsupported)
}

func diskFull(error) bool { return false }
