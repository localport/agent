//go:build !linux

package childproc

import (
	"os"
	"path/filepath"
)

// Self is the path a process gives exec to start its own binary again: the
// running executable with every symlink resolved. Without /proc/self/exe a
// replaced file is not detected here; an unmanaged run checks its file at
// each session start instead.
func Self() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}
