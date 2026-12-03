//go:build !windows

package launcher

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// StatFileID returns the identity of the regular file at path, following
// symlinks. Any other file is an error wrapping fs.ErrInvalid.
func StatFileID(path string) (FileID, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileID{}, err
	}
	if !fi.Mode().IsRegular() {
		return FileID{}, &fs.PathError{Op: "stat", Path: path, Err: fmt.Errorf("not a regular file: %w", fs.ErrInvalid)}
	}
	st := fi.Sys().(*syscall.Stat_t)
	return FileID{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}, nil
}
