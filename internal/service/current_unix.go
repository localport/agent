//go:build !windows

package service

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// fileCurrent reports whether path is a regular file, owned by the effective
// user and group, with exactly mode and content: what writeOwnedMode run by
// root leaves under a root:wheel directory. A missing file is not current.
func fileCurrent(path string, content []byte, mode os.FileMode) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errDefinition.With(err, "read "+path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || fi.Mode().Perm() != mode ||
		int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
		return false, nil
	}
	have, err := os.ReadFile(path)
	if err != nil {
		return false, errDefinition.With(err, "read "+path)
	}
	return bytes.Equal(have, content), nil
}
