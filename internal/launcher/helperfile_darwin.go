package launcher

import (
	"os"
	"syscall"
)

// helperFile is the helper executable's identity (device, inode) when the
// server began serving. macOS has no /proc/self/exe or fexecve, so the helper
// starts by path, and after an upgrade replaced the file it would come from
// another release than the launcher. ok is false when the file was unreadable
// at that point; its start then fails on its own.
type helperFile struct {
	dev, ino uint64
	ok       bool
}

func recordHelperFile(path string) helperFile {
	fi, err := os.Stat(path)
	if err != nil {
		return helperFile{}
	}
	st := fi.Sys().(*syscall.Stat_t)
	return helperFile{dev: uint64(st.Dev), ino: uint64(st.Ino), ok: true}
}

// replaced reports whether path names no file or a different one.
func (h helperFile) replaced(path string) bool {
	if !h.ok {
		return false
	}
	now := recordHelperFile(path)
	return !now.ok || now.dev != h.dev || now.ino != h.ino
}
