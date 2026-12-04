//go:build cgo && (linux || darwin)

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/service"
)

// statusPathInstalled reports whether an installed launcher owns the status
// socket path: the device service is installed under the service manager m
// (systemd socket unit, launchd io.localport.session, OpenRC or procd
// launcher), whether or not it answers now. A host with no supported
// service manager (mErr ErrUnsupported) has none. Without one, a socket at
// the path is a crashed run's leftover, since run.lock excludes a second
// run. No connect decides it: macOS answers a full backlog with
// ECONNREFUSED, the same as a dead socket.
func statusPathInstalled(m service.Manager, mErr error) (bool, error) {
	if errors.Is(mErr, service.ErrUnsupported) {
		return false, nil
	}
	if mErr != nil {
		return false, mErr
	}
	return m.Installed()
}

// bindSocket binds a root-owned socket at path with group gid and mode 0660
// (the umask is set before bind, so it is never wider), inside a root:root
// 0755 directory it creates or corrects. A leftover socket at path is
// replaced; anything else there fails.
func bindSocket(path string, gid uint32) (*net.UnixListener, error) {
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || st.Uid != 0 {
		return nil, fmt.Errorf("%s is not a root-owned directory", dir)
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	old := unix.Umask(0o117)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	unix.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chown(path, 0, int(gid)); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// runStatusSocket is the status endpoint a per-run launcher bound. Its
// socket file stays when the listener closes; remove deletes it only while
// path still holds the inode bound here, so a path another server bound
// since is left to it.
type runStatusSocket struct {
	*net.UnixListener
	path     string
	dev, ino uint64
}

// bindRunStatus binds the status endpoint at path with group gid for a
// per-run launcher, replacing a leftover socket. The caller has checked that
// no installed launcher owns path (statusPathInstalled).
func bindRunStatus(path string, gid uint32) (*runStatusSocket, error) {
	ln, err := bindSocket(path, gid)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	dev, ino, err := fileID(path)
	if err != nil {
		ln.Close()
		return nil, err
	}
	return &runStatusSocket{UnixListener: ln, path: path, dev: dev, ino: ino}, nil
}

// remove removes the socket file while it is still the one bound here. It
// must run before the listener closes: the open listener keeps its inode
// allocated, so no socket bound at path since can have reused it.
func (s *runStatusSocket) remove() error {
	dev, ino, err := fileID(s.path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && (dev != s.dev || ino != s.ino) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.Remove(s.path)
}

func fileID(path string) (dev, ino uint64, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, 0, err
	}
	st := fi.Sys().(*syscall.Stat_t)
	return uint64(st.Dev), uint64(st.Ino), nil
}
