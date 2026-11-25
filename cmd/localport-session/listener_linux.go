//go:build cgo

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

	"github.com/localport/agent/internal/launcher"
)

// errNoStatusSocket is a service whose units pass no status socket.
var errNoStatusSocket = errors.New("systemd passed no socket named " + fdNameStatus)

// listeners returns the launcher socket and the status endpoint: the sockets
// systemd passed, matched by FileDescriptorName, or both bound here (OpenRC,
// procd) by bindSocket, the launcher socket for agentGID and the status
// endpoint for statusGID. Their modes and groups are the access control. Only
// the launcher socket is required: without the status endpoint status is nil
// and statusErr says why.
func listeners(agentGID, statusGID uint32) (session, status *net.UnixListener, statusErr, err error) {
	fds, err := systemdFDs(os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS"), os.Getenv("LISTEN_FDNAMES"), os.Getpid())
	if err != nil {
		return nil, nil, nil, err
	}
	if fds != nil {
		os.Unsetenv("LISTEN_PID")
		os.Unsetenv("LISTEN_FDS")
		os.Unsetenv("LISTEN_FDNAMES")
		if session, err = passedListener(fds[fdNameSession], "localport-session.socket"); err != nil {
			return nil, nil, nil, err
		}
		fd, ok := fds[fdNameStatus]
		if !ok {
			return session, nil, errNoStatusSocket, nil
		}
		status, statusErr = passedListener(fd, "localport-status.socket")
		return session, status, statusErr, nil
	}
	return bindListeners(launcher.SocketPath, launcher.StatusSocketPath, agentGID, statusGID)
}

// bindListeners binds the session socket for agentGID and the status socket
// for statusGID, as listeners does without systemd.
func bindListeners(sessionPath, statusPath string, agentGID, statusGID uint32) (session, status *net.UnixListener, statusErr, err error) {
	if session, err = bindSocket(sessionPath, agentGID); err != nil {
		return nil, nil, nil, err
	}
	status, statusErr = bindSocket(statusPath, statusGID)
	return session, status, statusErr, nil
}

func passedListener(fd int, name string) (*net.UnixListener, error) {
	f := os.NewFile(uintptr(fd), name)
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("the socket systemd passed (%s): %w", name, err)
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		ln.Close()
		return nil, fmt.Errorf("the socket systemd passed (%s) is not a Unix socket", name)
	}
	return ul, nil
}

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
	// Only the launcher binds here; a leftover socket is from its last run.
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
