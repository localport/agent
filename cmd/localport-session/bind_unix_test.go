//go:build cgo && (linux || darwin)

package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/service"
)

// shortDir is a temporary directory whose socket paths fit sun_path.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lp-bind-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// staleSocket leaves a socket file at path that nobody listens on.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

// installManager is a service manager whose only answer is StatusPathOwned.
type installManager struct {
	service.Manager
	installed bool
	err       error
}

func (m installManager) StatusPathOwned() (bool, error) { return m.installed, m.err }

// The status path is the installed launcher's whenever the device service is
// installed, answering or not; with no supported service manager nobody owns
// it; a failed check binds nothing.
func TestStatusPathInstalled(t *testing.T) {
	checkErr := errors.New("systemctl failed")
	for _, c := range []struct {
		name          string
		m             service.Manager
		mErr          error
		want, wantErr bool
	}{
		{name: "installed", m: installManager{installed: true}, want: true},
		{name: "not installed", m: installManager{}},
		{name: "no supported service manager", mErr: service.ErrUnsupported},
		{name: "manager detection fails", mErr: checkErr, wantErr: true},
		{name: "install check fails", m: installManager{err: service.ErrOtherInstall}, wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := statusPathOwned(c.m, c.mErr)
			if got != c.want || (err != nil) != c.wantErr {
				t.Fatalf("statusPathOwned = %v, %v; want %v, error %v", got, err, c.want, c.wantErr)
			}
		})
	}
}

// remove deletes the socket file only while it is the inode bound here: a
// path another listener bound since is left, a missing one is no error.
func TestRunStatusSocketRemove(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "status.sock")
	bound := func() *runStatusSocket {
		t.Helper()
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		dev, ino, err := fileID(path)
		if err != nil {
			t.Fatal(err)
		}
		return &runStatusSocket{UnixListener: ln, path: path, dev: dev, ino: ino}
	}

	// remove runs while the listener is open, as runBrokerLauncher calls it.
	ours := bound()
	if err := ours.remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("our own socket was left (%v)", err)
	}
	if err := ours.remove(); err != nil {
		t.Fatalf("remove of a missing socket = %v, want nil", err)
	}
	_ = ours.Close()

	ours = bound()
	defer ours.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	theirs := bound()
	defer theirs.Close()
	if err := ours.remove(); err != nil {
		t.Fatal(err)
	}
	if dev, ino, err := fileID(path); err != nil || dev != theirs.dev || ino != theirs.ino {
		t.Fatalf("the socket another listener bound was removed or replaced (%v)", err)
	}
}

// A stale socket at the path is replaced and removed at the end (root only:
// bindSocket makes the socket root's).
func TestRootBindRunStatus(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("bindSocket chowns the socket to root")
	}
	dir := shortDir(t)
	path := filepath.Join(dir, "run", "status.sock")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	staleSocket(t, path)
	ln, err := bindRunStatus(path, 0)
	if err != nil || ln == nil {
		t.Fatalf("bindRunStatus over a stale socket = %v, %v; want it bound", ln, err)
	}
	err = ln.remove()
	_ = ln.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the bound socket was left (%v)", err)
	}
}
