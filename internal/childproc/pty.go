//go:build linux || darwin

package childproc

import (
	"fmt"
	"os"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// OpenPTY opens a PTY whose master is pollable: closing it ends a blocked Read
// or Write and hangs up the slave, whose writers get EIO and readers EOF. The
// macOS master of creack/pty is blocking, and Close interrupts neither.
func OpenPTY() (master, slave *os.File, err error) {
	blocking, slave, err := pty.Open()
	if err != nil {
		return nil, nil, fmt.Errorf("open a pty: %w", err)
	}
	master, err = pollable(blocking)
	_ = blocking.Close()
	if err != nil {
		_ = slave.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// pollable returns a duplicate of f in the runtime poller. os.NewFile registers
// only non-blocking descriptors.
func pollable(f *os.File) (*os.File, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("pty master: %w", err)
	}
	fd, dupErr := -1, error(nil)
	if err := raw.Control(func(src uintptr) {
		fd, dupErr = unix.FcntlInt(src, unix.F_DUPFD_CLOEXEC, 0)
		if dupErr == nil {
			dupErr = unix.SetNonblock(fd, true)
		}
	}); err != nil {
		return nil, fmt.Errorf("pty master: %w", err)
	}
	if dupErr != nil {
		if fd != -1 {
			_ = unix.Close(fd)
		}
		return nil, fmt.Errorf("duplicate the pty master: %w", dupErr)
	}
	dup := os.NewFile(uintptr(fd), f.Name())
	// A file outside the poller has no deadlines, and its Close would not
	// interrupt a pending Read.
	if err := dup.SetReadDeadline(time.Time{}); err != nil {
		_ = dup.Close()
		return nil, fmt.Errorf("pty master is not pollable: %w", err)
	}
	return dup, nil
}
