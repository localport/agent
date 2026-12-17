package sessionhelper

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// sessionLeader is a process held for the end path's SIGKILL by its pidfd,
// fd. release closes fd.
type sessionLeader struct {
	pid int
	fd  int
}

// pidfdOpen is unix.PidfdOpen; tests replace it.
var pidfdOpen = unix.PidfdOpen

// holdLeader holds the session leader pid as a pidfd, so a reused pid is
// never signalled. ESRCH means the leader is gone; ENOSYS (pidfd_open needs
// Linux 5.3) leaves it unheld, without the delayed SIGKILL.
func holdLeader(pid int) (*sessionLeader, error) {
	fd, err := pidfdOpen(pid, 0)
	switch {
	case errors.Is(err, unix.ENOSYS):
		return nil, fmt.Errorf("pidfd_open is unavailable, so the leader gets no delayed SIGKILL: %w", err)
	case err != nil:
		return nil, err
	}
	return &sessionLeader{pid: pid, fd: fd}, nil
}

func (l *sessionLeader) signal(sig unix.Signal) error {
	return unix.PidfdSendSignal(l.fd, sig, nil, 0)
}

func (l *sessionLeader) release() { _ = unix.Close(l.fd) }

// hangupSession does nothing on Linux: closing the master hangs up the slave,
// and the kernel sends SIGHUP to the session leader and foreground group.
func hangupSession(int, *sessionLeader) {}
