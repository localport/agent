package sessionhelper

import "golang.org/x/sys/unix"

// sessionLeader is a process held for the end path's SIGKILL: fd is a kqueue
// watching its exit (release closes it), and exited latches once it fired.
type sessionLeader struct {
	pid    int
	fd     int
	exited bool
}

// killPid is unix.Kill; tests replace it.
var killPid = unix.Kill

// holdLeader holds the session leader by pid with a kqueue EVFILT_PROC
// NOTE_EXIT watch registered now, so a pid is signalled only while the watch
// reports it alive, never after reuse. ESRCH means the leader is gone.
func holdLeader(pid int) (*sessionLeader, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(kq)
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err := unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil); err != nil {
		_ = unix.Close(kq)
		return nil, err
	}
	return &sessionLeader{pid: pid, fd: kq}, nil
}

// signal, called with procMu held, sends sig unless the exit watch fired; a
// failed poll sends nothing.
func (l *sessionLeader) signal(sig unix.Signal) error {
	if !l.exited {
		events := make([]unix.Kevent_t, 1)
		n, err := unix.Kevent(l.fd, nil, events, &unix.Timespec{})
		if err != nil {
			return err
		}
		l.exited = n > 0
	}
	if l.exited {
		return unix.ESRCH
	}
	return killPid(l.pid, sig)
}

func (l *sessionLeader) release() { _ = unix.Close(l.fd) }

// hangupSession sends the SIGHUP of a terminal hangup to the foreground group
// and the session leader. The revoke runs before the master's real close
// (deferred while the reader blocks on the master) and detaches the slave
// from its session, so the kernel's hangup reaches nobody.
func hangupSession(foreground int, leader *sessionLeader) {
	if foreground > 0 {
		_ = unix.Kill(-foreground, unix.SIGHUP)
	}
	if leader != nil {
		_ = leader.signal(unix.SIGHUP)
	}
}
