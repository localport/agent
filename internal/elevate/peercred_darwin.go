package elevate

import (
	"net"

	"golang.org/x/sys/unix"
)

const ioctlReadTermios = unix.TIOCGETA

// peerUID is the effective uid the kernel recorded for conn's peer
// (LOCAL_PEERCRED).
func peerUID(conn *net.UnixConn) (int, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credErr error
	if err := rc.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Uid), nil
}
