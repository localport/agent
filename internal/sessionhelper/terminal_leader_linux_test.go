package sessionhelper

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// Without pidfd_open the leader is not held, so the end path sends no
// delayed SIGKILL to a pid that may be reused.
func TestHoldLeaderWithoutPidfdHoldsNothing(t *testing.T) {
	t.Cleanup(func(old func(int, int) (int, error)) func() {
		return func() { pidfdOpen = old }
	}(pidfdOpen))
	pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }
	l, err := holdLeader(os.Getpid())
	if l != nil || !errors.Is(err, unix.ENOSYS) {
		t.Fatalf("holdLeader without pidfd: %v, %v; want nil and ENOSYS", l, err)
	}
}

// A held leader that exited and was reaped is not signalled: the pidfd
// names that process, never its reused pid.
func TestHeldLeaderIsNotSignalledAfterItsExit(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	l, err := holdLeader(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.release()
	if err := l.signal(0); err != nil {
		t.Fatalf("signal while alive: %v", err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err := l.signal(unix.SIGKILL); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("signal after the exit: %v, want ESRCH", err)
	}
}
