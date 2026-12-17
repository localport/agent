package sessionhelper

import (
	"errors"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// A held leader is signalled by pid while its exit watch is quiet; once it
// exited and was reaped, freeing the pid for reuse, nothing is sent.
func TestHeldLeaderIsNotSignalledAfterItsExit(t *testing.T) {
	var sent []unix.Signal
	t.Cleanup(func(old func(int, unix.Signal) error) func() {
		return func() { killPid = old }
	}(killPid))
	killPid = func(pid int, sig unix.Signal) error {
		sent = append(sent, sig)
		return unix.Kill(pid, sig)
	}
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
	if len(sent) != 1 || sent[0] != 0 {
		t.Fatalf("signals sent by pid %v, want only the probe while alive", sent)
	}
}

// A leader already gone when the end decision records it is not held.
func TestHoldLeaderRefusesAGoneProcess(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if l, err := holdLeader(cmd.Process.Pid); !errors.Is(err, unix.ESRCH) {
		if l != nil {
			l.release()
		}
		t.Fatalf("holdLeader of a reaped pid: %v, want ESRCH", err)
	}
}
