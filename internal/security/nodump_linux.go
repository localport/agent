//go:build linux

package security

import (
	"os"

	"golang.org/x/sys/unix"
)

// HardenProcess marks the process non-dumpable (PR_SET_DUMPABLE), so the bearer
// token the agent keeps for reconnects is out of core dumps and of same-user
// ptrace and /proc/<pid>/mem; only root can attach. LOCALPORT_ALLOW_COREDUMP=1
// keeps the process dumpable for debugging. Errors are ignored.
func HardenProcess() {
	if os.Getenv("LOCALPORT_ALLOW_COREDUMP") == "1" {
		return
	}
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
