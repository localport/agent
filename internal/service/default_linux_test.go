//go:build linux

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/hostmode"
)

// Under --pid=host the agent-host container sees the host's PID 1: an
// OpenWrt host's procd must not move the container's state directory.
func TestHostModeIgnoresTheHostsProcd(t *testing.T) {
	comm := filepath.Join(t.TempDir(), "comm")
	if err := os.WriteFile(comm, []byte("procd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := procOneComm
	procOneComm = comm
	t.Cleanup(func() { procOneComm = old })

	if !procdBooted() {
		t.Fatal("procdBooted = false for a procd PID 1 outside host mode")
	}
	t.Setenv(hostmode.EnvVar, "1")
	if procdBooted() {
		t.Fatal("procdBooted = true in host mode")
	}
	if got, want := SystemStateDir("/etc/localport-device"), "/var/lib/localport"; got != want {
		t.Fatalf("SystemStateDir in host mode = %q, want %q", got, want)
	}
}
