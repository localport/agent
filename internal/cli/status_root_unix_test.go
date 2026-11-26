//go:build !windows

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/localport/agent/internal/status"
)

// statusDevicesOutput runs the agent account's part of root's status with
// args over the config writeDevices writes and returns what it printed.
func statusDevicesOutput(t *testing.T, args []string) string {
	t.Helper()
	file := asRoot(t, &fakeManager{installed: true})
	writeDevices(t, file)
	prevChild, prevRead := asAgentChild, readDocument
	t.Cleanup(func() { asAgentChild, readDocument = prevChild, prevRead })
	asAgentChild = true

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	runErr := runStatusDevicesChild(args)
	os.Stdout = stdout
	w.Close()
	out, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Fatalf("status-devices %q = %v", args, runErr)
	}
	return string(out)
}

// The agent account prints the live states from the status connection root
// opened and passed it: the status endpoint's mode admits root and the status
// group, not the agent account.
func TestStatusDevicesChildReadsRootsConnection(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	launcherEnd := os.NewFile(uintptr(fds[0]), "launcher end")
	doc := status.Document{Version: status.Version, Devices: []status.Device{{Identity: deviceRef("factory.gw-01").Identity, State: status.StateRunning}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := launcherEnd.Write(raw); err != nil {
		t.Fatal(err)
	}
	launcherEnd.Close()
	prevFD := statusConnFD
	t.Cleanup(func() { statusConnFD = prevFD })
	statusConnFD = uintptr(fds[1])

	out := statusDevicesOutput(t, nil)
	if !strings.Contains(out, "device     "+deviceRef("factory.gw-01").String()+"\n  state    running") || strings.Contains(out, "states ") {
		t.Fatalf("status-devices with root's connection:\n%s", out)
	}
}

// Without a connection the agent account prints root's reason, sanitized,
// and the config's states.
func TestStatusDevicesChildPrintsRootsReason(t *testing.T) {
	out := statusDevicesOutput(t, []string{"status unavailable: the session launcher is not running\x1b[2J"})
	if !strings.Contains(out, "states     status unavailable: the session launcher is not running") || strings.Contains(out, "\x1b") || !strings.Contains(out, "state    configured") {
		t.Fatalf("status-devices with root's reason:\n%q", out)
	}
	if bytes.Contains([]byte(out), []byte("may not read")) {
		t.Fatalf("status-devices blamed the agent account:\n%s", out)
	}
}
