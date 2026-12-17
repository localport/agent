//go:build cgo && linux

package sessionhelper

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/hostmode"
)

func TestHostSessionMarkerName(t *testing.T) {
	if got := hostSessionEnvName(); got != hostmode.HelperEnvVar {
		t.Fatalf("the constructor reads %q, the launcher sets %q", got, hostmode.HelperEnvVar)
	}
}

// TestHostSessionConstructor runs this test binary with and without the
// marker. Without CAP_SYS_ADMIN the namespace entry fails, so a marked
// process must end in the constructor, before any Go code runs.
func TestHostSessionConstructor(t *testing.T) {
	if hasCapSysAdmin(t) {
		t.Skip("with CAP_SYS_ADMIN the constructor would enter PID 1's namespaces")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(marker string) (string, error) {
		cmd := exec.Command(exe, "-test.run=^TestHostSessionMarkerName$", "-test.v")
		cmd.Env = os.Environ()
		if marker != "" {
			cmd.Env = append(cmd.Env, hostmode.HelperEnvVar+"="+marker)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run("")
	if err != nil || !strings.Contains(out, "--- PASS: TestHostSessionMarkerName") {
		t.Fatalf("without the marker: %v\n%s", err, out)
	}
	out, err = run("0")
	if err != nil {
		t.Fatalf("with a marker other than 1: %v\n%s", err, out)
	}

	out, err = run("1")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("with the marker: %v, want exit status 1\n%s", err, out)
	}
	if !strings.Contains(out, "localport-session: enter the host namespaces: /proc/1/ns/") || strings.Contains(out, "TestHostSessionMarkerName") {
		t.Fatalf("with the marker the process reached Go code or gave no reason:\n%s", out)
	}
}

func hasCapSysAdmin(t *testing.T) bool {
	t.Helper()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		t.Fatal(err)
	}
	return data[unix.CAP_SYS_ADMIN/32].Effective&(1<<(unix.CAP_SYS_ADMIN%32)) != 0
}
