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
	"github.com/localport/agent/internal/launcher"
)

func TestHostSessionMarkerName(t *testing.T) {
	if got := hostSessionEnvName(); got != hostmode.HelperEnvVar {
		t.Fatalf("the constructor reads %q, the launcher sets %q", got, hostmode.HelperEnvVar)
	}
}

func TestHostSessionHelperModeName(t *testing.T) {
	if got := hostSessionHelperMode(); got != launcher.HelperMode {
		t.Fatalf("the constructor requires argv[1] %q, the launcher runs %q", got, launcher.HelperMode)
	}
}

// Only a marked helper enters the namespaces. Without CAP_SYS_ADMIN the entry
// fails, so that process ends in the constructor, before any Go code runs.
func TestHostSessionConstructor(t *testing.T) {
	if hasCapSysAdmin(t) {
		t.Skip("with CAP_SYS_ADMIN the constructor would enter PID 1's namespaces")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(marker string, helper bool) (string, error) {
		cmd := exec.Command(exe, "-test.run=^TestHostSessionMarkerName$", "-test.v")
		if helper {
			cmd.Args = []string{exe, launcher.HelperMode, "-test.run=^TestHostSessionMarkerName$", "-test.v"}
		}
		cmd.Env = os.Environ()
		if marker != "" {
			cmd.Env = append(cmd.Env, hostmode.HelperEnvVar+"="+marker)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run("", false)
	if err != nil || !strings.Contains(out, "--- PASS: TestHostSessionMarkerName") {
		t.Fatalf("without the marker: %v\n%s", err, out)
	}
	if out, err := run("1", false); err != nil || !strings.Contains(out, "--- PASS: TestHostSessionMarkerName") {
		t.Fatalf("with the marker in a mode other than the helper: %v\n%s", err, out)
	}
	if out, err := run("0", false); err != nil {
		t.Fatalf("with a marker other than 1: %v\n%s", err, out)
	}

	out, err = run("1", true)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("a helper with the marker: %v, want exit status 1\n%s", err, out)
	}
	if !strings.Contains(out, "localport: enter the host namespaces: /proc/1/ns/") || strings.Contains(out, "TestHostSessionMarkerName") {
		t.Fatalf("a helper with the marker reached Go code or gave no reason:\n%s", out)
	}
}

// The constructor may decide "not the helper" only from a complete read
// shorter than one page.
func TestHostSessionConstructorArgvBounds(t *testing.T) {
	if hasCapSysAdmin(t) {
		t.Skip("with CAP_SYS_ADMIN the constructor would enter PID 1's namespaces")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// bufSize is the constructor's buffer: one page, the mode with its NUL,
	// one more byte.
	bufSize := 4096 + len(launcher.HelperMode) + 1 + 1
	for _, tc := range []struct {
		name    string
		argv0   int
		argv1   bool
		decided bool
	}{
		{"argv0 alone under a page", 4094, false, true},
		{"argv0 alone filling a page", 4095, false, false},
		{"argv0 filling the buffer", bufSize - 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(exe)
			cmd.Args = []string{strings.Repeat("x", tc.argv0)}
			if tc.argv1 {
				cmd.Args = append(cmd.Args, launcher.HelperMode)
			}
			cmd.Env = append(os.Environ(), hostmode.HelperEnvVar+"=1", constructorProbeEnv+"=1")
			out, err := cmd.CombinedOutput()
			if tc.decided {
				if err != nil || string(out) != constructorProbePassed {
					t.Fatalf("got %v, want Go code to run\n%s", err, out)
				}
				return
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "argv[1] undecided") {
				t.Fatalf("got %v, want the constructor to end the process\n%s", err, out)
			}
		})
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
