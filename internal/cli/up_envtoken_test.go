package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/securitytest"
)

// serveCapture replaces serveEnrolled for the test and returns the devices
// the last run served.
func serveCapture(t *testing.T) *[]config.LocalDevice {
	t.Helper()
	var served []config.LocalDevice
	prev := serveEnrolled
	t.Cleanup(func() { serveEnrolled = prev })
	serveEnrolled = func(_ context.Context, _ string, _ deviceHome, devices []config.LocalDevice, _, _ bool, _ func() ([]config.LocalDevice, error)) error {
		served = devices
		return nil
	}
	return &served
}

// A join token from the environment enrols a machine that holds no device;
// a restarted container's up then spends nothing and serves the held device.
func TestEnvJoinTokenIsSpentOnlyWithoutADevice(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	ref := deviceRef("factory.gw-01")
	calls := fakeEnrol(t, ref)
	served := serveCapture(t)
	t.Setenv(joinTokenEnv, "lpj_x")
	args := []string{"--api", "https://127.0.0.1:1", "--wait", "0"}

	if err := runUp("test", args); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || len(*served) != 1 || (*served)[0].Identity != ref {
		t.Fatalf("first start: %d enrolments, served %v; want one enrolment serving %s", *calls, *served, ref)
	}
	*served = nil
	if err := runUp("test", args); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 {
		t.Fatalf("restart spent the join token again (%d enrolments)", *calls)
	}
	if len(*served) != 1 || (*served)[0].Identity != ref {
		t.Fatalf("restart served %v, want the held %s", *served, ref)
	}
}

// A token given as the argument is spent even when the machine holds a device.
func TestArgumentJoinTokenIsSpentBesideAHeldDevice(t *testing.T) {
	asUnprivileged(t)
	stored := config.LocalDevice{Identity: deviceRef("factory.gw-01")}
	storedConfig(t, stored)
	calls := fakeEnrol(t, stored.Identity)
	serveCapture(t)
	t.Setenv(joinTokenEnv, "lpj_unused")
	if err := runUp("test", upArgs); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 {
		t.Fatalf("argument token: %d enrolments, want 1", *calls)
	}
}

// LOCALPORT_JOIN_TOKEN wins over the file LOCALPORT_JOIN_TOKEN_FILE names,
// and the file alone is read; a bare up with either set enrols.
func TestEnvJoinTokenSources(t *testing.T) {
	asUnprivileged(t)
	secret := filepath.Join(securitytest.SecretDir(t), "join")
	if err := os.WriteFile(secret, []byte("lpj_file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ value, file, want string }{
		{"", secret, "lpj_file"},
		{"lpj_value", secret, "lpj_value"},
	} {
		t.Setenv(identity.HomeEnv, t.TempDir())
		t.Setenv(joinTokenEnv, tc.value)
		t.Setenv(joinTokenEnv+"_FILE", tc.file)
		fakeEnrol(t, deviceRef("factory.gw-01"))
		serveCapture(t)
		var spent string
		prev := enrolDevice
		enrolDevice = func(c *identity.Client, ctx context.Context, token string, wait time.Duration, notice identity.RetryNotice) (*identity.Material, error) {
			spent = token
			return prev(c, ctx, token, wait, notice)
		}
		if resumesDevices(nil) {
			t.Fatal("a bare up with a token in the environment resumes instead of enrolling")
		}
		if err := runUp("test", []string{"--api", "https://127.0.0.1:1", "--wait", "0"}); err != nil {
			t.Fatal(err)
		}
		if spent != tc.want {
			t.Fatalf("value %q, file %q: spent %q, want %q", tc.value, tc.file, spent, tc.want)
		}
	}
	t.Setenv(joinTokenEnv, "")
	t.Setenv(joinTokenEnv+"_FILE", "")
	if !resumesDevices(nil) {
		t.Fatal("a bare up without a token in the environment does not resume devices")
	}
}

// In the agent-host image the preflight runs before any argument is acted
// on: a container without the host-mode privileges reports that, not a
// missing token, and spends nothing.
func TestHostModeUpRunsThePreflightFirst(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	t.Setenv(hostmode.EnvVar, "1")
	if hostmode.Check() == nil {
		t.Skip("this environment passes the host-mode preflight")
	}
	calls := fakeEnrol(t, deviceRef("factory.gw-01"))
	for _, args := range [][]string{nil, {"lpj_x", "--api", "https://127.0.0.1:1", "--wait", "0"}, {"--config", "x.yaml"}} {
		err := runUp("test", args)
		if err == nil || errors.Is(err, errcode.New(errcode.JoinTokenRequired)) || errors.Is(err, errcode.New(errcode.InvalidConfigValue)) {
			t.Fatalf("up %q = %v, want the preflight refusal", args, err)
		}
	}
	if *calls != 0 {
		t.Fatalf("enrolled %d times", *calls)
	}
}
