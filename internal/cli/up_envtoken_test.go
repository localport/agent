package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	args := []string{"--api", "https://127.0.0.1:1", "--wait", "0", "--foreground"}

	if err := runUp("test", args); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || len(*served) != 1 || (*served)[0].Identity != ref {
		t.Fatalf("first start: %d enrolments, served %v; want one enrolment serving %s", *calls, *served, ref)
	}
	*served = nil
	// A restarted container starts with its environment again.
	t.Setenv(joinTokenEnv, "lpj_x")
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

// An unprivileged up that enrols a second device serves every device of the
// config under its run.lock, as `localport run` and the upgrade re-exec do.
func TestUnprivilegedUpServesEveryDevice(t *testing.T) {
	asUnprivileged(t)
	stored := config.LocalDevice{Identity: deviceRef("factory.gw-01")}
	storedConfig(t, stored)
	newRef := deviceRef("factory.gw-02")
	fakeEnrol(t, newRef)
	served := serveCapture(t)
	if err := runUp("test", userUpArgs); err != nil {
		t.Fatal(err)
	}
	if len(*served) != 2 || (*served)[0].Identity != stored.Identity || (*served)[1].Identity != newRef {
		t.Fatalf("served %v, want %s and %s", *served, stored.Identity, newRef)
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
	if err := runUp("test", userUpArgs); err != nil {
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
		if err := runUp("test", []string{"--api", "https://127.0.0.1:1", "--wait", "0", "--foreground"}); err != nil {
			t.Fatal(err)
		}
		if spent != tc.want {
			t.Fatalf("value %q, file %q: spent %q, want %q", tc.value, tc.file, spent, tc.want)
		}
	}
	if resumesDevices(nil, true) {
		t.Fatal("a bare up with a token in the environment resumes instead of enrolling")
	}
	if !resumesDevices(nil, false) {
		t.Fatal("a bare up without a token in the environment does not resume devices")
	}
}

// up removes both token variables from its environment before it acts, so
// the upgrade re-exec of run, a service manager call or any other child
// never inherits the token or its file's path; the resume path included.
func TestUpRemovesTheJoinTokenVariables(t *testing.T) {
	asUnprivileged(t)
	secret := filepath.Join(securitytest.SecretDir(t), "join")
	if err := os.WriteFile(secret, []byte("lpj_file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--api", "https://127.0.0.1:1", "--wait", "0"}, // enrols from the environment
		{"lpj_arg", "--api", "https://127.0.0.1:1", "--wait", "0"},
		{"gw-01"}, // resumes a device
	} {
		t.Setenv(identity.HomeEnv, t.TempDir())
		t.Setenv(joinTokenEnv, "lpj_value")
		t.Setenv(joinTokenEnv+"_FILE", secret)
		fakeEnrol(t, deviceRef("factory.gw-01"))
		serveCapture(t)
		_ = runUp("test", args)
		for _, name := range []string{joinTokenEnv, joinTokenEnv + "_FILE"} {
			if v, ok := os.LookupEnv(name); ok {
				t.Errorf("up %q left %s=%q in the environment", args, name, v)
			}
		}
	}
}

// A value from the environment that is no join token is any secret mounted
// by mistake: the refusal names the variable and holds no byte of the value.
func TestEnvValueThatIsNoJoinTokenIsNeverEchoed(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	const password = "hunter2-db-Pa55word"
	secret := filepath.Join(securitytest.SecretDir(t), "db_password")
	if err := os.WriteFile(secret, []byte(password+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ value, file, source string }{
		{password, "", joinTokenEnv},
		{"", secret, joinTokenEnv + "_FILE"},
	} {
		t.Setenv(joinTokenEnv, tc.value)
		t.Setenv(joinTokenEnv+"_FILE", tc.file)
		calls := fakeEnrol(t, deviceRef("factory.gw-01"))
		err := runUp("test", []string{"--api", "https://127.0.0.1:1", "--wait", "0"})
		if !errors.Is(err, errNotJoinToken) {
			t.Fatalf("%s: up = %v, want %v", tc.source, err, errNotJoinToken)
		}
		rendered, _ := errcode.Render(err)
		text := rendered + err.Error()
		for _, part := range []string{password, "hunter2", "Pa55word"} {
			if strings.Contains(text, part) {
				t.Fatalf("%s: the refusal echoes the value: %q", tc.source, text)
			}
		}
		if !strings.Contains(text, tc.source) {
			t.Fatalf("%s: the refusal does not name the variable: %q", tc.source, text)
		}
		if *calls != 0 {
			t.Fatalf("%s: a value that is no join token reached enrolment", tc.source)
		}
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

// An elevated up whose environment token is unused because the machine
// holds a device makes the service serve that device: it installs a missing
// service (an install that failed on the first start, or a service
// uninstall), starts a stopped one and leaves a running one alone.
func TestUnusedEnvJoinTokenMakesTheServiceServe(t *testing.T) {
	for _, c := range []struct {
		name                       string
		installed                  bool
		mainPID                    int
		wantInstalls, wantRestarts int
	}{
		{name: "service missing", wantInstalls: 1},
		{name: "service stopped", installed: true, wantRestarts: 1},
		{name: "service running", installed: true, mainPID: os.Getpid() + 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &fakeManager{installErr: errors.New("start-limit-hit")}
			asRoot(t, m)
			calls := fakeEnrol(t, deviceRef("factory.gw-01"))
			t.Setenv(joinTokenEnv, "lpj_x")
			args := []string{"--api", "https://127.0.0.1:1", "--wait", "0"}
			if err := runUp("test", args); !errors.Is(err, errcode.New(errcode.EnrolledNotInstalled)) {
				t.Fatalf("first start = %v, want the failed install", err)
			}
			m.installErr, m.installs = nil, 0
			m.installed, m.mainPID = c.installed, c.mainPID
			t.Setenv(joinTokenEnv, "lpj_x")
			if err := runUp("test", args); err != nil {
				t.Fatal(err)
			}
			if *calls != 1 || m.installs != c.wantInstalls || m.restarts != c.wantRestarts {
				t.Fatalf("enrolments %d, installs %d, restarts %d; want 1, %d, %d", *calls, m.installs, m.restarts, c.wantInstalls, c.wantRestarts)
			}
		})
	}
}
