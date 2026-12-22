package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/status"
)

// stubReply makes status read reply and err instead of the status endpoint.
func stubReply(t *testing.T, reply status.Reply, err error) {
	t.Helper()
	saved := readReply
	t.Cleanup(func() { readReply = saved })
	readReply = func(context.Context) (status.Reply, error) { return reply, err }
}

func TestStatusPrintsServiceAndDevices(t *testing.T) {
	file := asRoot(t, &fakeManager{installed: true, mainPID: 42})
	writeDevices(t, file)
	p := launcher.Probe{PAM: true, FullDiskAccess: launcher.FullDiskAccessGranted, S4U: launcher.S4ULocal}
	stubReply(t, status.Reply{
		Document: &status.Document{Version: status.Version, Devices: []status.Device{{Identity: deviceRef("factory.gw-01").Identity, State: status.StateRunning}}},
		Facts:    &launcher.StatusFacts{Probe: p, CheckedAt: time.Now().Add(-12 * time.Second)},
	}, nil)
	var out bytes.Buffer
	if err := printStatus(context.Background(), &out); err != nil {
		t.Fatalf("status = %v", err)
	}
	auth := map[string]string{"windows": "s4u"}[runtime.GOOS]
	if auth == "" {
		auth = "pam"
	}
	for _, want := range []string{"running, pid 42", "config     " + file.Path, "device     " + deviceRef("factory.gw-01").String(), "  state    running", "session_account false", "launcher   session auth " + auth + " (checked 12s ago)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output lacks %q:\n%s", want, out.String())
		}
	}
}

// status prints the facts the launcher sent with their age and asks it for
// no probe; a fact it could not give is unknown with the reason.
func TestStatusPrintsTheLaunchersFacts(t *testing.T) {
	saved := probe
	t.Cleanup(func() { probe = saved })
	probe = func(context.Context) (launcher.Probe, error) {
		t.Error("status probed the launcher")
		return launcher.Probe{}, nil
	}
	now := time.Now()
	checked := &launcher.StatusFacts{Probe: launcher.Probe{PAM: false, FullDiskAccess: launcher.FullDiskAccessDenied, S4U: launcher.S4UDomainUnreachable}, CheckedAt: now.Add(-90 * time.Second)}
	known := map[string]string{
		"linux":   "launcher   session auth no_pam (checked 1m30s ago)\n",
		"darwin":  "launcher   session auth no_pam (checked 1m30s ago)\nlauncher   full disk access denied (checked 1m30s ago)\n  sessions cannot open Desktop, Documents, Downloads and other folders macOS protects\n  to allow it: System Settings > Privacy & Security > Full Disk Access, click +, choose Localport in Applications\n",
		"windows": "launcher   session auth s4u_domain_unreachable (checked 1m30s ago)\n",
	}[runtime.GOOS]
	for _, c := range []struct {
		name  string
		facts *launcher.StatusFacts
		err   error
		want  string
	}{
		{"checked", checked, nil, known},
		{"refusals", &launcher.StatusFacts{Probe: launcher.Probe{PAM: true, Refusals: []launcher.ProbeRefusal{
			{Code: launcher.CodePAMServiceMissing, Scope: launcher.RefusalScopeAll, Detail: errcode.New(errcode.PAMServiceMissing).With(nil, "the PAM service localport is not defined").Error()},
			{Code: launcher.CodeSessionAccountUnsafe, Scope: launcher.RefusalScopeSessionAccount, Detail: errcode.New(errcode.SystemAccountUnsafe).With(nil, "localport-session: member of wheel").Error()},
		}}, CheckedAt: now.Add(-time.Second)}, nil, ""},
		{"first check running", &launcher.StatusFacts{}, nil, "launcher   session auth unknown (the session launcher has not finished its first check)\n"},
		{"no facts for this account", nil, nil, "launcher   session auth unknown (the session launcher sent no facts to this account)\n"},
		{"launcher of another release", nil, launcher.ErrStatusVersion, "launcher   session auth unknown (status unavailable: the running session launcher is from another localport release, as during an upgrade)\n"},
		{"no launcher", nil, fmt.Errorf("%w: dial", launcher.ErrUnavailable), "launcher   session auth unknown (status unavailable: the session launcher is not running)\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			printLauncherFacts(&out, c.facts, c.err, now)
			if c.want == "" {
				// Each refusal on its own line with its code, AG code and
				// remedy; the launcher's detail only under --verbose.
				for _, want := range []string{
					"launcher   all sessions refused pam_service_missing: ",
					"sudo localport service install, or restart sudo localport run;",
					"[AG185] (checked 1s ago)\n",
					"launcher   session-account sessions refused session_account_unsafe: ",
					"[AG147] (checked 1s ago)\n",
				} {
					if !strings.Contains(out.String(), want) {
						t.Errorf("printed\n%s\nlacks %q", out.String(), want)
					}
				}
				for _, hidden := range []string{"the PAM service localport is not defined", "member of wheel"} {
					if strings.Contains(out.String(), hidden) {
						t.Errorf("printed\n%s\nwith the launcher's detail %q outside --verbose", out.String(), hidden)
					}
				}
				verbose = true
				t.Cleanup(func() { verbose = false })
				out.Reset()
				printLauncherFacts(&out, c.facts, c.err, now)
				for _, want := range []string{"the PAM service localport is not defined", "localport-session: member of wheel"} {
					if !strings.Contains(out.String(), want) {
						t.Errorf("--verbose printed\n%s\nlacks %q", out.String(), want)
					}
				}
				return
			}
			if out.String() != c.want {
				t.Fatalf("printed\n%q\nwant\n%q", out.String(), c.want)
			}
		})
	}
}

// A squatted status endpoint and a malformed reply print their AG code and
// remedy, not a bare "status unavailable:".
func TestStatusUnavailableNamesTheCodedCause(t *testing.T) {
	for _, c := range []struct {
		err  error
		want []string
	}{
		{launcher.ErrStatusUntrusted.With(nil, "/run/localport/status.sock"), []string{"[AG189]", "/run/localport/status.sock", "restart the device service"}},
		{launcher.ErrStatusFrame.With(nil, "70000 bytes"), []string{"[AG190]", "70000 bytes", "restart the device service"}},
	} {
		got := statusUnavailable(c.err)
		for _, want := range c.want {
			if !strings.Contains(got, want) {
				t.Errorf("statusUnavailable(%v) = %q, lacks %q", c.err, got, want)
			}
		}
	}
}

// A running service whose run lock another process holds stands by: status
// says it waits and names the holder. Once that process releases the lock,
// even with its PID left in run.lock, status shows the service as running.
func TestStatusShowsAStandingByService(t *testing.T) {
	file := asRoot(t, &fakeManager{installed: true, mainPID: 42})
	writeDevices(t, file)
	release, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := printServiceState(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("running, pid 42, waiting: a foreground run (pid %d) serves the devices", os.Getpid())
	if !strings.Contains(out.String(), want) {
		t.Fatalf("status with a foreground run holding the lock:\n%s\nwant %q", out.String(), want)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file.RunLockPath(), []byte("\n7777\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := printServiceState(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Contains(got, "waiting") || !strings.Contains(got, "running, pid 42") {
		t.Fatalf("status after the holder released, with a stale PID left:\n%s", got)
	}
}

// A device service owned by another install is the service line, with its
// remedy; up, down and set (installedDeviceService) stop on it instead of
// reading it as no service.
func TestStatusNamesAnotherInstallsService(t *testing.T) {
	refusal := errcode.WithRemedy(service.ErrOtherInstall.With(nil, "/usr/local/lib/systemd/system/localport-device.service runs /usr/local/bin/localport"), "run sudo /usr/local/bin/localport service uninstall")
	asRoot(t, &fakeManager{installedErr: refusal})
	var out bytes.Buffer
	if err := printServiceState(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"service    localport-device.service, ", "/usr/local/bin/localport service uninstall", string(errcode.OtherInstall)} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, out.String())
		}
	}
	if _, _, err := installedDeviceService(); !errors.Is(err, service.ErrOtherInstall) {
		t.Fatalf("installedDeviceService = %v, want ErrOtherInstall", err)
	}
}

// Without a readable config, status prints the service state only.
func TestStatusWithoutConfigPrintsServiceOnly(t *testing.T) {
	asRoot(t, &fakeManager{})
	var out bytes.Buffer
	if err := printStatus(context.Background(), &out); err != nil {
		t.Fatalf("status = %v", err)
	}
	if got := out.String(); !strings.Contains(got, "not installed") || !strings.Contains(got, "config     none at") || strings.Contains(got, "device ") {
		t.Fatalf("status output:\n%s", got)
	}
}

// A status reader cannot read the config: status shows the devices the
// service's status document reports, with their states, and no settings.
func TestStatusForAReaderWithoutTheConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 0000 file")
	}
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod cannot deny a read on Windows; the config directory's DACL keeps readers out there")
	}
	file := asRoot(t, &fakeManager{})
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01"), Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file.Path, 0); err != nil {
		t.Fatal(err)
	}
	saved := readDocument
	t.Cleanup(func() { readDocument = saved })
	readDocument = func(context.Context) (*status.Document, error) {
		return &status.Document{Version: status.Version, Devices: []status.Device{{Identity: deviceRef("factory.gw-01").Identity, State: status.StateRunning}}}, nil
	}
	var out bytes.Buffer
	if err := printStatusDevices(context.Background(), &out); err != nil {
		t.Fatalf("status = %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "readable by "+systemConfigReaders+" only") || !strings.Contains(got, "device     "+deviceRef("factory.gw-01").Identity+"\n  state    running") || strings.Contains(got, "logins") {
		t.Fatalf("status output:\n%s", got)
	}
}

func TestFullDiskAccessStepOnlyWhenDenied(t *testing.T) {
	for state, want := range map[string]bool{
		launcher.FullDiskAccessDenied:  true,
		launcher.FullDiskAccessGranted: false,
		launcher.FullDiskAccessUnknown: false,
		"":                             false,
	} {
		var out bytes.Buffer
		printFullDiskAccessStep(&out, state)
		if got := strings.Contains(out.String(), "choose Localport in Applications"); got != want {
			t.Errorf("%q printed %q, want the step %v", state, out.String(), want)
		}
	}
}

// up waits for the launcher's first check and prints the step only on a Mac that
// serves terminals or files and lacks the grant.
func TestUpFullDiskAccessStep(t *testing.T) {
	saved := readReply
	t.Cleanup(func() { readReply = saved })
	terminal := []config.Capability{config.CapabilityTerminal}
	for _, tc := range []struct {
		name, goos, state string
		enable            []config.Capability
		want              bool
	}{
		{"denied, terminal", "darwin", launcher.FullDiskAccessDenied, terminal, true},
		{"denied, files", "darwin", launcher.FullDiskAccessDenied, []config.Capability{config.CapabilityFiles}, true},
		{"denied, forwarding only", "darwin", launcher.FullDiskAccessDenied, []config.Capability{config.CapabilityForwarding}, false},
		{"granted", "darwin", launcher.FullDiskAccessGranted, terminal, false},
		{"unknown", "darwin", launcher.FullDiskAccessUnknown, terminal, false},
		{"linux", "linux", launcher.FullDiskAccessDenied, terminal, false},
	} {
		asked := 0
		readReply = func(context.Context) (status.Reply, error) {
			asked++
			switch asked {
			case 1:
				return status.Reply{}, launcher.ErrUnavailable
			case 2:
				return status.Reply{Facts: &launcher.StatusFacts{}}, nil
			}
			return status.Reply{Facts: &launcher.StatusFacts{Probe: launcher.Probe{FullDiskAccess: tc.state}, CheckedAt: time.Now()}}, nil
		}
		var out bytes.Buffer
		printUpFullDiskAccess(&out, tc.goos, tc.enable)
		if got := out.Len() > 0; got != tc.want {
			t.Errorf("%s: printed %q, want a step %v", tc.name, out.String(), tc.want)
		}
	}
}
