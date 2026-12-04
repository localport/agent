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

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/status"
)

func TestStatusPrintsServiceAndDevices(t *testing.T) {
	file := asRoot(t, &fakeManager{installed: true, mainPID: 42})
	writeDevices(t, file)
	var out bytes.Buffer
	if err := printStatus(context.Background(), &out); err != nil {
		t.Fatalf("status = %v", err)
	}
	launcher := "launcher   session auth"
	if runtime.GOOS == "windows" {
		launcher = "launcher   session logon state: see the device in the dashboard"
	}
	for _, want := range []string{"running, pid 42", "config     " + file.Path, "device     " + deviceRef("factory.gw-01").String(), "session_account false", "allow_root_login false", launcher} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output lacks %q:\n%s", want, out.String())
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
	if !strings.Contains(got, "readable by root and the agent account only") || !strings.Contains(got, "device     "+deviceRef("factory.gw-01").Identity+"\n  state    running") || strings.Contains(got, "logins") {
		t.Fatalf("status output:\n%s", got)
	}
}
