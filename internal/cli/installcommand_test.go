package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

func serveInstall(t *testing.T, served bool) {
	t.Helper()
	prev := servesInstall
	t.Cleanup(func() { servesInstall = prev })
	servesInstall = served
}

// __install places the running binary and changes no installed service.
func TestInstallCommandPlacesTheBinaryAlone(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	serveInstall(t, true)
	var placed []string
	placeServiceBinary = func(_ context.Context, version string, _ service.Manager, _ bool) (selfinstall.Placement, error) {
		placed = append(placed, version)
		return selfinstall.Placement{Exe: `C:\Program Files\Localport\localport.exe`, Version: version, Replaced: true}, nil
	}
	if err := runInstall("v1.2.0", nil); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(placed, []string{"v1.2.0"}) || m.installs != 0 || m.restarts != 0 {
		t.Fatalf("placed %q, %d installs, %d restarts; want one placement and no service change", placed, m.installs, m.restarts)
	}
	refused := errors.New("installed copy is newer")
	placeServiceBinary = func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error) {
		return selfinstall.Placement{}, refused
	}
	if err := runInstall("v1.2.0", nil); !errors.Is(err, refused) {
		t.Fatalf("refused placement = %v, want %v", err, refused)
	}
}

// An unprivileged __install elevates once and changes nothing itself. An
// elevated child still without the rights refuses.
func TestInstallCommandElevates(t *testing.T) {
	asRoot(t, &fakeManager{})
	serveInstall(t, true)
	privilegedProcess = func() bool { return false }
	placeServiceBinary = func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error) {
		t.Fatal("placed the binary without elevation")
		return selfinstall.Placement{}, nil
	}
	prev := runElevated
	t.Cleanup(func() { runElevated = prev })
	var asked [][]string
	runElevated = func(req elevate.Request) error {
		asked = append(asked, req.Command)
		return checkElevatedCommand(req.Command)
	}
	if err := runInstall("v1.2.0", nil); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || !slices.Equal(asked[0], []string{installCommand}) {
		t.Fatalf("elevated %q, want %s once", asked, installCommand)
	}
	setElevation(t, &fakeElevated{})
	if err := runInstall("v1.2.0", nil); !errors.Is(err, config.ErrSystemNotRoot) || len(asked) != 1 {
		t.Fatalf("elevated child without the rights = %v after %d elevations, want a refusal", err, len(asked)-1)
	}
}

// __install brings back a missing device service only when up or service install
// asked for one. Enrolled devices are no reason, since service uninstall keeps
// them, and neither is a recorded copy.
func TestInstallCommandConvergesARecordedInstall(t *testing.T) {
	m := &fakeManager{}
	file := asRoot(t, m)
	serveInstall(t, true)
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	installedVersion = func() string { return "v1.1.0" }
	if err := runInstall("v1.2.0", nil); err != nil || m.installs != 0 {
		t.Fatalf("no service asked for: %v, %d installs; want the binary alone", err, m.installs)
	}
	serviceIntended = func() (bool, error) { return true, nil }
	if err := runInstall("v1.2.0", nil); err != nil || m.installs != 1 {
		t.Fatalf("service asked for and missing: %v, %d installs; want the service installed", err, m.installs)
	}
}

// service install records the intent before it installs, so a later upgrade
// retries a failed install. __install never records one.
func TestServiceIntentIsRecordedBeforeTheInstall(t *testing.T) {
	m := &fakeManager{installErr: errors.New("service install failed")}
	file := asRoot(t, m)
	recorded := 0
	recordServiceIntent = func() error {
		if m.installs != 0 {
			t.Error("intent recorded after the service install")
		}
		recorded++
		return nil
	}
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	if err := runService("test", []string{"install"}); err == nil || recorded != 1 {
		t.Fatalf("failed service install = %v, intent recorded %d times; want the failure and one record", err, recorded)
	}
	m.installErr = nil
	serveInstall(t, true)
	recorded = 0
	if err := runInstall("v1.2.0", nil); err != nil || recorded != 0 {
		t.Fatalf("__install = %v, intent recorded %d times; want none", err, recorded)
	}
}

// With an intent and no device, __install places the copy and reports it once. A
// failed copy names service upgrade: service install refuses without a device.
func TestConvergeWithoutDevices(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	serveInstall(t, true)
	serviceIntended = func() (bool, error) { return true, nil }
	placed := selfinstall.Placement{Exe: `C:\Program Files\Localport\localport.exe`, Version: "v1.2.0"}
	var placeErr error
	placeServiceBinary = func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error) {
		return placed, placeErr
	}
	for _, c := range []struct {
		replaced bool
		want     string
	}{
		{true, `installed v1.2.0 at C:\Program Files\Localport\localport.exe`},
		{false, `v1.2.0 at C:\Program Files\Localport\localport.exe is current`},
	} {
		placed.Replaced = c.replaced
		var err error
		out := captureStderr(t, func() { err = runInstall("v1.2.0", nil) })
		if err != nil || !strings.Contains(out, c.want) || strings.Count(out, "v1.2.0 at") != 1 || m.installs != 0 {
			t.Errorf("replaced %v: %v, %d installs, printed %q; want one line %q", c.replaced, err, m.installs, out, c.want)
		}
	}
	placeErr = errors.New("copy failed")
	err := runInstall("v1.2.0", nil)
	if text := userText(err); err == nil || !strings.Contains(text, "service upgrade") || strings.Contains(text, "service install") {
		t.Errorf("failed copy = %q; want the service upgrade remedy alone", text)
	}
}

// A refused service install records no intent, or every upgrade would retry it.
func TestRefusedServiceInstallRecordsNoIntent(t *testing.T) {
	m := &fakeManager{checkErr: service.ErrOtherInstall}
	file := asRoot(t, m)
	recorded := 0
	recordServiceIntent = func() error { recorded++; return nil }
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	if err := runService("test", []string{"install"}); !errors.Is(err, service.ErrOtherInstall) || recorded != 0 || m.installs != 0 {
		t.Fatalf("refused service install = %v, intent recorded %d times, %d installs; want the refusal alone", err, recorded, m.installs)
	}
}

func TestInstallCommandRefusals(t *testing.T) {
	asRoot(t, &fakeManager{})
	for _, c := range []struct {
		name   string
		served bool
		args   []string
	}{
		{"another OS", false, nil},
		{"an argument", true, []string{"--dir"}},
	} {
		serveInstall(t, c.served)
		var exit *service.ExitError
		if err := runInstall("v1.2.0", c.args); !errors.As(err, &exit) || exit.Code != 2 {
			t.Errorf("%s: %v, want exit status 2", c.name, err)
		}
		if IsHiddenCommand(installCommand) != c.served {
			t.Errorf("%s: served as a hidden command: %v, want %v", c.name, !c.served, c.served)
		}
	}
}
