//go:build !windows

package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/service"
)

// countUpgradeRequests answers each foreground upgrade request with answer
// and counts them. Each request must name the running binary.
func countUpgradeRequests(t *testing.T, answer error) *int {
	t.Helper()
	want, err := runningExecutable()
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	requestUpgrade = func(_ context.Context, installed string) error {
		if installed != want {
			t.Errorf("upgrade request named %q, want the running binary %q", installed, want)
		}
		asked++
		return answer
	}
	return &asked
}

// Without an installed device service the step changes nothing, succeeds,
// and still asks a foreground run to restart.
func TestServiceUpgradeWithoutAService(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	asked := countUpgradeRequests(t, launcher.ErrNoForegroundRun)
	if err := runService("test", []string{"upgrade"}); err != nil {
		t.Fatal(err)
	}
	if len(m.upgrades) != 0 || m.installs != 0 || *asked != 1 {
		t.Fatalf("upgrade without a service: upgrades %v, installs %d, foreground asked %d; want none, none, 1", m.upgrades, m.installs, *asked)
	}
}

// An installed service is upgraded to the running binary, then the
// foreground run is asked; a run still starting or one running another copy
// is no failure.
func TestServiceUpgradeUpgradesThenAsksTheForegroundRun(t *testing.T) {
	m := &fakeManager{installed: true}
	file := asRoot(t, m)
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	for _, answer := range []error{nil, launcher.ErrNoForegroundRun, launcher.ErrRunStarting, launcher.ErrOtherBinary} {
		m.upgrades = nil
		asked := countUpgradeRequests(t, answer)
		if err := runService("test", []string{"upgrade"}); err != nil {
			t.Fatalf("upgrade with foreground answer %v = %v", answer, err)
		}
		if len(m.upgrades) != 1 || m.upgrades[0] == "" || *asked != 1 {
			t.Fatalf("upgrade: upgrades %v, foreground asked %d; want one upgrade then one request", m.upgrades, *asked)
		}
	}
	for _, tc := range []struct {
		answer error
		remedy string
	}{
		{launcher.ErrControlUntrusted, untrustedControlRemedy},
		{launcher.ErrControlRefused, "stop the foreground run and start it again"},
	} {
		countUpgradeRequests(t, tc.answer)
		err := runService("test", []string{"upgrade"})
		var remedy *errcode.Remedy
		if !errors.Is(err, errcode.New(errcode.ControlEndpointFailed)) || !errors.As(err, &remedy) || remedy.Text != tc.remedy {
			t.Fatalf("upgrade with foreground answer %v = %v, want ControlEndpointFailed with remedy %q", tc.answer, err, tc.remedy)
		}
	}
}

// A definition whose only foreign units are masked is upgraded (the manager
// leaves masked units stopped); any other foreign unit still fails the step
// before the manager is asked.
func TestServiceUpgradeAcceptsMaskedUnits(t *testing.T) {
	m := &fakeManager{installed: true, checkErr: service.ErrForeignUnit.With(service.ErrMaskedUnit, "masked")}
	file := asRoot(t, m)
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	countUpgradeRequests(t, launcher.ErrNoForegroundRun)
	if err := runService("test", []string{"upgrade"}); err != nil {
		t.Fatalf("upgrade with masked units = %v", err)
	}
	if len(m.upgrades) != 1 {
		t.Fatalf("upgrade with masked units: upgrades %v, want one", m.upgrades)
	}
	m.upgrades, m.checkErr = nil, service.ErrForeignUnit
	if err := runService("test", []string{"upgrade"}); !errors.Is(err, service.ErrForeignUnit) || len(m.upgrades) != 0 {
		t.Fatalf("upgrade with a foreign unit = %v, upgrades %v; want ErrForeignUnit and none", err, m.upgrades)
	}
}

// A failed manager upgrade fails the step with the manager command's exit
// status and asks no foreground run.
func TestServiceUpgradeFailure(t *testing.T) {
	m := &fakeManager{installed: true, upgradeErr: &service.CommandError{Command: "systemctl restart", ExitCode: 5, Err: errors.New("failed")}}
	file := asRoot(t, m)
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	asked := countUpgradeRequests(t, nil)
	err := runService("test", []string{"upgrade"})
	var exit *service.ExitError
	if !errors.As(err, &exit) || exit.Code != 5 || *asked != 0 {
		t.Fatalf("failed upgrade = %v, foreground asked %d; want exit status 5 and no request", err, *asked)
	}
}
