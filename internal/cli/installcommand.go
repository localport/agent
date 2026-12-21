package cli

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/service"
)

// installCommand installs localport for the machine without a device.
// install.ps1 runs it; only Windows has it.
const installCommand = "__install"

// servesInstall reports whether this OS has installCommand. Tests replace it.
var servesInstall = runtime.GOOS == "windows"

// runInstall installs or upgrades the running localport.exe in installDir and
// moves existing device services to it. It creates a service only when a
// recorded one is missing (convergeRecordedInstall).
func runInstall(version string, args []string) (err error) {
	if !servesInstall {
		return &service.ExitError{Code: 2, Err: fmt.Errorf("%s runs only on Windows", installCommand)}
	}
	if len(args) != 0 {
		return &service.ExitError{Code: 2, Err: fmt.Errorf("usage: localport %s", installCommand)}
	}
	if !privilegedProcess() {
		if isElevatedChild() {
			return config.ErrSystemNotRoot.With(nil, installCommand)
		}
		return elevateCommand([]string{installCommand}, "", "installing localport for every user",
			"run the install script from an elevated prompt")
	}
	defer func() { logOutcome([]string{installCommand}, err, true) }()
	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	m, err := newServiceManager()
	if err != nil {
		return err
	}
	installed, err := m.Installed()
	if err != nil {
		return err
	}
	if !installed && serviceIntended() {
		file, err := systemLocalConfig()
		if err != nil {
			return err
		}
		_, err = convergeRecordedInstall(context.Background(), file, version, m)
		return err
	}
	p, err := placeServiceBinary(context.Background(), version, m, true)
	if err != nil {
		return err
	}
	if p.Replaced {
		fmt.Fprintf(os.Stderr, "  installed %s at %s\n", p.Version, p.Exe)
	} else {
		fmt.Fprintf(os.Stderr, "  %s at %s is current\n", p.Version, p.Exe)
	}
	return nil
}
