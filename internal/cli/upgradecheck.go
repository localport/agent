package cli

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// upgradeCheckCommand tells install.sh, without root, whether `service upgrade`
// from the downloaded release would change anything. Linux and macOS only.
const upgradeCheckCommand = "__upgrade-check"

// upgradeNeededStatus is the exit status for yes. 0 is no; any other status is
// a failed check.
const upgradeNeededStatus = 10

var servesUpgradeCheck = runtime.GOOS != "windows"

// runUpgradeCheck prints only errors and the warning of an untrusted intent.
func runUpgradeCheck(args []string) error {
	if !servesUpgradeCheck {
		return &service.ExitError{Code: 2, Err: fmt.Errorf("%s runs only on Linux and macOS", upgradeCheckCommand)}
	}
	if len(args) != 0 {
		return &service.ExitError{Code: 2, Err: fmt.Errorf("%s takes no arguments", upgradeCheckCommand)}
	}
	needed, err := serviceUpgradeNeeded()
	if err != nil {
		return err
	}
	if needed {
		return &elevate.ExitStatus{Code: upgradeNeededStatus}
	}
	return nil
}

// serviceUpgradeNeeded reports whether the intended service is missing, the
// recorded copy is not this binary, or a service runs a copy without a record.
// Only `service upgrade` can judge the last case.
func serviceUpgradeNeeded() (bool, error) {
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	installed, err := m.Installed()
	if err != nil {
		return false, err
	}
	if !installed {
		intended, err := serviceIntended()
		if err != nil || intended {
			return intended, err
		}
	}
	b, recorded := installedBuild()
	if !recorded {
		return installed, nil
	}
	self, err := runningExecutable()
	if err != nil {
		return false, err
	}
	sum, err := selfinstall.FileSum(self)
	if err != nil {
		return false, err
	}
	return b.SHA256 != sum, nil
}
