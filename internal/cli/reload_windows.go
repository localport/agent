package cli

import (
	"os"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/session"
)

// reloadSignals delivers each SERVICE_CONTROL_PARAMCHANGE the device service
// receives (`localport set` sends one) as SIGHUP.
func reloadSignals() (<-chan os.Signal, func()) { return service.ParamChanges(), func() {} }

// inheritedControl, inheritedRunLock and inheritedBroker are Unix only: root
// never relays a Windows run as the agent account (needsAgentChild).
func inheritedControl() (*launcher.ControlListener, error) { return nil, service.ErrUnsupported }

func inheritedRunLock(config.LocalConfigFile) (func() error, error) {
	return nil, service.ErrUnsupported
}

func inheritedBroker() (launcher.MonitorOpener, session.Launcher, error) {
	return nil, nil, service.ErrUnsupported
}
