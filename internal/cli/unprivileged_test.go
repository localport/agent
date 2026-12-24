package cli

import (
	"errors"

	"github.com/localport/agent/internal/elevate"
)

// errTestElevated keeps tests away from the machine's own sudo or UAC.
var errTestElevated = errors.New("the test elevated a command without stubbing runElevated")

// Tests start unprivileged under any account, or a run as root would register
// real services and write the machine's device state. asRoot gives a test the
// privileged path with a fake service manager and system config.
func init() {
	privilegedProcess = func() bool { return false }
	runElevated = func(elevate.Request) error { return errTestElevated }
}
