//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/session"
)

// reloadSignals delivers SIGHUP, which the service managers send on reload.
func reloadSignals() (<-chan os.Signal, func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP)
	return sig, func() { signal.Stop(sig) }
}

// The descriptors root passes a foreground run it relays as the agent account
// (runHeldAsAgent): the listening control socket, a duplicate of root's
// run.lock and the child end of the launcher broker. Tests replace them.
var (
	controlSocketFD uintptr = 3
	runLockFD       uintptr = 4
	monitorBrokerFD uintptr = 5
)

// inheritedBroker opens the broker to the run's own launcher that root
// passed; any other descriptor is AgentChildOnly.
func inheritedBroker() (launcher.MonitorOpener, session.Launcher, error) {
	b, err := launcher.BrokerOn(inheritedDescriptor(monitorBrokerFD, "monitor broker"))
	if err != nil {
		return nil, nil, errcode.New(errcode.AgentChildOnly).With(err, "monitor broker")
	}
	return b.Open, b.Client(), nil
}

// inheritedDescriptor is descriptor fd as root passed it, marked
// close-on-exec first, so no process this one starts inherits it.
func inheritedDescriptor(fd uintptr, name string) *os.File {
	syscall.CloseOnExec(int(fd))
	return os.NewFile(fd, name)
}

// inheritedControl serves the control socket root passed, after
// launcher.ControlListenerOn checks it is that socket.
func inheritedControl() (*launcher.ControlListener, error) {
	return launcher.ControlListenerOn(inheritedDescriptor(controlSocketFD, "control socket"))
}

// inheritedRunLock adopts the run.lock that root holds and passed. release
// closes only this copy; root releases the lock once the socket is removed.
func inheritedRunLock(file config.LocalConfigFile) (release func() error, err error) {
	lock := inheritedDescriptor(runLockFD, "run.lock")
	if err := config.AdoptRunLock(file, lock); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return lock.Close, nil
}
