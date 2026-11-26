//go:build !windows

package cli

import (
	"context"
	"os"
	"sync"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/status"
)

// statusDevicesCommand is the store part of root's status: the agent account
// prints the config's devices, their states and key fingerprints.
const statusDevicesCommand = "status-devices"

// statusConnFD is the status connection root passes statusDevicesCommand,
// its first ExtraFile. A variable so tests can pass a descriptor of their own.
var statusConnFD uintptr = 3

// runRootStatus is status for root on the system layout. Root prints the
// header and opens the launcher's status endpoint itself: its mode admits
// root and the status group, and the agent account is in neither. The agent
// account, which owns the device keys, then prints the devices
// (runStatusDevicesChild) from the connection root hands it, or with root's
// reason when root could not open one.
func runRootStatus(args []string) error {
	if len(args) > 1 {
		return runStatus(args[1:])
	}
	ctx := context.Background()
	if err := printStatusHeader(ctx, os.Stdout); err != nil {
		return err
	}
	conn, err := dialStatus(ctx)
	if err != nil {
		return runAsAgentAccount([]string{statusDevicesCommand, statusUnavailable(err)}, os.Stdin, os.Stdout)
	}
	return runAsAgentAccountWith([]string{statusDevicesCommand}, os.Stdin, os.Stdout, []*os.File{conn})
}

// dialStatus is launcher.DialStatus; tests replace it.
var dialStatus = launcher.DialStatus

// runStatusDevicesChild prints the devices for root's status as the agent
// account. With no argument the status document is read from the connection
// root passed at statusConnFD; with one, that argument is root's reason it
// has none.
func runStatusDevicesChild(args []string) error {
	switch len(args) {
	case 0:
		conn := inheritedDescriptor(statusConnFD, "status connection")
		read := sync.OnceValues(func() (*status.Document, error) {
			raw, err := launcher.ReadStatusFrom(conn)
			if err != nil {
				return nil, err
			}
			if len(raw) == 0 {
				return nil, status.ErrNoDocument
			}
			return status.Decode(raw)
		})
		readDocument = func(context.Context) (*status.Document, error) { return read() }
	case 1:
		reason := rootStatusError(security.SanitizeDisplay(args[0]))
		readDocument = func(context.Context) (*status.Document, error) { return nil, reason }
	default:
		return errcode.New(errcode.AgentChildOnly).With(nil, statusDevicesCommand+" takes at most root's reason")
	}
	return printStatus(context.Background(), os.Stdout)
}
