package cli

import "github.com/localport/agent/internal/service"

// statusDevicesCommand is the agent account's part of root's status, which
// Windows never runs: the elevated Administrator reads the store directly.
const statusDevicesCommand = "status-devices"

func runRootStatus([]string) error { return service.ErrUnsupported }

func runStatusDevicesChild([]string) error { return service.ErrUnsupported }
