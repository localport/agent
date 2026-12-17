package cli

import "github.com/localport/agent/internal/service"

// upgradeRestarts is false: a running localport.exe cannot be replaced, and
// the installer stops and restarts it.
const upgradeRestarts = false

var execUpgrade = func(string, []string) error { return service.ErrUnsupported }
