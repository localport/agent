package cli

import "github.com/localport/agent/internal/service"

// upgradeRestarts is false: a running localport.exe cannot be replaced, so
// the services are stopped before it is and started after.
const upgradeRestarts = false

var execUpgrade = func(string, []string) error { return service.ErrUnsupported }
