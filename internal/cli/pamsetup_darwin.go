package cli

import (
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/service"
)

// pamDir is where readySessionPAM writes; tests point it at a directory.
var pamDir = service.DarwinPAMDir

// readySessionPAM writes the macOS PAM services the session helper uses, for
// root on the system layout; the caller holds the service-definition lock. A
// service file localport did not write is refused (AG041) before any write.
func readySessionPAM(config.LocalConfigFile) error { return service.WritePAMServices(pamDir) }
