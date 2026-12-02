package cli

import "github.com/localport/agent/internal/config"

// OwnUIDCommand has no Windows mode: an unprivileged Windows run starts no
// session helper of its own.
const OwnUIDCommand = "__session"

// RunOwnUID refuses every mode (exit status 2).
func RunOwnUID([]string) int { return 2 }

// serveOwnSessions leaves c's starts to the installed launcher.
func (c *deviceCustody) serveOwnSessions(config.LocalConfigFile) error { return nil }
