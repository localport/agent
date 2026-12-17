//go:build !windows

package cli

// systemConfigReaders names who may read the system config, for status.
const systemConfigReaders = "root and the agent account"

// serveRunStatus does nothing on Unix: a root foreground run's own launcher
// (localport-session launcher --broker) serves the status endpoint.
func serveRunStatus(bool) (stop func()) { return func() {} }
