//go:build !windows

package cli

// serveRunStatus does nothing on Unix: a root foreground run's own launcher
// (localport-session launcher --broker) serves the status endpoint.
func serveRunStatus(bool) (stop func()) { return func() {} }
