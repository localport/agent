//go:build race && linux

package sessionhelper

import "time"

// A race-enabled binary sleeps GORACE atexit_sleep_ms (1000 ms by default)
// before it exits, and the load check runs this test binary with an
// environment that carries no GORACE. The bound is raised in init, not in a
// test, so the host-mode helper subprocesses of TestRootHostModeSession get it.
func init() {
	loadCheckTimeout = 5 * time.Second
}
