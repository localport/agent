//go:build linux || darwin || windows

package session

import "github.com/localport/agent/internal/launcher"

// launcherFor returns l, or the system launcher client when l is nil.
func launcherFor(l Launcher) Launcher {
	if l == nil {
		return launcher.DefaultClient()
	}
	return l
}
