//go:build linux || darwin

package session

import (
	"os"

	"github.com/localport/agent/internal/launcher"
)

// newSessionChannel returns a socket pair: ours for the agent, theirs for
// Start to pass to the launcher. pipe is always empty.
func newSessionChannel() (ours, theirs *os.File, pipe string, err error) {
	ours, theirs, err = launcher.SocketPair()
	return ours, theirs, "", err
}
