package launcher

import (
	"fmt"

	"github.com/localport/agent/internal/errcode"
)

// pendingLimit is the logged error of a connection refused CodePendingLimit.
func pendingLimit() error {
	return errcode.New(errcode.LauncherPendingLimit).With(nil, fmt.Sprintf("%d connections wait for their request", maxPending))
}

// pendingSlots bounds the connections a launcher holds while it reads their
// first request. A slot is held until that read ends (request read, refused,
// or requestTimeout). Past maxPending a connection gets CodePendingLimit.
type pendingSlots chan struct{}

func newPendingSlots() pendingSlots { return make(pendingSlots, maxPending) }

// enter takes a slot without waiting and reports whether one was free.
func (p pendingSlots) enter() bool {
	select {
	case p <- struct{}{}:
		return true
	default:
		return false
	}
}

// leave gives back a slot enter took.
func (p pendingSlots) leave() { <-p }
