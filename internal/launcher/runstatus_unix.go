//go:build linux || darwin

package launcher

import (
	"context"
	"sync"
	"time"
)

// RunStatus is a per-run launcher's decision about the status endpoint: Serve
// (this launcher serves it, its readers decided by AgentUID, StatusGID and
// GroupMember as an installed launcher's Server fields decide them),
// Elsewhere (an installed launcher owns it), or neither, with Cause naming
// why it is unavailable.
type RunStatus struct {
	Serve       bool
	Elsewhere   bool
	Cause       string
	AgentUID    uint32
	StatusGID   uint32
	GroupMember func(uid, gid uint32) (bool, error)
}

// RunStatusDecision is a RunStatus published once. A per-run launcher serves
// its broker while the decision is pending; a brokered KindStatus waits for
// it, so no request reads a field before it is published.
type RunStatusDecision struct {
	once sync.Once
	done chan struct{}
	v    RunStatus
}

// NewRunStatusDecision returns a pending decision.
func NewRunStatusDecision() *RunStatusDecision {
	return &RunStatusDecision{done: make(chan struct{})}
}

// Publish records v; only the first call has an effect.
func (d *RunStatusDecision) Publish(v RunStatus) {
	d.once.Do(func() {
		d.v = v
		close(d.done)
	})
}

// wait returns the decision once published, or false when it is still
// pending after timeout or ctx ends first.
func (d *RunStatusDecision) wait(ctx context.Context, timeout time.Duration) (RunStatus, bool) {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-d.done:
		return d.v, true
	case <-t.C:
	case <-ctx.Done():
	}
	return RunStatus{}, false
}

// decided returns the decision if it was published.
func (d *RunStatusDecision) decided() (RunStatus, bool) {
	select {
	case <-d.done:
		return d.v, true
	default:
		return RunStatus{}, false
	}
}
