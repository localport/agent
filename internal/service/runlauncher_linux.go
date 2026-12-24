package service

import (
	"context"

	"github.com/localport/agent/internal/childproc"
)

// PrepareRunLauncher returns the session launcher a root foreground run
// starts: this executable itself (childproc.Self), which the kernel already
// runs as root, so nothing beyond it is trusted.
func PrepareRunLauncher(context.Context) (RunLauncher, error) {
	exe, err := childproc.Self()
	if err != nil {
		return RunLauncher{}, err
	}
	return RunLauncher{Path: exe}, nil
}
