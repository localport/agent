package service

import (
	"context"
)

// PrepareRunLauncher writes the Localport.app this CLI carries for one root
// foreground run (sessionApp.runCopy) and returns its launcher. Close
// removes the copy.
func PrepareRunLauncher(ctx context.Context) (RunLauncher, error) {
	exe, remove, err := defaultApp().runCopy(ctx)
	if err != nil {
		return RunLauncher{}, err
	}
	return RunLauncher{Path: exe, remove: remove}, nil
}
