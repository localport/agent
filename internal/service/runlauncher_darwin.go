package service

import (
	"context"

	"github.com/localport/agent/internal/security"
)

// CheckedRunLauncher returns the session launcher a root foreground run
// starts as its per-run launcher: the executable of the Localport.app beside
// exe, once security.CheckServiceBinary accepts its path, so only root can
// replace it, and its bundle meets the release code signing requirement. A
// missing or invalid app is SessionAppInvalid, as CheckApp reports it.
func CheckedRunLauncher(ctx context.Context, exe string) (string, error) {
	app, err := appBeside(exe)
	if err != nil {
		return "", err
	}
	path := sessionApp{path: app}.executable()
	if err := security.CheckServiceBinary(path); err != nil {
		return "", err
	}
	if err := codesignVerify(ctx, app); err != nil {
		return "", err
	}
	return path, nil
}
