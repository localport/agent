package service

import "context"

// CheckedRunLauncher returns the session launcher a root foreground run
// starts as its per-run launcher: localport-session beside exe, checked as
// the service's (CheckedSessionExecutable).
func CheckedRunLauncher(_ context.Context, exe string) (string, error) {
	return CheckedSessionExecutable(exe)
}
