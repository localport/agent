//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package netmon

import "log/slog"

// newSource returns nil: this platform has no event source, so Monitor polls.
func newSource(_ *slog.Logger) source { return nil }
