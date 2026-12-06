//go:build !linux

package sessionhelper

// HostPAM is false: host mode runs only on Linux.
func HostPAM(string, []string, func(string, ...any)) (bool, error) { return false, nil }

// RunLoadCheck does nothing: only a Linux host loader runs load checks.
func RunLoadCheck() {}
