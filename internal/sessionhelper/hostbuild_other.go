//go:build !linux

package sessionhelper

// HostPAM is false: host mode runs only on Linux.
func HostPAM(string, []string, func(string, ...any)) bool { return false }
