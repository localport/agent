//go:build !linux

package cli

// launcherFloorNote is nil: the glibc floor applies to Linux only.
func launcherFloorNote() error { return nil }
