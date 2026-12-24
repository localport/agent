//go:build !linux && !darwin && !windows

package service

// Default returns ErrUnsupported: no service manager is supported on this platform.
func Default() (Manager, error) { return nil, ErrUnsupported }

// InstallRecordDir is the Linux directory; nothing is installed on this platform.
func InstallRecordDir() string { return "/var/lib/localport-install" }
