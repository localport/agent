//go:build !linux && !darwin && !windows

package service

// Default returns ErrUnsupported: no service manager is supported on this platform.
func Default() (Manager, error) { return nil, ErrUnsupported }
