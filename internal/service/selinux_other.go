//go:build !linux

package service

import "context"

// InstallSELinuxPolicy does nothing: SELinux is Linux only.
func InstallSELinuxPolicy(context.Context) error { return nil }

// RemoveSELinuxPolicy does nothing: SELinux is Linux only.
func RemoveSELinuxPolicy(context.Context) error { return nil }
