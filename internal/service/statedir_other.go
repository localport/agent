//go:build !linux

package service

import "path/filepath"

// SystemStateDir is the agent state directory of the machine-wide device
// directory deviceDir: deviceDir/state, beside the root-only identity store.
func SystemStateDir(deviceDir string) string { return filepath.Join(deviceDir, stateDirName) }
