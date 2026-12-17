//go:build cgo && darwin

package sessionhelper

import "os"

// execHostBuild has nothing to do: host mode runs only on Linux.
func execHostBuild() error { return nil }

// selfExecutable names this binary for the helper's own re-executions.
func selfExecutable() (string, error) { return os.Executable() }
