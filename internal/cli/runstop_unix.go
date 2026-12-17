//go:build !windows

package cli

import (
	"os"
	"syscall"
)

// upgradeRestarts is true: a foreground run re-executes when it is upgraded.
const upgradeRestarts = true

// execUpgrade replaces this process with exe; it returns only on failure.
// Tests replace it.
var execUpgrade = func(exe string, argv []string) error {
	return syscall.Exec(exe, argv, os.Environ())
}
