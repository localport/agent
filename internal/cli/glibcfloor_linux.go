package cli

import (
	"os/exec"
	"runtime"
)

// launcherFloorNote is glibcFloorNote for this host, read as the install
// script reads it; nil when getconf cannot tell.
func launcherFloorNote() error {
	if runtime.GOARCH != "arm" {
		return nil
	}
	out, err := exec.Command("getconf", "GNU_LIBC_VERSION").Output()
	if err != nil {
		return nil
	}
	return glibcFloorNote(runtime.GOARCH, string(out))
}
