//go:build cgo && linux

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// The root modes' start leaves the process non-dumpable, so no core dump or
// same-uid debugger reaches the device keys the launcher holds.
func TestPrepareRootMakesTheProcessNonDumpable(t *testing.T) {
	t.Setenv("LOCALPORT_ALLOW_COREDUMP", "")
	prepareRoot()
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d after prepareRoot, want 0", dumpable)
	}
}
