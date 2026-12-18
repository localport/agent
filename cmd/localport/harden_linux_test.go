//go:build linux

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// run makes the process non-dumpable before it looks at the mode; an unknown
// mode returns right after.
func TestRunMakesEveryModeNonDumpable(t *testing.T) {
	t.Setenv("LOCALPORT_ALLOW_COREDUMP", "")
	if code := run([]string{"__nope"}); code != 2 {
		t.Fatalf("run(__nope) = %d, want 2", code)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d after run, want 0", dumpable)
	}
}
