package cli

import (
	"os"
	"testing"
)

// readyExecutable is the contents of a file executableReady accepts: this
// test binary, an ELF executable for this architecture.
func readyExecutable(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
