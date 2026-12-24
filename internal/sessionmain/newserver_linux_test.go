//go:build cgo && linux

package sessionmain

import (
	"io"
	"log"
	"testing"
)

// The launcher starts its helpers from the image it runs, so a package
// upgrade that renamed a new localport over its path never mixes
// releases between a launcher and its helpers.
func TestLauncherStartsHelpersFromItsOwnImage(t *testing.T) {
	s, err := newServer(log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if s.HelperPath != "/proc/self/exe" {
		t.Fatalf("HelperPath = %q, want /proc/self/exe", s.HelperPath)
	}
}
