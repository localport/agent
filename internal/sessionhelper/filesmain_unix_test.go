//go:build linux || darwin

package sessionhelper

import (
	"os"
	"testing"
)

// A file server started without the helper's root and home serves nothing:
// it exits 2 before reading the session.
func TestFilesServerMainNeedsItsEnvironment(t *testing.T) {
	for _, c := range []struct {
		name string
		set  []string
	}{
		{"neither", nil},
		{"root only", []string{FilesRootEnvVar}},
		{"home only", []string{FilesHomeEnvVar}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, name := range []string{FilesRootEnvVar, FilesHomeEnvVar} {
				t.Setenv(name, "")
				_ = os.Unsetenv(name)
			}
			for _, name := range c.set {
				t.Setenv(name, t.TempDir())
			}
			if got := FilesServerMain([]string{"none", privacyArg(false)}, t.Logf); got != 2 {
				t.Fatalf("FilesServerMain = %d, want 2", got)
			}
		})
	}
	if got := FilesServerMain([]string{"none", "/root", "/home", privacyArg(false)}, t.Logf); got != 2 {
		t.Fatalf("FilesServerMain with root and home on the command line = %d, want 2", got)
	}
}
