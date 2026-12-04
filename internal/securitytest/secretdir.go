package securitytest

import (
	"os"
	"runtime"
	"testing"
)

// SecretDir returns a new owner-only directory for a test's secret files,
// removed when the test ends. On Unix it is under the test's working
// directory (its package directory): a secret file reader refuses a path
// through a directory that another account can write, such as /tmp, where
// t.TempDir lives on Linux, and the directories above a source checkout
// belong to its owner or root. On Windows it is t.TempDir, under the user's
// profile, because the reader checks the file's DACL and the working
// directory may be a share without security descriptors.
func SecretDir(t testing.TB) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(wd, ".secret-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
