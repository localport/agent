package securitytest

import (
	"os"
	"os/user"
	"runtime"
	"strconv"
	"testing"
)

// SecretDir returns a new owner-only directory for a test's secret files,
// removed when the test ends. On Unix it is under the home directory of the
// running account's passwd entry, never $HOME, which sudo may keep: the secret
// file reader refuses a path through a directory another account owns or may
// write, such as /tmp (t.TempDir on Linux) or a checkout made under umask 002.
// On Windows it is t.TempDir, under the user's profile, since the reader checks
// the file's DACL there.
func SecretDir(t testing.TB) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	u, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(u.HomeDir, ".localport-test-secret-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
