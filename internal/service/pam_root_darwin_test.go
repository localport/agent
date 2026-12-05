package service

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/localport/agent/internal/testroot"
)

// TestRootPAMServices writes the macOS PAM services into /etc/pam.d as the
// setup step of `localport up` and `service install` does, so the session
// helper's root tests run through them. A second write accepts what the
// first left. CI runs it on a fresh macOS runner before `make test-root`.
func TestRootPAMServices(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root")
	}
	if os.Getenv("LOCALPORT_TEST_SYSTEM_LAYOUT") != "1" {
		t.Skip("set LOCALPORT_TEST_SYSTEM_LAYOUT=1 on a throwaway host: it writes /etc/pam.d")
	}
	const dir = DarwinPAMDir
	for run := 1; run <= 2; run++ {
		if err := WritePAMServices(dir); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
	}
	for name, content := range darwinPAMServices {
		path := filepath.Join(dir, name)
		got, err := os.ReadFile(path)
		if err != nil || string(got) != content {
			t.Errorf("%s = %q, %v, want the service", path, got, err)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if fi.Mode() != 0o644 || st.Uid != 0 || st.Gid != 0 {
			t.Errorf("%s: mode %v owner %d:%d, want 0644 root:wheel", path, fi.Mode(), st.Uid, st.Gid)
		}
	}
}
