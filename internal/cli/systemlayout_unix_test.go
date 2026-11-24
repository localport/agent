//go:build !windows

package cli

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/testroot"
)

// systemLayoutEnv opts a root run into TestRootSystemLayout, which creates
// the localport accounts and groups on the host when missing. CI runs it on
// macOS on a fresh runner, and on Linux over the accounts the package
// created, before the root tests that need those accounts.
const systemLayoutEnv = "LOCALPORT_TEST_SYSTEM_LAYOUT"

// prepareSystemLayout creates the accounts and groups with the same tools and
// order as `localport up`, or accepts the ones the package created, and a
// second run accepts what the first left.
func TestRootSystemLayout(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root")
	}
	if os.Getenv(systemLayoutEnv) != "1" {
		t.Skip("set " + systemLayoutEnv + "=1 on a throwaway host: it creates the localport accounts")
	}
	dir := filepath.Join(t.TempDir(), security.DeviceDirName)
	file := config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir, System: true}
	for run := 1; run <= 2; run++ {
		if err := prepareSystemLayout(context.Background(), file); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
	}
	if _, err := service.LookupAccount(); err != nil {
		t.Fatal(err)
	}
	if _, err := service.LookupSessionAccount(); err != nil {
		t.Fatal(err)
	}
	if _, err := user.LookupGroup(service.StatusGroup); err != nil {
		t.Fatal(err)
	}
}
