package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/launcher"
)

// A Windows run answers every upgrade request other, also one naming its own
// executable after it subscribed, and keeps serving: a running localport.exe
// cannot be replaced, and its installer stops and restarts it.
func TestWindowsRunAnswersEveryUpgradeOther(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "localport.exe")
	if err := os.WriteFile(exe, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	own, err := launcher.StatFileID(exe)
	if err != nil {
		t.Fatal(err)
	}
	run := newRunStop(context.Background(), nil)
	run.exe, run.exeErr = exe, nil
	t.Cleanup(run.close)
	if !run.runsFrom(own) {
		t.Fatal("runsFrom = false for the run's own executable: the test would not reach the platform rule")
	}
	r := newControlReloads()
	reqs := controlRequests(r, run)
	if got := reqs.Upgrade(own); got != launcher.UpgradeOtherBinary {
		t.Fatalf("upgrade of the run's own file before subscribing = %v, want UpgradeOtherBinary", got)
	}
	r.subscribe()
	if got := reqs.Upgrade(own); got != launcher.UpgradeOtherBinary {
		t.Fatalf("upgrade of the run's own file = %v, want UpgradeOtherBinary", got)
	}
	select {
	case <-run.ctx.Done():
		t.Fatal("an upgrade request stopped the Windows run")
	default:
	}
}
