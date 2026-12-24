//go:build cgo

package sessionmain

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/localport/agent/internal/testroot"
)

// Without systemd (OpenRC, procd) the launcher binds the session socket for
// the agent group and the status socket for the status group, both 0660.
func TestRootBindListenersGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		testroot.Require(t, "needs root")
	}
	const agentGID, statusGID = 41001, 41002
	dir := filepath.Join(t.TempDir(), "localport")
	sessionPath, statusPath := filepath.Join(dir, "session.sock"), filepath.Join(dir, "status.sock")
	session, status, statusErr, err := bindListeners(sessionPath, statusPath, agentGID, statusGID)
	if err != nil || statusErr != nil {
		t.Fatalf("bindListeners = %v, status %v", err, statusErr)
	}
	defer session.Close()
	defer status.Close()
	for path, gid := range map[string]uint32{sessionPath: agentGID, statusPath: statusGID} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || st.Gid != gid || fi.Mode().Perm() != 0o660 {
			t.Errorf("%s: %d:%d %v, want 0:%d 0660", path, st.Uid, st.Gid, fi.Mode().Perm(), gid)
		}
	}
}
