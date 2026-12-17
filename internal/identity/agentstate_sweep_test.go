package identity

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// RemoveExcept deletes the state directory of every device not kept and
// leaves the kept ones and every entry that is not an identity directory.
func TestAgentStateRemoveExceptDeletesOnlyOrphans(t *testing.T) {
	state := testAgentState(t)
	other := Ref{Kind: KindDevice, Team: deviceRef.Team, Identity: deviceRef.Identity + "-gone"}
	kept, err := state.EnsureIdentityDir(deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := state.EnsureIdentityDir(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orphan, "session.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(state.Root, "recordings")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := state.RemoveExcept([]Ref{deviceRef}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the orphan's directory %s survived: %v", orphan, err)
	}
	for _, dir := range []string{kept, spool} {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("%s was deleted: %v", dir, err)
		}
	}
	if err := testAgentStateMissing(t).RemoveExcept(nil); err != nil {
		t.Fatalf("RemoveExcept without a state directory: %v", err)
	}
}

// testAgentStateMissing is an AgentState whose Root does not exist.
func testAgentStateMissing(t *testing.T) *AgentState {
	t.Helper()
	return &AgentState{Root: filepath.Join(t.TempDir(), "absent")}
}
