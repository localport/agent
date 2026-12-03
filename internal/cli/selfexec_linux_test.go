package cli

import (
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/service"
)

// The processes the CLI starts from its own binary, the agent-account child
// and an unprivileged run's own-uid helper, run the CLI's image, so a package
// upgrade that renamed a new localport over its path never mixes releases.
func TestCLIStartsItselfFromItsOwnImage(t *testing.T) {
	cmd, err := selfAgentChildCmd(service.Account{UID: 990, GID: 991}, []string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != "/proc/self/exe" {
		t.Errorf("agent child Path = %q, want /proc/self/exe", cmd.Path)
	}
	s, err := ownSessionServer(config.LocalConfigFile{Path: filepath.Join(t.TempDir(), "config.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	if s.HelperPath != "/proc/self/exe" {
		t.Errorf("own-uid HelperPath = %q, want /proc/self/exe", s.HelperPath)
	}
}
