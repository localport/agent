//go:build darwin

package service

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/macapp"
	"github.com/localport/agent/internal/security"
)

// Default is the launchd manager.
func Default() (Manager, error) {
	return launchd{plistPath: LaunchdPlistPath, logDir: launchdAgentLogDir, pamDir: "/etc/pam.d",
		sockets: []string{launcher.DarwinSocketPath, launcher.DarwinStatusSocketPath},
		account: LookupAccount, statusGroup: security.StatusGroupID, run: managerRun,
		app: defaultApp()}, nil
}

// InstallRecordDir is the root-only directory of the binary's install record.
func InstallRecordDir() string { return filepath.Dir(LaunchdAppPath) }

// defaultApp checks in /private/tmp: the directory is root-owned and sticky, so
// no other user can move the scratch copy.
func defaultApp() sessionApp {
	return sessionApp{path: LaunchdAppPath, visible: VisibleAppPath, archive: macapp.Archive(),
		verify: codesignVerify, identify: codesignIdentify, checkDir: "/private/tmp",
		warn: func(text string) { fmt.Fprintf(os.Stderr, "  warning: %s\n", text) }}
}
