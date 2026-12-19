//go:build darwin

package service

import (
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

// defaultApp is the session app this CLI carries, installed at
// LaunchdAppPath as root; check writes its scratch copy to /private/tmp, a
// root-owned sticky directory, so no other user can move it.
func defaultApp() sessionApp {
	return sessionApp{path: LaunchdAppPath, archive: macapp.Archive(), verify: codesignVerify, checkDir: "/private/tmp"}
}
