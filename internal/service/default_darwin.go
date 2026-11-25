//go:build darwin

package service

import "github.com/localport/agent/internal/security"

// Default is the launchd manager.
func Default() (Manager, error) {
	return launchd{plistPath: LaunchdPlistPath, logDir: launchdAgentLogDir, pamDir: "/etc/pam.d", account: LookupAccount, statusGroup: security.StatusGroupID, run: managerRun,
		app: sessionApp{path: LaunchdAppPath, verify: codesignVerify}}, nil
}
