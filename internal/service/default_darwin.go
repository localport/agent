//go:build darwin

package service

// Default is the launchd manager.
func Default() (Manager, error) {
	return launchd{plistPath: LaunchdPlistPath, logDir: launchdAgentLogDir, pamDir: "/etc/pam.d", account: LookupAccount, run: managerRun,
		app: sessionApp{path: LaunchdAppPath, verify: codesignVerify}}, nil
}
