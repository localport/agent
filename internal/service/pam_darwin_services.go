package service

import (
	"path/filepath"

	"github.com/localport/agent/internal/launcher"
)

// darwinPAMServices are the macOS PAM services the session helper runs, by
// service name. The user is authenticated upstream by a Localport
// certificate, so pam_authenticate is never called; the auth rule serves
// pam_setcred, as in sshd. pam_launchd moves the session into the account's
// launchd bootstrap namespace.
var darwinPAMServices = map[string]string{
	// A device's own logins, as Apple's sshd stack: pam_opendirectory's
	// account stage refuses an account without a login shell.
	launcher.PAMService: scriptMarker + `
# PAM service "localport" for macOS. The session launcher runs account, setcred
# and the session stack for a device's own logins.
auth       required       pam_opendirectory.so
account    required       pam_nologin.so
account    required       pam_opendirectory.so
password   required       pam_deny.so
session    required       pam_launchd.so
`,
	// The session account's shell is nologin, so as in Apple's su stack the
	// account stage skips only the login-shell check; the helper runs /bin/sh.
	launcher.PAMSessionAccountService: scriptMarker + `
# PAM service "localport-session-account" for macOS. The localport session
# launcher runs account, setcred and the session stack for the session account.
auth       required       pam_opendirectory.so
account    required       pam_nologin.so
account    required       pam_opendirectory.so no_check_shell
password   required       pam_deny.so
session    required       pam_launchd.so
`,
}

// pamServicePaths are the macOS PAM service files under dir.
func pamServicePaths(dir string) []string {
	return []string{filepath.Join(dir, launcher.PAMService), filepath.Join(dir, launcher.PAMSessionAccountService)}
}

// DarwinPAMDir is where macOS reads the PAM services WritePAMServices writes.
const DarwinPAMDir = "/etc/pam.d"

// WritePAMServices writes the macOS PAM services the session helper runs into
// dir (DarwinPAMDir outside tests), root:wheel 0644 with scriptMarker. A file
// without the marker is refused before any is written, and one already holding
// its service, mode and owner is left alone. Setup (localport up, service
// install and upgrade, run --system) calls it as root under the
// service-definition lock; launchd Uninstall removes the marked files.
func WritePAMServices(dir string) error {
	if err := checkOwned(scriptMarker, pamServicePaths(dir)...); err != nil {
		return err
	}
	for name, content := range darwinPAMServices {
		path := filepath.Join(dir, name)
		// macOS asks the terminal for "administer your computer" consent on
		// every write under /etc/pam.d, so an unchanged file is left alone.
		current, err := fileCurrent(path, []byte(content), 0o644)
		if err != nil {
			return err
		}
		if current {
			continue
		}
		if err := writeOwned(path, scriptMarker, []byte(content)); err != nil {
			return err
		}
	}
	return nil
}
