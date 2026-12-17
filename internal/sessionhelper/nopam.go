//go:build cgo && !pam && linux

package sessionhelper

// pamAvailable reports that this build opens no PAM session: it has no PAM
// binding (the static and OpenWrt builds), so every session gets the account
// checks sshd applies without PAM (accountChecks).
func pamAvailable() bool { return false }

// PAMLoadError is nil: this build has no PAM binding to load.
func PAMLoadError() error { return nil }

type pamSession struct{}

func openPAM(string, string, string, string, uint32, *pamMessages) (*pamSession, error) {
	return &pamSession{}, nil
}
func (*pamSession) env() []string { return nil }
func (*pamSession) close()        {}

// restoreStartFileLimit has nothing to do without PAM: os/exec gives each
// child the limit the helper started with.
func restoreStartFileLimit() error { return nil }
