package launcher

// The launcher socket per platform. Service definitions on every build name
// them; SocketPath is this platform's.
const (
	// LinuxSocketPath: systemd creates it from localport-session.socket;
	// under OpenRC and procd the launcher binds it itself.
	LinuxSocketPath = "/run/localport/session.sock"
	// DarwinSocketPath: launchd binds it (io.localport.session Sockets.Listeners).
	DarwinSocketPath = "/var/run/localport/session.sock"

	// LinuxStatusSocketPath is the status endpoint: systemd creates it from
	// localport-status.socket; under OpenRC and procd the launcher binds it.
	LinuxStatusSocketPath = "/run/localport/status.sock"
	// DarwinStatusSocketPath: launchd binds it (io.localport.session Sockets.Status).
	DarwinStatusSocketPath = "/var/run/localport/status.sock"

	// LinuxControlSocketPath is a foreground run's control endpoint, which
	// that run binds (control_unix.go); DarwinControlSocketPath likewise.
	LinuxControlSocketPath  = "/run/localport/control.sock"
	DarwinControlSocketPath = "/var/run/localport/control.sock"
)

// The PAM services the session helper runs, in /etc/pam.d. PAMService runs
// a device's own logins on Linux and macOS. On macOS the session account's
// sessions run PAMSessionAccountService, whose account stage skips only the
// login-shell check, as Apple's su stack does; Linux runs PAMService for
// them too. The packages or the CLI's setup step write the Linux file, the
// setup step the macOS ones.
const (
	PAMService               = "localport"
	PAMSessionAccountService = "localport-session-account"
)

// PAMServiceFor is the PAM service a host-install session on goos runs, which
// is PAMService except for the session account on macOS.
func PAMServiceFor(goos string, sessionAccount bool) string {
	if goos == "darwin" && sessionAccount {
		return PAMSessionAccountService
	}
	return PAMService
}
