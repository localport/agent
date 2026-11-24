package launcher

// The launcher socket per platform. Service definitions on every build name
// them; SocketPath is this platform's.
const (
	// LinuxSocketPath: systemd creates it from localport-session.socket;
	// under OpenRC and procd the launcher binds it itself.
	LinuxSocketPath = "/run/localport/session.sock"
	// DarwinSocketPath: launchd binds it from the io.localport.session
	// Sockets entry.
	DarwinSocketPath = "/var/run/localport/session.sock"

	// LinuxStatusSocketPath is the status endpoint: systemd creates it from
	// localport-status.socket; under OpenRC and procd the launcher binds it.
	LinuxStatusSocketPath = "/run/localport/status.sock"
	// DarwinStatusSocketPath: launchd binds it from the io.localport.session
	// Sockets entry Status.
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
// them too. The packages write the Linux file, launchd's install the macOS
// ones.
const (
	PAMService               = "localport"
	PAMSessionAccountService = "localport-session-account"
)
