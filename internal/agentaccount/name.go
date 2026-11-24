// Package agentaccount names the device service's system accounts and groups
// on Linux and macOS: the agent account the network agent runs as (its group
// shares the system config), the session account for devices set to
// session_account, and the status-reader group. It imports nothing, so
// errcode, launcher, security and service can all depend on it. Name, Session
// and Status are this platform's; code that writes another platform's service
// definition uses the Linux or MacOS constants.
package agentaccount

const (
	// Linux is the agent account and group on Linux, where the packages
	// create the same account (packaging/nfpm/sysusers.conf).
	Linux = "localport"
	// MacOS is the agent account and group on macOS. The leading underscore
	// is Apple's convention for daemon role accounts (_www, _mdnsresponder).
	MacOS = "_localport"

	// SessionLinux and SessionMacOS are the session account and its own
	// group. It owns nothing and belongs to no other group, so a session
	// running as it reaches neither the device keys, the launcher socket nor
	// the run lock.
	SessionLinux = "localport-session"
	SessionMacOS = "_localport-session"

	// StatusLinux and StatusMacOS are the status-reader group: its members
	// may connect to the status socket and nothing else.
	StatusLinux = "localport-status"
	StatusMacOS = "_localport-status"
)
