// Package errcode holds the agent's error codes and renders user-facing
// errors. Every failure the user sees prints as "message: detail [AG###]";
// a coded error wrapping another prints both codes. Render builds the user
// text from typed parts only. Error() is the full chain without remedies;
// Render, Verbose and Line add them. A refused argument, flag or config value
// is an Invalid with a class code; flag syntax errors carry none.
// docs/ERRORS.md lists each code with what to do. Codes from the control plane
// or the edge (such as SE031) pass through unchanged (Remote).
package errcode

import (
	"fmt"

	"github.com/localport/agent/internal/agentaccount"
)

// Code is a local error code: "AG" and three digits. AG001 to AG134 are
// grouped by area (ranges in docs/ERRORS.md); later codes are not.
type Code string

// Error is a coded error. New makes its sentinels; With adds the detail the
// user sees and the cause. errors.Is matches any Error with the same Code.
type Error struct {
	Code Code
	Msg  string
	// Remedy is what the user can do; Error() leaves it out.
	Remedy string
	// Detail is local text the user sees after Msg, such as a path or a
	// value. Never text from the network, the control plane or the edge.
	Detail string
	// Err is the cause. Render shows only its typed parts (see Render).
	Err error
}

// With returns a copy of e carrying cause and detail; either may be nil or
// empty. A sentinel stays unchanged.
func (e *Error) With(cause error, detail string) *Error {
	return &Error{Code: e.Code, Msg: e.Msg, Remedy: e.Remedy, Detail: detail, Err: cause}
}

// Error is the diagnostic text, cause included: "msg: detail: cause [code]".
func (e *Error) Error() string {
	s := e.Msg
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s + " [" + string(e.Code) + "]"
}

func (e *Error) Unwrap() error { return e.Err }

// Is matches another Error with the same Code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// Entry is one registered code; Title is its docs/ERRORS.md heading.
type Entry struct {
	Code   Code
	Title  string
	Msg    string
	Remedy string
}

// The codes. Each has one Entry in registry.
const (
	PendingLost           Code = "AG001"
	DeviceCredential      Code = "AG002"
	NoTicketKeys          Code = "AG003"
	TicketKeysUnreadable  Code = "AG004"
	TicketKeysBusy        Code = "AG005"
	RenewalInProgress     Code = "AG006"
	NotRenewable          Code = "AG007"
	DesktopPinsUnreadable Code = "AG008"
	DesktopPinsBusy       Code = "AG009"
	CredentialNotSaved    Code = "AG010"

	UnsafeExecutable  Code = "AG011"
	UntrustedPath     Code = "AG012"
	SessionAppInvalid Code = "AG014"

	SessionAccountUnsupported Code = "AG020"
	RunLocked                 Code = "AG021"
	SessionsNeedService       Code = "AG022"
	HostCapability            Code = "AG023"
	LoginsWithoutSession      Code = "AG024"
	SessionWithoutLogins      Code = "AG025"
	DesktopWithoutTarget      Code = "AG026"
	FilesRootMissing          Code = "AG027"
	InvalidLocalConfig        Code = "AG028"
	SessionAccountLogins      Code = "AG029"
	ForwardingTerminal        Code = "AG030"

	NoDevice         Code = "AG031"
	NoDeviceStarts   Code = "AG032"
	ServiceInstalled Code = "AG033"
	MergeConflict    Code = "AG034"
	ExtraArgument    Code = "AG035"
	NoDefaultLogin   Code = "AG036"
	AgentChildFailed Code = "AG037"
	AgentChildStart  Code = "AG038"
	AgentChildOnly   Code = "AG039"

	ForeignUnit     Code = "AG041"
	NotInstalled    Code = "AG042"
	Unsupported     Code = "AG043"
	MarkedForDelete Code = "AG044"
	StoreNotPurged  Code = "AG045"

	SessionsLocked  Code = "AG053"
	LoginsDisabled  Code = "AG054"
	LauncherVersion Code = "AG055"

	SpoolFull            Code = "AG061"
	DiskLow              Code = "AG062"
	RecordingUnavailable Code = "AG063"

	NoTransport       Code = "AG071"
	RegisterFailed    Code = "AG072"
	UntrustedRedirect Code = "AG073"
	TooManyRedirects  Code = "AG074"
	InboundLimit      Code = "AG075"
	DataDialFailed    Code = "AG076"
	LocalDialFailed   Code = "AG077"
	PortRefused       Code = "AG078"
	RelayFailed       Code = "AG079"

	InstallDirUnsafe     Code = "AG082"
	ServicesNotStopped   Code = "AG083"
	InstallNotCommitted  Code = "AG084"
	ServicesNotRestored  Code = "AG085"
	ForeignServiceInDir  Code = "AG086"
	MachinePathNotSet    Code = "AG087"
	UninstallNotPrepared Code = "AG089"
	InstallMixed         Code = "AG090"
	ServiceConfigBusy    Code = "AG091"
	UninstallEntryNotSet Code = "AG092"

	NoSessionCert        Code = "AG101"
	SSHFilesBusy         Code = "AG102"
	SSHLoginRefused      Code = "AG103"
	SSHConfigPathUnsafe  Code = "AG104"
	SSHClientFiles       Code = "AG105"
	SessionCertRefused   Code = "AG106"
	SessionMintFailed    Code = "AG107"
	SessionConnectFailed Code = "AG108"
	SessionEnded         Code = "AG109"

	EnrolledNotRecorded  Code = "AG110"
	EnrolledNotInstalled Code = "AG119"
	CredentialExpired    Code = "AG111"
	ExecutableUnknown    Code = "AG112"
	CurrentUserUnknown   Code = "AG113"
	OpenSSHUnavailable   Code = "AG114"
	CredentialNotKept    Code = "AG115"
	SettingsNotApplied   Code = "AG116"
	PinResetFailed       Code = "AG117"
	DeviceAmbiguous      Code = "AG118"
	DeviceNotFound       Code = "AG120"

	ClientCertUnusable  Code = "AG121"
	AccessConfigInvalid Code = "AG122"
	ForwardListenFailed Code = "AG123"
	DeviceRefused       Code = "AG124"
	DeviceUnreachable   Code = "AG125"

	ControlPlaneUnreachable Code = "AG126"
	ControlPlaneAnswer      Code = "AG127"
	NoCredential            Code = "AG128"
	NoMatchingCredential    Code = "AG129"
	CredentialsAmbiguous    Code = "AG130"
	CredentialUnreadable    Code = "AG131"
	CredentialStoreUnusable Code = "AG132"
	CITokenUnavailable      Code = "AG133"
	SignInExpired           Code = "AG134"

	ServiceManagerFailed    Code = "AG135"
	ServiceDefinitionFailed Code = "AG136"
	AccountMissing          Code = "AG137"
	AccountNotChanged       Code = "AG138"
	SystemNeedsRoot         Code = "AG139"
	SystemGroupMissing      Code = "AG140"
	LocalConfigUnusable     Code = "AG141"
	LocalConfigBusy         Code = "AG142"
	LocalConfigNotWritten   Code = "AG143"
	TunnelConfigInvalid     Code = "AG144"
	LogFileUnusable         Code = "AG145"
	TokenFileUnreadable     Code = "AG146"
	SystemAccountUnsafe     Code = "AG147"
	UnknownCommand          Code = "AG148"
	StoreBusy               Code = "AG149"
	DeviceNotNamed          Code = "AG150"
	NoDeviceChosen          Code = "AG151"
	NotJoinToken            Code = "AG153"
	DeviceLimit             Code = "AG154"
	JoinTokenWithConfig     Code = "AG155"
	JoinTokenRequired       Code = "AG156"
	NoMuxAsRoot             Code = "AG157"
	NoCredentialChosen      Code = "AG158"
	SystemRunNotPrivileged  Code = "AG159"
	ControlEndpointFailed   Code = "AG160"
	ServiceInstallBusy      Code = "AG161"
	Unexpected              Code = "AG162"
	NetworkFailed           Code = "AG163"
	InvalidArgument         Code = "AG164"
	InvalidConfigValue      Code = "AG165"
	UnsupportedHere         Code = "AG166"
	SignedDocumentInvalid   Code = "AG168"
	SigningRootUntrusted    Code = "AG169"
	KeySetStale             Code = "AG170"
	AgentStateUnusable      Code = "AG171"
	RunLauncherStopped      Code = "AG172"
	HostModeUserNamespace   Code = "AG173"
	HostModeNamespaces      Code = "AG174"
	HostModeCapabilities    Code = "AG175"
	HostModeIDCollision     Code = "AG176"
	SessionAccountHostMode  Code = "AG177"
	HostModeUnreadable      Code = "AG178"
	HostModePAMService      Code = "AG179"
	BinaryReplaced          Code = "AG180"
	OtherInstall            Code = "AG181"
	RootLoginNotAllowed     Code = "AG182"
	LauncherPendingLimit    Code = "AG183"
	RunStatusUnavailable    Code = "AG184"
	PAMServiceMissing       Code = "AG185"
	StartingRunUnknown      Code = "AG186"
	EnrolmentUnknown        Code = "AG187"
	ExpiredNotRenewed       Code = "AG188"
	StatusUntrusted         Code = "AG189"
	StatusFrame             Code = "AG190"
	PAMUnavailable          Code = "AG191"
	RootChainTooLong        Code = "AG193"
	SessionRefused          Code = "AG194"
	PAMConfigUnreadable     Code = "AG195"
	DeviceRemovalPending    Code = "AG196"
	DeviceEnrolledAgain     Code = "AG197"
	ElevationUnavailable    Code = "AG198"
	ElevationFailed         Code = "AG199"
	ElevationChannel        Code = "AG200"
	InstalledNewer          Code = "AG201"
	SameReleaseDiffers      Code = "AG202"
	NoInstallDir            Code = "AG203"
	InstallCopyFailed       Code = "AG204"
)

// NewJoinCommand is the remedy for every lost or unusable device credential.
const NewJoinCommand = "create a new join command in the dashboard"

var registry = []Entry{
	{PendingLost, "Renewed device certificate lost", "the renewed device certificate is missing from the credential store", NewJoinCommand},
	{DeviceCredential, "Device credential used to reach devices", "this is a device credential, which registers its device and cannot reach devices", ""},
	{NoTicketKeys, "No session key set", "the control plane sent no session key set", ""},
	{TicketKeysUnreadable, "Session keys unreadable", "ticket_keys.json cannot be read", ""},
	{TicketKeysBusy, "Session keys busy", "another localport process is writing this device's session keys", ""},
	{RenewalInProgress, "Renewal in progress", "another localport process is renewing this credential", ""},
	{NotRenewable, "Credential does not renew", "this credential does not renew", "sign in again with localport login, or run localport setup with a new setup token"},
	{DesktopPinsUnreadable, "Desktop target keys unreadable", "desktop_pins.json cannot be read", ""},
	{DesktopPinsBusy, "Desktop target keys busy", "another localport process is changing this device's desktop target keys", ""},
	{CredentialNotSaved, "Device credential not saved", "the issued device credential could not be saved in the credential store", ""},

	{UnsafeExecutable, "Unsafe service executable", "this executable is not safe to run as the device service", ""},
	{UntrustedPath, "Untrusted path", "a credential or system file path is a link, has the wrong owner, or is too open", ""},
	{SessionAppInvalid, "Session app invalid", "the Localport.app inside this localport is missing or not signed by Localport", ""},

	{SessionAccountUnsupported, "session_account on Windows", "session_account is not available on Windows, where sessions log on as the login", ""},
	{RunLocked, "Devices already running", "localport is already running the devices of this config", ""},
	{SessionsNeedService, "Sessions need the device service", "terminal, files and forwarding sessions run only under the installed device service", ""},
	{HostCapability, "Terminal, files or forwarding with a host", "terminal, files and forwarding act on this machine only and cannot be enabled with a host", ""},
	{LoginsWithoutSession, "Logins without terminal or files", "logins apply only to a device that enables terminal or files", ""},
	{SessionWithoutLogins, "Terminal or files without logins", "terminal and files need at least one login", ""},
	{DesktopWithoutTarget, "Desktop without target", "desktop needs an rdp or vnc target", ""},
	{FilesRootMissing, "Files root missing", "files root is not an existing directory", ""},
	{InvalidLocalConfig, "Invalid local config", "invalid local config", ""},
	{SessionAccountLogins, "Logins with session_account", "a device with session_account takes no logins, since its sessions run as " + agentaccount.Session, ""},
	{ForwardingTerminal, "Forwarding without terminal", "forwarding rides an ssh connection and needs terminal enabled", ""},

	{NoDevice, "No enrolled device", "no enrolled device", ""},
	{NoDeviceStarts, "No device can start", "no enrolled device can start; the lines above say why", ""},
	{ServiceInstalled, "Device service installed", "the device service is installed and runs the enrolled devices", ""},
	{MergeConflict, "Flags conflict with stored settings", "the flags conflict with this device's stored settings", ""},
	{ExtraArgument, "Unexpected argument", "unexpected argument", ""},
	{NoDefaultLogin, "No default login", "no default login", ""},
	{AgentChildFailed, "Agent account step failed", "the part of this command that runs as the agent account failed (its error is above)", ""},
	{AgentChildStart, "Agent account step not started", "localport could not start itself as the agent account " + agentaccount.Name, ""},
	{AgentChildOnly, "Internal command", "this command is run only by localport itself, as the agent account", ""},

	{ForeignUnit, "Foreign service definition", "a service definition not written by localport is in the way", ""},
	{NotInstalled, "Device service not installed", "no device service is installed", ""},
	{Unsupported, "No supported service manager", "this system has no service manager localport supports (systemd, OpenRC, OpenWrt procd, launchd or the Windows service manager)", ""},
	{MarkedForDelete, "Windows service marked for deletion", "the device service is deleted, but Windows keeps it until every handle to it closes", ""},
	{StoreNotPurged, "Device credentials not purged", "removing the device credentials, recording spool or agent directories failed", ""},

	{SessionsLocked, "Device sessions locked", "another localport process serves this device's sessions", ""},
	{LoginsDisabled, "Logins disabled", "/etc/nologin exists, so only root can log in", ""},
	{LauncherVersion, "Session launcher from another release", "the running session launcher is from another localport release, as during an upgrade", "run sudo localport service install"},

	{SpoolFull, "Recording spool full", "the recording spool is full", ""},
	{DiskLow, "Disk space low for recordings", "too little free disk space for the recording spool", ""},
	{RecordingUnavailable, "Recording unavailable", "recording unavailable", ""},

	{NoTransport, "No transport", "no connection to the edge worked", "check that this machine reaches the edge on TCP 443"},
	{RegisterFailed, "Registration failed", "registration with the edge failed", ""},
	{UntrustedRedirect, "Redirect to an untrusted host", "the edge redirected to a host outside the Localport service", ""},
	{TooManyRedirects, "Too many redirects", "the edge redirected too many times", ""},
	{InboundLimit, "Too many inbound connections", "an inbound connection was refused: too many are opening at once", ""},
	{DataDialFailed, "Data connection failed", "a data connection to the edge failed", ""},
	{LocalDialFailed, "Local service unreachable", "the local service did not accept the connection", ""},
	{PortRefused, "Port not allowed", "the requested port is not allowed on this device", ""},
	{RelayFailed, "Connection broke while relaying", "the connection broke while relaying", ""},

	{InstallDirUnsafe, "Install directory unsafe", "the install directory can be changed by someone other than SYSTEM and Administrators", ""},
	{ServicesNotStopped, "Device services did not stop", "the device services did not stop; the install was undone", ""},
	{InstallNotCommitted, "Install not committed", "localport.exe was not put in place; the install was undone", ""},
	{ServicesNotRestored, "Device services not re-registered", "the device services were not registered for the new localport.exe; the install was undone", ""},
	{ForeignServiceInDir, "Foreign service in the install directory", "a service localport did not create runs a program in the install directory", ""},
	{MachinePathNotSet, "Machine PATH not updated", "the machine PATH was not updated; the install was undone", ""},
	{UninstallNotPrepared, "Uninstall not prepared", "an uninstall step failed; the uninstall was undone", ""},
	{InstallMixed, "Install rollback failed", "the install failed and undoing it also failed", ""},
	{ServiceConfigBusy, "Service configuration busy", "another up, service command or package script is changing the device services", ""},
	{UninstallEntryNotSet, "Uninstall entry not written", "the Add/Remove Programs entry was not written; the install was undone", ""},

	{NoSessionCert, "No session certificate", "no session certificate", ""},
	{SSHFilesBusy, "SSH client files busy", "another localport ssh-cert is still minting a certificate for this credential", ""},
	{SSHLoginRefused, "Login refused for SSH", "this login cannot be used with localport's SSH commands", ""},
	{SSHConfigPathUnsafe, "Path unusable in ssh_config", "a localport path holds a character ssh_config cannot carry safely", ""},
	{SSHClientFiles, "SSH client files unusable", "the SSH client files of this credential cannot be read, written or removed", ""},
	{SessionCertRefused, "Session certificate answer refused", "the control plane's session certificate answer is not usable", ""},
	{SessionMintFailed, "Session certificate not issued", "the control plane did not issue a session certificate", ""},
	{SessionConnectFailed, "Session connection failed", "the connection to the device's session failed", ""},
	{SessionEnded, "Session ended", "the session ended", ""},

	{EnrolledNotRecorded, "Device enrolled, config not written", "the device is enrolled, but the local config was not written", ""},
	{CredentialExpired, "Credential expired", "the credential has expired", ""},
	{ExecutableUnknown, "localport path unknown", "the path of this localport executable cannot be found", ""},
	{CurrentUserUnknown, "Current user unknown", "the account running this command cannot be looked up", ""},
	{OpenSSHUnavailable, "OpenSSH client unavailable", "the OpenSSH client (ssh) cannot be run", ""},
	{CredentialNotKept, "Credential not saved", "the issued credential could not be saved in the credential store", ""},
	{SettingsNotApplied, "Settings saved but not applied", "the settings are saved, but the run serving the devices did not apply them", ""},
	{PinResetFailed, "Desktop key not forgotten", "the trusted desktop server key could not be forgotten", ""},
	{DeviceAmbiguous, "Device name ambiguous", "the name matches more than one enrolled device", ""},
	{DeviceNotFound, "Device not found", "the name matches no enrolled device", ""},
	{EnrolledNotInstalled, "Device enrolled, service not installed", "the device is enrolled and its credential saved, but its service was not installed", ""},

	{ClientCertUnusable, "Client certificate unusable", "the client certificate cannot be used", ""},
	{AccessConfigInvalid, "Invalid access config", "invalid access config", ""},
	{ForwardListenFailed, "Local forward not opened", "the local forward could not listen", ""},
	{DeviceRefused, "Device refused the connection", "the device or its edge refused the connection", ""},
	{DeviceUnreachable, "Device unreachable", "the device could not be reached", ""},

	{ControlPlaneUnreachable, "Control plane unreachable", "the control plane could not be reached", ""},
	{ControlPlaneAnswer, "Control plane answer unusable", "the control plane's answer is not usable", ""},
	{NoCredential, "No credential", "no credential on this machine", "run localport login, or localport setup <TOKEN>"},
	{NoMatchingCredential, "No matching credential", "no credential on this machine matches", ""},
	{CredentialsAmbiguous, "Several credentials match", "several credentials match", "narrow the choice with --identity"},
	{CredentialUnreadable, "Credential unreadable", "the stored credential cannot be read", ""},
	{CredentialStoreUnusable, "Credential store unusable", "the credential store cannot be used", ""},
	{CITokenUnavailable, "CI token unavailable", "the CI platform's identity token could not be obtained", ""},
	{SignInExpired, "Sign-in expired", "the sign-in expired before it was approved", "run localport login again"},

	{ServiceManagerFailed, "Service manager failed", "the service manager could not carry out the step", ""},
	{ServiceDefinitionFailed, "Service definition not written", "the device service definition could not be read, written or removed", ""},
	{ServiceInstallBusy, "Service install busy", "another localport service install or uninstall is running", ""},
	{Unexpected, "Unexpected error", "localport could not finish the command", ""},
	{NetworkFailed, "Network failure", "a network connection failed", ""},
	{InvalidArgument, "Invalid argument", "an argument or flag value was refused", ""},
	{InvalidConfigValue, "Invalid config value", "a config value was refused", ""},
	{UnsupportedHere, "Not supported on this OS", "not supported on this operating system", ""},
	{SignedDocumentInvalid, "Signed answer invalid", "a signed answer from the control plane does not verify", ""},
	{SigningRootUntrusted, "Team signing root not trusted", "the control plane's team signing root is not the pinned one and no valid rotation chain leads to it", ""},
	{KeySetStale, "Key set older than stored", "the control plane sent a key set older than the one this device holds", ""},
	{AgentStateUnusable, "Agent state unusable", "the agent state directory cannot be created, read or removed", ""},
	{RunLauncherStopped, "Run launcher stopped", "the session launcher of this root foreground run did not start or exited (its error is above)", ""},
	{HostModeUserNamespace, "Host mode under a user namespace", "the agent-host image runs only on rootful Docker without user namespace remapping", ""},
	{HostModeNamespaces, "Host mode without host namespaces", "the agent-host image needs the host's PID and network namespaces", "run it with --pid=host --network=host"},
	{HostModeCapabilities, "Host mode without privileges", "the agent-host image needs a privileged container", "run it with --privileged"},
	{HostModeIDCollision, "Host mode account ids in use", "a host account, group or process uses an id reserved for the agent-host image's accounts", ""},
	{SessionAccountHostMode, "session_account in the agent-host image", "session_account is not available in the agent-host image, whose session account exists only in the container", "name host logins with --logins"},
	{HostModeUnreadable, "Host view unreadable", "the agent-host image cannot read the host's process, namespace or account files it checks", ""},
	{HostModePAMService, "Host PAM service missing", "the host has a PAM configuration but none of the PAM services localport, sshd or login", "name an existing one with LOCALPORT_HOST_PAM_SERVICE"},
	{BinaryReplaced, "Binary replaced by an upgrade", "an upgrade replaced the localport binary this process runs", ""},
	{OtherInstall, "Device service owned by another install", "the device service belongs to another localport install on this machine (a system package or a binary install)", ""},
	{RootLoginNotAllowed, "Root login without allow_root_login", "logins names root, which sessions may use only with --allow-root-login (allow_root_login: true)", ""},
	{LauncherPendingLimit, "Session launcher connection limit", "the session launcher refused a connection: too many open connections have not sent their request", ""},
	{RunStatusUnavailable, "Run status not published", "the session launcher cannot publish this run's status, so localport status shows only its config", ""},
	{PAMServiceMissing, "PAM service missing", "the localport PAM service is not defined, so sessions are refused", "run sudo localport service install, or restart sudo localport run; where /etc is read-only, ship /etc/pam.d/localport in the image (NixOS: security.pam.services.localport)"},
	{StartingRunUnknown, "Starting foreground run unknown", "cannot tell whether a foreground run is starting", "retry, and fix the named cause if it persists"},
	{EnrolmentUnknown, "Device credential names no enrolment", "the device credential names no valid enrolment, so the device serves no sessions", NewJoinCommand + " and enrol the device again"},
	{ExpiredNotRenewed, "Certificate expired, renewal refused", "the device certificate expired and the control plane refused its renewal", NewJoinCommand + " and enrol the device again"},
	{StatusUntrusted, "Status endpoint untrusted", "the device status endpoint is not the session launcher's, so it was not read", "stop what holds its path, remove the path, and restart the device service with sudo localport service install (elevated on Windows)"},
	{PAMUnavailable, "PAM unavailable", "the session launcher cannot load libpam.so.0, so sessions are refused", "install or repair libpam (Debian, Ubuntu: libpam0g; Fedora, RHEL: pam; Alpine: linux-pam), then restart the device service"},
	{PAMConfigUnreadable, "PAM configuration unreadable", "the session launcher cannot read the host's PAM configuration, so sessions are refused", "make /etc/pam.d, /usr/lib/pam.d and /etc/pam.conf readable by root, then restart the device service"},
	{DeviceRemovalPending, "Device removal pending", "the removal of this device has not finished", ""},
	{DeviceEnrolledAgain, "Device enrolled again during removal", "the device was enrolled again while it was being removed", ""},
	{ElevationUnavailable, "Cannot ask for administrator rights", "this command needs root or an Administrator, and localport cannot ask for it here", ""},
	{ElevationFailed, "Elevation did not start", "localport was not started with administrator rights", ""},
	{ElevationChannel, "Elevation hand-off failed", "the hand-off between localport and its elevated copy failed", ""},
	{InstalledNewer, "Installed copy is newer", "the localport installed on this machine is newer than this one", "to go back to an older release, run localport service uninstall as root or an Administrator, then run localport up from that release; the devices are kept"},
	{SameReleaseDiffers, "Installed copy differs", "the localport installed on this machine is the same release with other content", "download the release again and compare its checksum; to replace the installed copy anyway, run localport service uninstall as root or an Administrator first"},
	{NoInstallDir, "No safe install directory", "no directory on this machine is safe to install localport in", ""},
	{InstallCopyFailed, "Install copy failed", "localport could not be installed on this machine", ""},
	{RootChainTooLong, "Signing root chain too long", "the control plane's answer lists more signing root rotations than the agent accepts", "retry later, and contact support if it persists"},
	{SessionRefused, "Session refused by the device", "the device's own settings refused the session", ""},
	{StatusFrame, "Status reply malformed", "the device status reply is malformed or too large", "restart the device service with sudo localport service install (elevated on Windows)"},
	{AccountMissing, "System account missing", "a localport system account does not exist", "run sudo localport service install"},
	{AccountNotChanged, "System account not changed", "a localport system account or group could not be created, looked up or inspected", ""},
	{SystemNeedsRoot, "Needs root", "only root or an elevated Administrator changes the device config directory", ""},
	{SystemGroupMissing, "System group missing", "a localport system group does not exist", "run sudo localport service install"},
	{LocalConfigUnusable, "Local config unusable", "the local config cannot be located, read, secured or locked", ""},
	{LocalConfigBusy, "Local config busy", "another localport command is still changing the local config", ""},
	{LocalConfigNotWritten, "Local config not written", "the local config could not be written", ""},
	{TunnelConfigInvalid, "Invalid tunnel config", "the tunnel config file cannot be read or holds an invalid entry", ""},
	{LogFileUnusable, "Log file unusable", "the --log-file path cannot be opened as the agent's log", ""},
	{TokenFileUnreadable, "Token file unreadable", "the token file named by the _FILE variable cannot be read", ""},
	{SystemAccountUnsafe, "System account unsafe", "a localport system account can log in or reaches more than it needs", "remove it, then run sudo localport service install"},
	{UnknownCommand, "Unknown command", "no such localport command", ""},
	{StoreBusy, "Credential store busy", "localport service uninstall --purge is deleting the device credentials", "retry when it finishes"},
	{DeviceNotNamed, "Device not named", "several devices are enrolled on this machine", "name one, or give --all"},
	{NoDeviceChosen, "No device chosen", "no device was chosen", ""},
	{NotJoinToken, "Not a join token", "not a join token", ""},
	{DeviceLimit, "Device limit reached", "this machine already has the maximum number of devices", ""},
	{JoinTokenWithConfig, "Join token with --config", "a join token cannot be combined with --config", ""},
	{JoinTokenRequired, "Join token required", "join token required", "create the device in the dashboard and run the command it shows"},
	{NoMuxAsRoot, "--no-mux not available as root", "--no-mux is not available to a device enrolled as root", "run it as an ordinary user, or leave the flag out"},
	{NoCredentialChosen, "No credential chosen", "no credential was chosen", ""},
	{SystemRunNotPrivileged, "System run needs root", "localport run --system needs root", "run sudo localport run (elevated on Windows)"},
	{ControlEndpointFailed, "Control endpoint unavailable", "the foreground run's control endpoint failed", ""},
}

// Lookup returns the sentinel of code, and false when code is not
// registered. Use it for a code read from another process.
func Lookup(code Code) (*Error, bool) {
	for _, e := range registry {
		if e.Code == code {
			return &Error{Code: code, Msg: e.Msg, Remedy: e.Remedy}, true
		}
	}
	return nil, false
}

// New returns the sentinel of a registered code. An unregistered code is a
// programming error and panics at package initialization.
func New(code Code) *Error {
	if e, ok := Lookup(code); ok {
		return e
	}
	panic(fmt.Sprintf("errcode: %s is not registered", code))
}
