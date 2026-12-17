// Package hostmode is the mode of the agent-host container image: a
// privileged container sharing the host's PID and network namespaces, whose
// sessions run as host accounts in the host's namespaces. The image sets
// EnvVar; nothing else does. Check is the start-time preflight that refuses a
// container set up any other way.
package hostmode

import (
	"os"
	"regexp"
)

// EnvVar is set to "1" by the agent-host image only.
const EnvVar = "LOCALPORT_HOST_MODE"

// HelperEnvVar is set to "1" by the launcher in a host-mode session helper's
// environment; the helper enters the host's namespaces only then. No client
// value reaches a helper's environment.
const HelperEnvVar = "LOCALPORT_HOST_SESSION"

// HostBuildsEnvVar holds, in decimal, how many host build descriptors the
// launcher passes a host-mode helper, starting at descriptor 5.
const HostBuildsEnvVar = "LOCALPORT_HOST_BUILDS"

// AgentUIDEnvVar holds the agent account's uid, in decimal, for a host-mode
// helper. The account exists only in the container, so the helper compares a
// login's uid against it instead of looking up the name on the host.
const AgentUIDEnvVar = "LOCALPORT_HOST_AGENT_UID"

// PAMServiceEnvVar names the host PAM service for host sessions. The
// operator may set it on the image; the launcher sets it in each helper's
// environment to the service PAMService resolved.
const PAMServiceEnvVar = "LOCALPORT_HOST_PAM_SERVICE"

// validPAMService is a service name Linux-PAM looks up as a file name in its
// directories: never a path.
var validPAMService = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidPAMService reports whether name is a PAM service name.
func ValidPAMService(name string) bool { return validPAMService.MatchString(name) }

// HostBuilds are the localport-session builds the agent-host image carries for
// the host, glibc then musl, each loading the host's libpam at run time. A
// session helper runs the one the host can load (packaging/host/Dockerfile).
var HostBuilds = []string{
	"/usr/lib/localport/localport-session-glibc",
	"/usr/lib/localport/localport-session-musl",
}

// HostRoot is the host's root directory as a container process sees it
// under --pid=host: PID 1's root.
const HostRoot = "/proc/1/root"

// Enabled reports whether this process runs in the agent-host image.
func Enabled() bool { return os.Getenv(EnvVar) == "1" }

// Environ is the whole environment of a localport process this one starts
// (the launcher, the agent child): in host mode EnvVar and the operator's
// PAMServiceEnvVar when set, otherwise empty.
func Environ() []string {
	if !Enabled() {
		return []string{}
	}
	env := []string{EnvVar + "=1"}
	if s := os.Getenv(PAMServiceEnvVar); s != "" {
		env = append(env, PAMServiceEnvVar+"="+s)
	}
	return env
}
