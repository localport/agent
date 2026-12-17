//go:build cgo && linux

package sessionhelper

/*
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

// lp_host_session_env is hostmode.HelperEnvVar; TestHostSessionMarkerName
// keeps the two equal.
static const char lp_host_session_env[] = "LOCALPORT_HOST_SESSION";

static const char *lp_host_session_env_name(void) { return lp_host_session_env; }

static void lp_host_ns_fail(const char *what) {
	char msg[256];
	int n = snprintf(msg, sizeof msg, "localport-session: enter the host namespaces: %s: %s\n", what, strerror(errno));
	if (n > 0) {
		ssize_t ignored = write(2, msg, (size_t)n < sizeof msg ? (size_t)n : sizeof msg - 1);
		(void)ignored;
	}
	_exit(1);
}

// lp_enter_host_namespaces runs before the Go runtime starts any thread, as
// setns(CLONE_NEWNS) refuses a process whose threads share its file system
// context. In a helper the agent-host launcher started (the marker set), it
// joins PID 1's IPC, UTS and mount namespaces, runc nsexec's order: every
// descriptor opened first, the process made non-dumpable, then each setns.
// The PID and network namespaces are already PID 1's (hostmode.Check).
// Any failure ends the helper before the session starts.
__attribute__((constructor)) static void lp_enter_host_namespaces(void) {
	const char *marker = getenv(lp_host_session_env);
	if (marker == NULL || strcmp(marker, "1") != 0) {
		return;
	}
	static const struct {
		const char *path;
		int type;
	} ns[] = {
		{"/proc/1/ns/ipc", CLONE_NEWIPC},
		{"/proc/1/ns/uts", CLONE_NEWUTS},
		{"/proc/1/ns/mnt", CLONE_NEWNS},
	};
	enum { count = sizeof ns / sizeof ns[0] };
	int fds[count];
	for (int i = 0; i < count; i++) {
		fds[i] = open(ns[i].path, O_RDONLY | O_CLOEXEC);
		if (fds[i] < 0) {
			lp_host_ns_fail(ns[i].path);
		}
	}
	if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
		lp_host_ns_fail("PR_SET_DUMPABLE");
	}
	for (int i = 0; i < count; i++) {
		if (setns(fds[i], ns[i].type) != 0) {
			lp_host_ns_fail(ns[i].path);
		}
		close(fds[i]);
	}
	if (chdir("/") != 0) {
		lp_host_ns_fail("chdir /");
	}
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/hostmode"
)

// hostBuildFD is the first descriptor of the host builds the agent-host
// launcher passes (launcher.Server.HostBuilds).
const hostBuildFD = 5

// hostSessionEnvName is the marker the constructor reads.
func hostSessionEnvName() string { return C.GoString(C.lp_host_session_env_name()) }

// selfExecutable names this binary for the helper's own re-executions;
// startChild rewrites a command that runs it when hostProgram is set.
func selfExecutable() (string, error) { return selfExePath, nil }

// errNoHostBuild means the host has a PAM configuration and no build loads
// there with the host's libpam; the session is refused rather than run
// without the host's PAM.
var errNoHostBuild = errors.New("no localport-session build loads on this host with its libpam")

// pickHostBuild returns the host's loader and the first of files it loads
// with the host's libpam. The caller runs it only on a host with a PAM
// configuration, so a build that loads without libpam (libpam.so.0 missing
// or broken) is refused: the session would skip the host's PAM policy.
func pickHostBuild(root string, files []*os.File) (loader string, build *os.File, err error) {
	if loader, err = hostLoader(root); err != nil {
		return "", nil, fmt.Errorf("%w: %w", errNoHostBuild, err)
	}
	var errs []error
	for _, file := range files {
		pam, err := loadsOn(root, loader, file)
		switch {
		case err == nil && pam:
			return loader, file, nil
		case err == nil:
			err = errors.New("it loads but the host's libpam.so.0 does not; install or repair libpam")
		}
		errs = append(errs, fmt.Errorf("%s: %w", file.Name(), err))
	}
	return "", nil, fmt.Errorf("%w: %w", errNoHostBuild, errors.Join(errs...))
}

// execHostBuild replaces a host-mode helper, already in the host's mount
// namespace, with the host build the host's loader loads with its libpam, on
// the same descriptors 3 and 4, so the session runs with the host's libc and
// PAM modules as a host install's would. It returns nil outside host mode or
// on a host without PAM, and the helper serves the session itself; otherwise
// it returns only on failure.
func execHostBuild() error {
	if os.Getenv(hostmode.HelperEnvVar) != "1" {
		return nil
	}
	builds, err := hostBuildFiles(hostBuildFD, os.Getenv(hostmode.HostBuildsEnvVar))
	if err != nil {
		return err
	}
	hostPAM, err := hostmode.HostHasPAM("/")
	if !hostPAM || err != nil {
		for _, b := range builds {
			_ = b.Close()
		}
		return err
	}
	loader, b, err := pickHostBuild("/", builds)
	if err != nil {
		return err
	}
	// The loader opens the build by its descriptor after the exec, so that
	// one descriptor stays open across it; the build's path is not in the
	// host's mount namespace. The build adopts it at start (AdoptHostProgram).
	if _, err := unix.FcntlInt(b.Fd(), unix.F_SETFD, 0); err != nil {
		return fmt.Errorf("keep the %s open: %w", b.Name(), err)
	}
	// The build gets the launcher's PAM service and the agent uid, never the
	// marker: it already runs in the host's namespaces.
	env := []string{}
	for _, name := range []string{hostmode.PAMServiceEnvVar, hostmode.AgentUIDEnvVar} {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	err = unix.Exec(loader, []string{"localport-session", programPath(int(b.Fd())), "helper"}, env)
	return fmt.Errorf("execute the %s through %s: %w", b.Name(), loader, err)
}

// hostBuildFiles takes the host build descriptors the launcher passed:
// exactly count (hostmode.HostBuildsEnvVar) of them from first on, each
// marked close-on-exec. Any other descriptor stays unowned.
func hostBuildFiles(first int, count string) ([]*os.File, error) {
	n, err := strconv.Atoi(count)
	if err != nil || n < 0 || n > len(hostmode.HostBuilds) || strconv.Itoa(n) != count {
		return nil, fmt.Errorf("%s %q is not a host build count", hostmode.HostBuildsEnvVar, count)
	}
	builds := make([]*os.File, 0, n)
	for fd := first; fd < first+n; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
			for _, b := range builds {
				_ = b.Close()
			}
			return nil, fmt.Errorf("host build descriptor %d: %w", fd, err)
		}
		unix.CloseOnExec(fd)
		builds = append(builds, os.NewFile(uintptr(fd), fmt.Sprintf("host build on descriptor %d", fd)))
	}
	return builds, nil
}
