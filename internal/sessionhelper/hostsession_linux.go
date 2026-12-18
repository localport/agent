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

// lp_helper_mode is launcher.HelperMode; TestHostSessionHelperModeName keeps
// the two equal.
static const char lp_helper_mode[] = "__helper";

static const char *lp_helper_mode_name(void) { return lp_helper_mode; }

static void lp_host_ns_exit(const char *what, const char *why) {
	char msg[256];
	int n = snprintf(msg, sizeof msg, "localport: enter the host namespaces: %s: %s\n", what, why);
	if (n > 0) {
		ssize_t ignored = write(2, msg, (size_t)n < sizeof msg ? (size_t)n : sizeof msg - 1);
		(void)ignored;
	}
	_exit(1);
}

static void lp_host_ns_fail(const char *what) { lp_host_ns_exit(what, strerror(errno)); }

// lp_is_helper reports whether argv[1] is the helper mode. It reads
// /proc/self/cmdline, since musl passes constructors no arguments. When the
// read does not show all of argv[1], it ends the process instead of guessing:
// kernels before 4.2 return only the first page.
static int lp_is_helper(void) {
	char buf[4096 + sizeof lp_helper_mode + 1];
	size_t n = 0;
	int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		lp_host_ns_fail("/proc/self/cmdline");
	}
	while (n < sizeof buf) {
		ssize_t r = read(fd, buf + n, sizeof buf - n);
		if (r < 0 && errno == EINTR) {
			continue;
		}
		if (r < 0) {
			lp_host_ns_fail("/proc/self/cmdline");
		}
		if (r == 0) {
			break;
		}
		n += (size_t)r;
	}
	close(fd);
	const char *end0 = memchr(buf, '\0', n);
	if (end0 == NULL) {
		lp_host_ns_exit("/proc/self/cmdline", "argv[0] incomplete");
	}
	const char *arg1 = end0 + 1;
	size_t left = n - (size_t)(arg1 - buf);
	if (left == 0) {
		if (n >= 4096) {
			lp_host_ns_exit("/proc/self/cmdline", "argv[1] undecided");
		}
		return 0;
	}
	if (memchr(arg1, '\0', left) == NULL) {
		lp_host_ns_exit("/proc/self/cmdline", "argv[1] incomplete");
	}
	return strcmp(arg1, lp_helper_mode) == 0;
}

// lp_enter_host_namespaces runs before the Go runtime starts any thread, as
// setns(CLONE_NEWNS) refuses a process whose threads share its file system
// context. In a helper of the agent-host launcher (marker set, argv[1] the
// helper mode) it joins PID 1's IPC, UTS and mount namespaces in runc nsexec's
// order: open every descriptor, make the process non-dumpable, then setns. The
// PID and network namespaces are already PID 1's (hostmode.Check). Any failure
// ends the helper before the session starts.
__attribute__((constructor)) static void lp_enter_host_namespaces(void) {
	const char *marker = getenv(lp_host_session_env);
	if (marker == NULL || strcmp(marker, "1") != 0 || !lp_is_helper()) {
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
	"github.com/localport/agent/internal/launcher"
)

// hostBuildFD is the first descriptor of the host builds the agent-host
// launcher passes (launcher.Server.HostBuilds).
const hostBuildFD = 5

// hostSessionEnvName is the marker the constructor reads.
func hostSessionEnvName() string { return C.GoString(C.lp_host_session_env_name()) }

// hostSessionHelperMode is the argv[1] the constructor requires.
func hostSessionHelperMode() string { return C.GoString(C.lp_helper_mode_name()) }

// selfExecutable names this binary for the helper's own re-executions;
// startChild rewrites a command that runs it when hostProgram is set.
func selfExecutable() (string, error) { return selfExePath, nil }

// errNoHostBuild refuses a session when the host can load none of the image's
// builds. The image's own libc must not run in the host's namespaces.
var errNoHostBuild = errors.New("no localport build loads on this host")

// pickHostBuild returns the host's loader and the first of files it loads.
// requirePAM, set on a host with a PAM configuration, refuses a build that
// loads without libpam: its session would skip the host's PAM policy.
func pickHostBuild(root string, files []*os.File, requirePAM bool) (loader string, build *os.File, err error) {
	if loader, err = hostLoader(root); err != nil {
		return "", nil, fmt.Errorf("%w: %w", errNoHostBuild, err)
	}
	var errs []error
	for _, file := range files {
		pam, err := loadsOn(root, loader, file)
		switch {
		case err == nil && (pam || !requirePAM):
			return loader, file, nil
		case err == nil:
			err = errors.New("it loads but the host's libpam.so.0 does not; install or repair libpam")
		}
		errs = append(errs, fmt.Errorf("%s: %w", file.Name(), err))
	}
	return "", nil, fmt.Errorf("%w: %w", errNoHostBuild, errors.Join(errs...))
}

// execHostBuild replaces a host-mode helper with the build pickHostBuild
// returns, so the session uses the host's libc, NSS and PAM modules as on a
// host install. The helper is already in the host's mount namespace and passes
// on descriptors 3 and 4. Outside host mode it returns nil; in it, it returns
// only on failure.
func execHostBuild() error {
	if os.Getenv(hostmode.HelperEnvVar) != "1" {
		return nil
	}
	builds, err := hostBuildFiles(hostBuildFD, os.Getenv(hostmode.HostBuildsEnvVar))
	if err != nil {
		return err
	}
	hostPAM, err := hostmode.HostHasPAM("/")
	if err != nil {
		for _, b := range builds {
			_ = b.Close()
		}
		return err
	}
	loader, b, err := pickHostBuild("/", builds, hostPAM)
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
	err = unix.Exec(loader, []string{"localport", programPath(int(b.Fd())), launcher.HelperMode}, env)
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
