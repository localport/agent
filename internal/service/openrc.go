package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/localport/agent/internal/agentaccount"
)

// The OpenRC services: the agent and the session launcher, init scripts in
// /etc/init.d run by supervise-daemon.
const (
	OpenRCService         = "localport-device"
	OpenRCLauncherService = "localport-session"
	openrcInitDir         = "/etc/init.d"
	openrcRunlevelDir     = "/etc/runlevels"
)

// openrcNotRunning are the exit statuses of `rc-service <name> status` for a
// service that is not started: stopped 3, stopping 4, starting 8, inactive
// 16, crashed 32 (openrc-run.sh _status). Exit 1 is rc-service's own failure.
var openrcNotRunning = []int{3, 4, 8, 16, 32}

// The OpenRC logs: supervise-daemon opens an output_log once, so each
// process opens and rotates its own (--log-file), as under launchd.
const (
	openrcAgentLogDir = AgentLogDir
	openrcAgentLog    = openrcAgentLogDir + "/device.log"
	openrcLauncherLog = "/var/log/localport-session.log"
)

// openrc manages the device service and the session launcher as OpenRC
// services in the default runlevel.
type openrc struct {
	initDir string
	// runlevelDir holds one directory per runlevel, with a link per service.
	runlevelDir         string
	rcService, rcUpdate string
	logDir              string
	account             func() (Account, error)
	run                 runner
}

func (o openrc) Name() string { return OpenRCService }

func (o openrc) StopCommand() string { return "rc-service " + OpenRCService + " stop" }

func (o openrc) RestartCommand() string { return "rc-service " + OpenRCService + " restart" }

func (o openrc) script(name string) string { return filepath.Join(o.initDir, name) }

func (o openrc) paths() []string {
	return []string{o.script(OpenRCLauncherService), o.script(OpenRCService)}
}

// Check refuses an init script without the ManagedBy marker. The script is
// the whole service definition, so nothing else needs checking.
func (o openrc) Check() ([]string, error) { return nil, checkOwned(scriptMarker, o.paths()...) }

func (o openrc) Installed() (bool, error) { return owned(o.script(OpenRCService), scriptMarker) }

// StatusPathOwned reports whether the launcher's script is ours.
func (o openrc) StatusPathOwned() (bool, error) {
	return owned(o.script(OpenRCLauncherService), scriptMarker)
}

// MainPID returns the agent pid supervise-daemon records, 0 when not started.
func (o openrc) MainPID(ctx context.Context) (int, error) {
	if _, err := o.run(ctx, o.rcService, OpenRCService, "status"); err != nil {
		var cmdErr *CommandError
		if errors.As(err, &cmdErr) && slices.Contains(openrcNotRunning, cmdErr.ExitCode) {
			return 0, nil
		}
		return 0, err
	}
	out, err := o.run(ctx, o.rcService, OpenRCService, "mainpid")
	if err != nil {
		return 0, err
	}
	value := strings.TrimSpace(out)
	if value == "" {
		return 0, nil
	}
	pid, err := strconv.Atoi(value)
	if err != nil {
		return 0, errManager.With(err, fmt.Sprintf("%s %s mainpid: %q", o.rcService, OpenRCService, value))
	}
	return pid, nil
}

// Install writes both scripts, adds them to the default runlevel and restarts
// both, so an upgraded binary takes effect. supervise-daemon signals only its
// child, so open sessions keep running.
func (o openrc) Install(ctx context.Context, exe string) error {
	if err := checkOwned(scriptMarker, o.paths()...); err != nil {
		return err
	}
	session, err := sessionExecutable(exe)
	if err != nil {
		return err
	}
	scripts, err := openrcScripts(exe, session)
	if err != nil {
		return err
	}
	acct, err := o.account()
	if err != nil {
		return err
	}
	if err := prepareLogDir(o.logDir, acct); err != nil {
		return err
	}
	for _, name := range []string{OpenRCLauncherService, OpenRCService} {
		if err := writeOwnedMode(o.script(name), scriptMarker, scripts[name], 0o755); err != nil {
			return err
		}
	}
	for _, args := range [][]string{
		{o.rcUpdate, "add", OpenRCLauncherService, "default"},
		{o.rcUpdate, "add", OpenRCService, "default"},
		// restart starts a stopped service and restarts a running one.
		{o.rcService, OpenRCLauncherService, "restart"},
		{o.rcService, OpenRCService, "restart"},
	} {
		if _, err := o.run(ctx, args[0], args[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// Upgrade writes both scripts for exe and restarts the services that were
// started before it: the agent stops, the launcher restarts, the agent starts.
// The runlevels are left as they are.
func (o openrc) Upgrade(ctx context.Context, exe string) error {
	if err := checkOwned(scriptMarker, o.paths()...); err != nil {
		return err
	}
	session, err := sessionExecutable(exe)
	if err != nil {
		return err
	}
	scripts, err := openrcScripts(exe, session)
	if err != nil {
		return err
	}
	acct, err := o.account()
	if err != nil {
		return err
	}
	agentRunning, err := o.started(ctx, OpenRCService)
	if err != nil {
		return err
	}
	launcherRunning, err := o.started(ctx, OpenRCLauncherService)
	if err != nil {
		return err
	}
	if err := prepareLogDir(o.logDir, acct); err != nil {
		return err
	}
	for _, name := range []string{OpenRCLauncherService, OpenRCService} {
		if err := writeOwnedMode(o.script(name), scriptMarker, scripts[name], 0o755); err != nil {
			return err
		}
	}
	return restartAround(agentRunning, launcherRunning, func(name, verb string) error {
		_, err := o.run(ctx, o.rcService, name, verb)
		return err
	}, OpenRCService, OpenRCLauncherService)
}

// restartAround runs Manager.Upgrade's restart order through step: a running
// agent stops, a running launcher restarts, and the agent starts again
// whatever the launcher restart returned; the error joins both failures. A
// failed agent stop returns before anything else runs.
func restartAround(agentRunning, launcherRunning bool, step func(name, verb string) error, agent, launcher string) error {
	if agentRunning {
		if err := step(agent, "stop"); err != nil {
			return err
		}
	}
	var launcherErr error
	if launcherRunning {
		launcherErr = step(launcher, "restart")
	}
	if agentRunning {
		if err := step(agent, "start"); err != nil {
			return errors.Join(err, launcherErr)
		}
	}
	return launcherErr
}

// started reports whether name is started, counting a crashed service that
// supervise-daemon respawns. A failed status outside openrcNotRunning is an error.
func (o openrc) started(ctx context.Context, name string) (bool, error) {
	_, err := o.run(ctx, o.rcService, name, "status")
	var cmdErr *CommandError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &cmdErr) && slices.Contains(openrcNotRunning, cmdErr.ExitCode):
		return false, nil
	default:
		return false, err
	}
}

func (o openrc) Restart(ctx context.Context) error {
	_, err := o.run(ctx, o.rcService, OpenRCService, "restart")
	return err
}

// Reload runs the script's reload, which sends SIGHUP to the agent.
func (o openrc) Reload(ctx context.Context) error {
	_, err := o.run(ctx, o.rcService, OpenRCService, "reload")
	return err
}

// Uninstall stops both services, removes them from every runlevel and
// deletes their scripts. Whichever script a partial install or removal left
// is removed too; ErrNotInstalled only when neither is there.
func (o openrc) Uninstall(ctx context.Context) error {
	if err := checkOwned(scriptMarker, o.paths()...); err != nil {
		return err
	}
	exists, err := anyOwned(scriptMarker, o.paths()...)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotInstalled
	}
	for _, name := range []string{OpenRCService, OpenRCLauncherService} {
		exists, err := owned(o.script(name), scriptMarker)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := o.run(ctx, o.rcService, name, "stop"); err != nil {
			return err
		}
		runlevels, err := o.runlevelsOf(name)
		if err != nil {
			return err
		}
		for _, runlevel := range runlevels {
			if _, err := o.run(ctx, o.rcUpdate, "del", name, runlevel); err != nil {
				return err
			}
		}
		if err := removeOwned(o.script(name), scriptMarker); err != nil && !errors.Is(err, ErrNotInstalled) {
			return err
		}
	}
	return nil
}

// runlevelsOf lists the runlevels that link name. rc-update del exits 1
// alike for "not in that runlevel" and for a real failure, so Uninstall
// deletes only where a link exists and treats every failure as an error.
func (o openrc) runlevelsOf(name string) ([]string, error) {
	levels, err := os.ReadDir(o.runlevelDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errManager.With(err, "read "+o.runlevelDir)
	}
	var in []string
	for _, level := range levels {
		switch _, err := os.Lstat(filepath.Join(o.runlevelDir, level.Name(), name)); {
		case err == nil:
			in = append(in, level.Name())
		case !errors.Is(err, os.ErrNotExist):
			return nil, errManager.With(err, "inspect runlevel "+level.Name())
		}
	}
	return in, nil
}

// openrcScripts returns the init scripts for the agent at exe and the launcher
// at session, by service name. The paths go into the scripts unescaped, so
// they must match systemdSafePath.
func openrcScripts(exe, session string) (map[string][]byte, error) {
	for _, p := range []string{exe, session} {
		if !systemdSafePath.MatchString(p) {
			return nil, ErrUnsafeExecutable.With(nil, fmt.Sprintf("%q (OpenRC needs an absolute path of letters, digits and ._+@/-)", p))
		}
	}
	return map[string][]byte{
		OpenRCService: fmt.Appendf(nil, `#!/sbin/openrc-run
%[1]s
# localport service uninstall removes this service.
# Configure the devices with localport set; /etc/localport-device/agent.yaml
# holds their settings and /etc/localport-device/identity their private keys,
# so keep that directory out of backups and configuration management.

description="Localport fleet device agent"
supervisor=supervise-daemon
command="%[2]s"
command_args="run --service --log-file %[3]s"
command_user="%[4]s:%[4]s"
umask=077
no_new_privs=yes
# A core dump would hold TLS session keys and session traffic. Each forwarded
# port and session holds descriptors.
rc_ulimit="-c 0 -n %[7]d"
respawn_delay=5
respawn_max=0
# SIGTERM, then SIGKILL once the agent had its stop budget to end sessions.
retry="TERM/%[6]d/KILL/5"
extra_started_commands="reload mainpid"

depend() {
	need net %[5]s
	after %[5]s
}

# localport set changes the config and reloads; the agent applies the
# changed devices only.
reload() {
	ebegin "Reloading ${RC_SVCNAME}"
	supervise-daemon "${RC_SVCNAME}" --signal HUP
	eend $?
}

mainpid() {
	service_get_value child_pid
}
`, scriptMarker, exe, openrcAgentLog, agentaccount.Linux, OpenRCLauncherService, stopBudgetSeconds, agentOpenFiles),

		OpenRCLauncherService: fmt.Appendf(nil, `#!/sbin/openrc-run
%[1]s
# localport service uninstall removes this service.

description="Localport session launcher"
supervisor=supervise-daemon
command="%[2]s"
command_args="launcher --log-file %[3]s"
respawn_delay=1
respawn_max=0
# Sessions are children of the launcher. supervise-daemon stops only its
# child, so a stop or restart leaves them running, each with its own channel
# to the agent. The launcher binds its socket itself.
`, scriptMarker, session, openrcLauncherLog),
	}, nil
}
