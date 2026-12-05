package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/localport/agent/internal/agentaccount"
)

// The OpenWrt procd services: init scripts in /etc/init.d through
// /etc/rc.common with USE_PROCD. Their output goes to logd (stdout and stderr),
// so no process opens a log file.
const (
	ProcdService         = "localport-device"
	ProcdLauncherService = "localport-session"
	procdInitDir         = "/etc/init.d"
)

// procd manages the device service and the session launcher.
type procd struct {
	initDir string
	// ubus is the absolute path of ubus.
	ubus string
	run  runner
}

func (p procd) Name() string { return ProcdService }

func (p procd) StopCommand() string { return "/etc/init.d/" + ProcdService + " stop" }

func (p procd) script(name string) string { return filepath.Join(p.initDir, name) }

func (p procd) paths() []string {
	return []string{p.script(ProcdLauncherService), p.script(ProcdService)}
}

// Check refuses an init script without the ManagedBy marker.
func (p procd) Check() ([]string, error) { return nil, checkOwned(scriptMarker, p.paths()...) }

func (p procd) Installed() (bool, error) { return owned(p.script(ProcdService), scriptMarker) }

// StatusPathOwned reports whether the launcher's script is ours.
func (p procd) StatusPathOwned() (bool, error) {
	return owned(p.script(ProcdLauncherService), scriptMarker)
}

// procdList is the part of `ubus call service list` this package reads.
type procdList map[string]struct {
	Instances map[string]struct {
		Running bool `json:"running"`
		PID     int  `json:"pid"`
	} `json:"instances"`
}

// MainPID returns the pid of the agent's running instance, 0 without one.
func (p procd) MainPID(ctx context.Context) (int, error) { return p.runningPID(ctx, ProcdService) }

// running reports whether procd has a running instance of name.
func (p procd) running(ctx context.Context, name string) (bool, error) {
	pid, err := p.runningPID(ctx, name)
	return pid != 0, err
}

// runningPID is the pid of a running instance of name, or 0 without one.
func (p procd) runningPID(ctx context.Context, name string) (int, error) {
	out, err := p.run(ctx, p.ubus, "call", "service", "list", `{"name":"`+name+`"}`)
	if err != nil {
		return 0, err
	}
	var list procdList
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return 0, errManager.With(err, "ubus call service list")
	}
	for _, in := range list[name].Instances {
		if in.Running {
			return in.PID, nil
		}
	}
	return 0, nil
}

// Upgrade writes both scripts for exe and restarts the services that had a
// running instance before it: the agent stops, the launcher restarts (which
// ends its sessions, as every launcher restart under procd does), the agent
// starts. Enablement is left as it is.
func (p procd) Upgrade(ctx context.Context, exe string) error {
	if err := checkOwned(scriptMarker, p.paths()...); err != nil {
		return err
	}
	session, err := sessionExecutable(exe)
	if err != nil {
		return err
	}
	scripts, err := procdScripts(exe, session)
	if err != nil {
		return err
	}
	agentRunning, err := p.running(ctx, ProcdService)
	if err != nil {
		return err
	}
	launcherRunning, err := p.running(ctx, ProcdLauncherService)
	if err != nil {
		return err
	}
	for _, name := range []string{ProcdLauncherService, ProcdService} {
		if err := writeOwnedMode(p.script(name), scriptMarker, scripts[name], 0o755); err != nil {
			return err
		}
	}
	var steps [][]string
	if agentRunning {
		steps = append(steps, []string{p.script(ProcdService), "stop"})
	}
	if launcherRunning {
		steps = append(steps, []string{p.script(ProcdLauncherService), "restart"})
	}
	if agentRunning {
		steps = append(steps, []string{p.script(ProcdService), "start"})
	}
	for _, args := range steps {
		if _, err := p.run(ctx, args[0], args[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// Install writes both scripts, enables and starts them. procd restarts an
// instance whose definition changed; the launcher's names its binary as a
// file, so an upgrade restarts it and a same-binary reinstall does not. A
// launcher restart or stop ends its sessions: procd kills the instance cgroup.
func (p procd) Install(ctx context.Context, exe string) error {
	if err := checkOwned(scriptMarker, p.paths()...); err != nil {
		return err
	}
	session, err := sessionExecutable(exe)
	if err != nil {
		return err
	}
	scripts, err := procdScripts(exe, session)
	if err != nil {
		return err
	}
	for _, name := range []string{ProcdLauncherService, ProcdService} {
		if err := writeOwnedMode(p.script(name), scriptMarker, scripts[name], 0o755); err != nil {
			return err
		}
	}
	for _, args := range [][]string{
		{p.script(ProcdLauncherService), "enable"},
		{p.script(ProcdLauncherService), "start"},
		{p.script(ProcdService), "enable"},
		// restart starts a stopped agent and restarts a running one, so a
		// reinstall or an upgrade runs the new script and binary.
		{p.script(ProcdService), "restart"},
	} {
		if _, err := p.run(ctx, args[0], args[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func (p procd) Restart(ctx context.Context) error {
	_, err := p.run(ctx, p.script(ProcdService), "restart")
	return err
}

// Reload runs the script's reload_service, which sends SIGHUP to the agent.
func (p procd) Reload(ctx context.Context) error {
	_, err := p.run(ctx, p.script(ProcdService), "reload")
	return err
}

// Uninstall stops and disables both services and deletes their scripts.
// Whichever script a partial install or removal left is removed too;
// ErrNotInstalled only when neither is there.
func (p procd) Uninstall(ctx context.Context) error {
	if err := checkOwned(scriptMarker, p.paths()...); err != nil {
		return err
	}
	exists, err := anyOwned(scriptMarker, p.paths()...)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotInstalled
	}
	for _, name := range []string{ProcdService, ProcdLauncherService} {
		script := p.script(name)
		exists, err := owned(script, scriptMarker)
		if err != nil {
			return err
		}
		if exists {
			for _, action := range []string{"stop", "disable"} {
				if _, err := p.run(ctx, script, action); err != nil {
					return err
				}
			}
		}
		if err := removeOwned(script, scriptMarker); err != nil && !errors.Is(err, ErrNotInstalled) {
			return err
		}
	}
	return nil
}

// procdScripts returns the init scripts for the agent at exe and the launcher
// at session, by service name. START orders the launcher first.
func procdScripts(exe, session string) (map[string][]byte, error) {
	for _, p := range []string{exe, session} {
		if !systemdSafePath.MatchString(p) {
			return nil, ErrUnsafeExecutable.With(nil, fmt.Sprintf("%q (procd needs an absolute path of letters, digits and ._+@/-)", p))
		}
	}
	return map[string][]byte{
		ProcdService: fmt.Appendf(nil, `#!/bin/sh /etc/rc.common
%[1]s
# localport service uninstall removes this service.
# Configure the devices with localport set; /etc/localport-device/agent.yaml
# holds their settings and /etc/localport-device/identity their private keys.

USE_PROCD=1
START=96
STOP=10

start_service() {
	procd_open_instance
	procd_set_param command %[2]s run --service
	procd_set_param user %[3]s
	procd_set_param group %[3]s
	procd_set_param no_new_privs 1
	# A core dump would hold TLS session keys and session traffic. Each
	# forwarded port and session holds descriptors.
	procd_set_param limits core="0 0" nofile="%[6]d %[6]d"
	procd_set_param respawn 3600 5 0
	procd_set_param term_timeout %[5]d
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}

# localport set changes the config and reloads; the agent applies the
# changed devices only.
reload_service() {
	procd_send_signal %[4]s '*' HUP
}
`, scriptMarker, exe, agentaccount.Linux, ProcdService, stopBudgetSeconds, agentOpenFiles),

		ProcdLauncherService: fmt.Appendf(nil, `#!/bin/sh /etc/rc.common
%[1]s
# localport service uninstall removes this service.
# The launcher binds its socket itself. Sessions are its children, in its
# instance cgroup.

USE_PROCD=1
START=95
STOP=11

start_service() {
	procd_open_instance
	procd_set_param command %[2]s launcher
	procd_set_param file %[2]s
	procd_set_param respawn 3600 1 0
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
`, scriptMarker, session),
	}, nil
}
