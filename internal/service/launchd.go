package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/launcher"
)

// LaunchdLabel is the device service's launchd label.
const LaunchdLabel = "io.localport.device"

// LaunchdLauncherLabel is the session launcher's launchd label.
const LaunchdLauncherLabel = "io.localport.session"

// LaunchdPlistPath is where the daemon's plist is installed; the launcher's
// sits beside it.
const LaunchdPlistPath = "/Library/LaunchDaemons/" + LaunchdLabel + ".plist"

// The service logs. Each process opens and rotates its own (internal/logfile),
// since launchd opens a StandardOutPath once and never reopens it. The agent's
// log is in a directory of its own account, since rotating renames files in the
// directory; the root launcher's is in /var/log.
const (
	launchdAgentLogDir = AgentLogDir
	launchdAgentLog    = launchdAgentLogDir + "/device.log"
	launchdLauncherLog = "/var/log/localport-session.log"
)

// The Sockets keys the launcher checks in with (launch_activate_socket): the
// launcher socket and the status endpoint, as internal/sessionmain names them.
const (
	launchdSocketName       = "Listeners"
	launchdStatusSocketName = "Status"
)

const launchctlPath = "/bin/launchctl"

// bootoutWait bounds the wait for launchd to finish a bootout, polled every
// bootoutPoll: launchctl offers no completion event, and a bootstrap that
// races the bootout fails. It outlasts the agent's ExitTimeOut (StopBudget).
const (
	bootoutWait = StopBudget + 5*time.Second
	bootoutPoll = 200 * time.Millisecond
)

// launchd manages the device service and the session launcher as launchd
// daemons in the system domain: the agent as AgentAccount, the launcher as
// root. plistPath is the agent's; the launcher's sits beside it.
type launchd struct {
	plistPath string
	// logDir is launchdAgentLogDir outside tests.
	logDir string
	// pamDir receives darwinPAMServices; /etc/pam.d outside tests.
	pamDir string
	// sockets are the launcher job's socket paths, which launchd leaves on
	// bootout: launcher.DarwinSocketPath and DarwinStatusSocketPath.
	sockets []string
	// account resolves the agent account's ids (LookupAccount).
	account func() (Account, error)
	// statusGroup resolves the status group's gid (security.StatusGroupID).
	statusGroup func() (int, error)
	run         runner
	// app is the launcher bundle the launcher plist runs.
	app sessionApp
}

// job is one daemon this manager installs.
type job struct {
	label, plist string
}

func (l launchd) Name() string { return LaunchdLabel }

// StopCommand unloads the job; KeepAlive would restart a killed or stopped one.
func (l launchd) StopCommand() string { return "launchctl bootout " + target(LaunchdLabel) }

// RestartCommand kills the running job and starts it again (kickstart -k).
func (l launchd) RestartCommand() string { return "launchctl kickstart -k " + target(LaunchdLabel) }

func (l launchd) jobs() []job {
	dir := filepath.Dir(l.plistPath)
	return []job{
		{LaunchdLauncherLabel, filepath.Join(dir, LaunchdLauncherLabel+".plist")},
		{LaunchdLabel, l.plistPath},
	}
}

func (l launchd) plists() []string {
	var paths []string
	for _, j := range l.jobs() {
		paths = append(paths, j.plist)
	}
	return paths
}

func target(label string) string { return "system/" + label }

// checkOwnedFiles refuses a plist or PAM service file without its marker.
func (l launchd) checkOwnedFiles() error {
	if err := checkOwned(plistMarker, l.plists()...); err != nil {
		return err
	}
	return checkOwned(scriptMarker, pamServicePaths(l.pamDir)...)
}

// Check refuses a plist or PAM service file without the ManagedBy marker, and
// a loaded job whose plist is not ours.
func (l launchd) Check(string) ([]string, error) {
	if err := l.checkOwnedFiles(); err != nil {
		return nil, err
	}
	for _, j := range l.jobs() {
		if exists, _ := owned(j.plist, plistMarker); exists {
			continue
		}
		loaded, err := l.loaded(context.Background(), j.label)
		if err != nil {
			return nil, err
		}
		if loaded {
			return nil, ErrForeignUnit.With(nil, fmt.Sprintf("launchd has %s loaded, but not from %s; unload it with launchctl bootout %s, then run the command again", j.label, j.plist, target(j.label)))
		}
	}
	return nil, nil
}

func (l launchd) Installed() (bool, error) { return owned(l.plistPath, plistMarker) }

// StatusPathOwned reports whether the launcher's plist is ours: launchd
// binds the status socket for that job.
func (l launchd) StatusPathOwned() (bool, error) {
	return owned(l.jobs()[0].plist, plistMarker)
}

// Install installs the launcher bundle at LaunchdAppPath, writes both plists and
// boots each daemon out and in again, the launcher first so the agent's first
// session finds its socket.
func (l launchd) Install(ctx context.Context, exe string) error {
	defs, err := l.render(exe)
	if err != nil {
		return err
	}
	if err := l.write(ctx, exe, defs); err != nil {
		return err
	}
	for _, j := range l.jobs() {
		// A loaded daemon keeps its old definition until it is booted out
		// and bootstrapped again.
		if _, err := l.bootoutIfLoaded(ctx, j.label); err != nil {
			return err
		}
		// enable clears a disabled override, which would make bootstrap fail.
		if _, err := l.run(ctx, launchctlPath, "enable", target(j.label)); err != nil {
			return err
		}
		if _, err := l.run(ctx, launchctlPath, "bootstrap", "system", j.plist); err != nil {
			return err
		}
	}
	return nil
}

// launchdDefinitions are what Install and Upgrade write, rendered and
// checked before anything changes.
type launchdDefinitions struct {
	acct   Account
	plists map[string][]byte
}

// render refuses a plist or PAM service file without its marker, resolves the
// accounts and renders both plists for exe.
func (l launchd) render(exe string) (launchdDefinitions, error) {
	if err := l.checkOwnedFiles(); err != nil {
		return launchdDefinitions{}, err
	}
	acct, err := l.account()
	if err != nil {
		return launchdDefinitions{}, err
	}
	statusGID, err := l.statusGroup()
	if err != nil {
		return launchdDefinitions{}, err
	}
	plists := map[string][]byte{}
	if plists[LaunchdLabel], err = launchdAgentPlist(exe); err != nil {
		return launchdDefinitions{}, err
	}
	if plists[LaunchdLauncherLabel], err = launchdLauncherPlist(l.app.executable(), acct.GID, statusGID); err != nil {
		return launchdDefinitions{}, err
	}
	return launchdDefinitions{acct: acct, plists: plists}, nil
}

// write prepares the log directory, installs the launcher bundle this CLI
// carries and writes both plists. The PAM services the helper runs are the setup
// step's (WritePAMServices), which every caller runs first.
func (l launchd) write(ctx context.Context, exe string, defs launchdDefinitions) error {
	if err := prepareLogDir(l.logDir, defs.acct); err != nil {
		return err
	}
	if err := l.app.install(ctx); err != nil {
		return err
	}
	for _, j := range l.jobs() {
		if err := writeOwned(j.plist, plistMarker, defs.plists[j.label]); err != nil {
			return err
		}
	}
	return nil
}

// Running names the loaded daemons.
func (l launchd) Running(ctx context.Context) ([]string, error) {
	return runningOf(func(label string) (bool, error) { return l.loaded(ctx, label) }, LaunchdLauncherLabel, LaunchdLabel)
}

// Upgrade boots out the daemons in running (agent first), installs the bundle
// and plists for exe, then bootstraps only those daemons again (launcher
// first). Nothing runs while the files change, so no launcher starts a helper
// from a half-replaced bundle. A booted-out agent is bootstrapped again
// whatever the launcher steps and the file swap returned.
func (l launchd) Upgrade(ctx context.Context, exe string, running []string) error {
	defs, err := l.render(exe)
	if err != nil {
		return err
	}
	launcher, agent := l.jobs()[0], l.jobs()[1]
	agentRan := slices.Contains(running, agent.label)
	if agentRan {
		if _, err := l.bootoutIfLoaded(ctx, agent.label); err != nil {
			return err
		}
	}
	swapErr := l.swap(ctx, exe, defs, launcher, slices.Contains(running, launcher.label))
	if agentRan {
		if _, err := l.run(ctx, launchctlPath, "bootstrap", "system", agent.plist); err != nil {
			return errors.Join(err, swapErr)
		}
	}
	return swapErr
}

// swap is Upgrade's step between the agent's bootout and its bootstrap:
// the launcher is booted out when it ran before, the files for exe are
// written, and the launcher is bootstrapped again.
func (l launchd) swap(ctx context.Context, exe string, defs launchdDefinitions, launcher job, ran bool) error {
	if ran {
		if _, err := l.bootoutIfLoaded(ctx, launcher.label); err != nil {
			return err
		}
	}
	if err := l.write(ctx, exe, defs); err != nil {
		return err
	}
	if ran {
		if _, err := l.run(ctx, launchctlPath, "bootstrap", "system", launcher.plist); err != nil {
			return err
		}
	}
	return nil
}

func (l launchd) Restart(ctx context.Context) error {
	_, err := l.run(ctx, launchctlPath, "kickstart", "-k", target(LaunchdLabel))
	return err
}

// Reload sends SIGHUP: the agent re-reads its config.
func (l launchd) Reload(ctx context.Context) error {
	_, err := l.run(ctx, launchctlPath, "kill", "HUP", target(LaunchdLabel))
	return err
}

// Uninstall boots both daemons out and removes their plists, the PAM
// services and the launcher bundle. Whichever of them a partial install or
// removal left is removed too; ErrNotInstalled only when none is there.
// The sockets launchd leaves on bootout are removed only when the launcher's
// plist or loaded job was there; otherwise a foreground run's own launcher
// may be serving the status path.
func (l launchd) Uninstall(ctx context.Context) error {
	if err := l.checkOwnedFiles(); err != nil {
		return err
	}
	installed := l.app.installed()
	launcherJob, err := l.StatusPathOwned()
	if err != nil {
		return err
	}
	for _, j := range l.jobs() {
		exists, err := owned(j.plist, plistMarker)
		if err != nil {
			return err
		}
		installed = installed || exists
	}
	for _, p := range pamServicePaths(l.pamDir) {
		exists, err := owned(p, scriptMarker)
		if err != nil {
			return err
		}
		installed = installed || exists
	}
	if !installed {
		return ErrNotInstalled
	}
	// Every job is booted out and the sockets removed before any plist, so a
	// retry after a later failure still finds the launcher's plist and
	// removes its sockets.
	for _, j := range l.jobs() {
		wasLoaded, err := l.bootoutIfLoaded(ctx, j.label)
		if err != nil {
			return err
		}
		launcherJob = launcherJob || j.label == LaunchdLauncherLabel && wasLoaded
	}
	if launcherJob {
		if err := removeSockets(l.sockets); err != nil {
			return err
		}
	}
	for _, j := range l.jobs() {
		if err := removeOwned(j.plist, plistMarker); err != nil && !errors.Is(err, ErrNotInstalled) {
			return err
		}
	}
	for _, p := range pamServicePaths(l.pamDir) {
		if err := removeOwned(p, scriptMarker); err != nil && !errors.Is(err, ErrNotInstalled) {
			return err
		}
	}
	return l.app.uninstall(ctx)
}

// removeSockets removes each path that is a socket, as launchd leaves the
// ones it bound for a job it boots out. Anything else at a path (a file, a
// link) is not one launchd made and stays.
func removeSockets(paths []string) error {
	for _, p := range paths {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return errDefinition.With(err, "inspect "+p)
		}
		if fi.Mode().Type() != fs.ModeSocket {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errDefinition.With(err, "remove "+p)
		}
	}
	return nil
}

// MainPID returns the agent's pid from launchctl print, 0 when launchd does
// not know the job or it is not running.
func (l launchd) MainPID(ctx context.Context) (int, error) {
	out, err := l.run(ctx, launchctlPath, "print", target(LaunchdLabel))
	switch {
	case launchdNotFound(err):
		return 0, nil
	case err != nil:
		return 0, err
	}
	pid, state := 0, ""
	for line := range strings.SplitSeq(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			continue
		}
		switch {
		case key == "state" && state == "":
			state = value
		case key == "pid" && pid == 0:
			if pid, err = strconv.Atoi(value); err != nil {
				return 0, errManager.With(err, fmt.Sprintf("launchctl print %s: pid %q", target(LaunchdLabel), value))
			}
		}
	}
	if state != "running" {
		return 0, nil
	}
	return pid, nil
}

// loaded reports whether launchd knows label.
func (l launchd) loaded(ctx context.Context, label string) (bool, error) {
	_, err := l.run(ctx, launchctlPath, "print", target(label))
	switch {
	case err == nil:
		return true, nil
	case launchdNotFound(err):
		return false, nil
	default:
		return false, err
	}
}

// launchctlNotFound is launchctl print's exit status for a label launchd
// does not know (113, in the gui/ and system/ domains).
const launchctlNotFound = 113

func launchdNotFound(err error) bool {
	var cmdErr *CommandError
	return errors.As(err, &cmdErr) && cmdErr.ExitCode == launchctlNotFound
}

// bootoutIfLoaded boots out a loaded label and waits up to bootoutWait for
// launchd to unload it. wasLoaded reports whether it was loaded.
func (l launchd) bootoutIfLoaded(ctx context.Context, label string) (wasLoaded bool, err error) {
	loaded, err := l.loaded(ctx, label)
	if err != nil || !loaded {
		return false, err
	}
	if _, err := l.run(ctx, launchctlPath, "bootout", target(label)); err != nil {
		return true, err
	}
	ctx, cancel := context.WithTimeout(ctx, bootoutWait)
	defer cancel()
	for {
		loaded, err := l.loaded(ctx, label)
		if err != nil {
			return true, errManager.With(err, "wait for launchd to unload "+label)
		}
		if !loaded {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return true, errManager.With(ctx.Err(), "wait for launchd to unload "+label)
		case <-time.After(bootoutPoll):
		}
	}
}

// prepareLogDir creates the agent's log directory, or takes over an existing
// one, as a directory (never a symlink) of acct with mode 0750. Its parent,
// /var/log, is writable by root only, so nothing swaps it between the check
// and the chown.
func prepareLogDir(dir string, acct Account) error {
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
		return errDefinition.With(err, "prepare "+dir)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return errDefinition.With(err, "prepare "+dir)
	}
	if !fi.IsDir() {
		return errDefinition.With(nil, dir+" is not a directory")
	}
	if err := os.Lchown(dir, acct.UID, acct.GID); err != nil {
		return errDefinition.With(err, "prepare "+dir)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		return errDefinition.With(err, "prepare "+dir)
	}
	return nil
}

// xmlPath escapes p for a plist <string>, refusing a relative path or control character.
func xmlPath(p string) (string, error) {
	if !filepath.IsAbs(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return "", ErrUnsafeExecutable.With(nil, fmt.Sprintf("%q", p))
	}
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(p)); err != nil {
		return "", err
	}
	return b.String(), nil
}

const plistHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
`

// launchdAgentPlist is the agent's daemon definition: exe as the macOS agent
// account and group, its own rotated log.
func launchdAgentPlist(exe string) ([]byte, error) {
	program, err := xmlPath(exe)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, plistHeader+`%s
<!-- localport service uninstall removes this service.
     Configure the devices with localport set. /Library/Application Support/localport-device
     holds their settings and, under identity/, their private keys. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>run</string>
    <string>--service</string>
    <string>--log-file</string>
    <string>%s</string>
  </array>
  <key>UserName</key>
  <string>%s</string>
  <key>GroupName</key>
  <string>%s</string>
  <key>Umask</key>
  <integer>63</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ExitTimeOut</key>
  <integer>%d</integer>
  <!-- A core dump would hold TLS session keys and session traffic. -->
  <key>SoftResourceLimits</key>
  <dict>
    <key>Core</key>
    <integer>0</integer>
  </dict>
  <key>HardResourceLimits</key>
  <dict>
    <key>Core</key>
    <integer>0</integer>
  </dict>
</dict>
</plist>
`, plistMarker, LaunchdLabel, program, launchdAgentLog, agentaccount.MacOS, agentaccount.MacOS, stopBudgetSeconds), nil
}

// launchdLauncherPlist is the launcher's daemon definition: root, with the
// launcher socket launchd binds root:agentGID 0660 and the status endpoint
// root:statusGID 0660 (SockPathMode is decimal).
func launchdLauncherPlist(session string, agentGID, statusGID int) ([]byte, error) {
	program, err := xmlPath(session)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, plistHeader+`%s
<!-- localport service uninstall removes this service. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>%s</string>
    <string>--log-file</string>
    <string>%s</string>
  </array>
  <key>Sockets</key>
  <dict>
    <key>%s</key>
    <dict>
      <key>SockPathName</key>
      <string>%s</string>
      <key>SockPathOwner</key>
      <integer>0</integer>
      <key>SockPathGroup</key>
      <integer>%d</integer>
      <key>SockPathMode</key>
      <integer>432</integer>
    </dict>
    <key>%s</key>
    <dict>
      <key>SockPathName</key>
      <string>%s</string>
      <key>SockPathOwner</key>
      <integer>0</integer>
      <key>SockPathGroup</key>
      <integer>%d</integer>
      <key>SockPathMode</key>
      <integer>432</integer>
    </dict>
  </dict>
  <!-- Sessions are the launcher's children; they keep running when it stops. -->
  <key>AbandonProcessGroup</key>
  <true/>
</dict>
</plist>
`, plistMarker, LaunchdLauncherLabel, program, launcher.LauncherMode, launchdLauncherLog, launchdSocketName, launcher.DarwinSocketPath, agentGID,
		launchdStatusSocketName, launcher.DarwinStatusSocketPath, statusGID), nil
}
