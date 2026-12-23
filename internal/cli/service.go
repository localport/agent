package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// runService runs service install, upgrade and uninstall. It survives a
// terminal hangup, since restarting the service can close its terminal, and as
// root logs the outcome to the system log.
func runService(version string, args []string) (err error) {
	ignoreHangup()
	if len(args) == 0 || !slices.Contains([]string{"install", "upgrade", "uninstall"}, args[0]) {
		usageService()
		return errcode.InvalidArgf("unknown service command; use install, upgrade or uninstall")
	}
	sub := args[0]
	var who invoker
	defer func() {
		if who.privileged {
			logOutcome(append([]string{"service"}, args...), err, true)
		}
	}()
	fs := flag.NewFlagSet("service "+sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var purge *bool
	if sub == "uninstall" {
		purge = fs.Bool("purge", false, "also delete the machine-wide local config, the device credentials and the agent state, recordings included")
	}
	fs.Usage = usageService
	if err := fs.Parse(args[1:]); err != nil {
		return errcode.UsageError(err)
	}
	if fs.NArg() > 0 {
		usageService()
		return errExtraArgument.With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(fs.Arg(0))))
	}
	who = currentInvoker(false)
	if !who.privileged {
		if isElevatedChild() {
			return errcode.WithRemedy(config.ErrSystemNotRoot.With(nil, "service "+sub), "run it "+elevatedCommand("service "+sub))
		}
		return elevateCommand(append([]string{"service"}, args...), "", "managing the device service",
			"run it "+elevatedCommand("service "+sub))
	}
	switch sub {
	case "install":
		return installService(who, version)
	case "upgrade":
		return upgradeService(who, version, false)
	}
	return uninstallService(who, *purge)
}

// upgradeService makes the device service run this binary, whose release is
// version, and asks a root foreground run of the installed file to restart on
// it. inPlace is set by the package hooks: the package has already replaced the
// installed binary. Without a service it succeeds, so a package upgrade works
// before any device is enrolled; it then upgrades an installed copy and brings
// back a missing service that up or install asked for. It skips the run.lock
// check of an install, which a restarting service would fail.
func upgradeService(who invoker, version string, inPlace bool) error {
	exe, err := upgradeDeviceService(who, version, inPlace)
	if err != nil || exe == "" {
		return err
	}
	return upgradeForegroundRun(exe)
}

// requestUpgrade is launcher.RequestUpgrade; tests replace it.
var requestUpgrade = launcher.RequestUpgrade

// upgradeForegroundRun asks the root foreground run, if any, to re-execute exe;
// the run restarts only when it runs from that file. No run, a starting run or
// a run of another copy is not an error.
func upgradeForegroundRun(exe string) error {
	err := askStartingRun(context.Background(), func(ctx context.Context) error { return requestUpgrade(ctx, exe) }, nil)
	switch {
	case err == nil:
		fmt.Fprintf(os.Stderr, "  asked the foreground run to restart on the upgraded binary\n")
	case errors.Is(err, launcher.ErrNoForegroundRun):
	case errors.Is(err, errStartingRunCheck):
		fmt.Fprintf(os.Stderr, "  a foreground run starting now runs the release it started from until it is restarted\n  warning: %s\n", userText(startingRunUnknown(err, "")))
	case errors.Is(err, launcher.ErrRunStarting):
		fmt.Fprintf(os.Stderr, "  the foreground run is starting; it runs the release it started from until it is restarted\n")
	case errors.Is(err, launcher.ErrOtherBinary):
		fmt.Fprintf(os.Stderr, "  the foreground run runs another copy; not restarted\n")
	case errors.Is(err, launcher.ErrControlUntrusted):
		return errcode.WithRemedy(errcode.New(errcode.ControlEndpointFailed).With(err, "ask the foreground run to restart"), untrustedControlRemedy)
	default:
		return errcode.WithRemedy(errcode.New(errcode.ControlEndpointFailed).With(err, "ask the foreground run to restart"),
			"stop the foreground run and start it again")
	}
	return nil
}

// upgradeDeviceService is upgradeService for the device service. It returns the
// binary a foreground run should restart on: the one the services run, the
// recorded copy it replaced with no service, or else the running one; "" when
// a package's binary, which this command did not change, serves.
func upgradeDeviceService(who invoker, version string, inPlace bool) (exe string, err error) {
	ctx := context.Background()
	self, err := runningExecutable()
	if err != nil {
		return "", err
	}
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		fmt.Fprintf(os.Stderr, "  %s; nothing to upgrade\n", userText(err))
		return self, nil
	}
	if err != nil {
		return "", err
	}
	unlock, err := lockServiceDefinitions(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	if inPlace {
		// Before the launcher unit, which names the policy's domain, restarts;
		// a package upgrade with no service installed updates it too.
		if err := installSELinuxPolicy(ctx); err != nil {
			return "", upgradeFailed(err)
		}
	}
	installed, err := m.Installed()
	if err != nil {
		return "", err
	}
	if !installed {
		// A package hook never creates a service; an install whose service up
		// or service install asked for is ours to bring back.
		intended := false
		if !inPlace {
			// Read under the lock: an uninstall may have run before it was taken.
			if intended, err = serviceIntended(); err != nil {
				return "", err
			}
		}
		if !intended && !inPlace && installedVersion() != "" {
			// A copy up placed before a refusal: upgrade it and its record
			// alone, with no service and no intent.
			p, err := placeCopyAlone(ctx, version, m)
			if err != nil {
				return "", failedWithRemedy(err, "service upgrade")
			}
			return p.Exe, nil
		}
		if !intended {
			fmt.Fprintf(os.Stderr, "  no device service is installed; nothing to upgrade\n")
			return self, nil
		}
		file, err := who.localConfigFile()
		if err != nil {
			return "", err
		}
		p, err := convergeRecordedInstall(ctx, file, version, m)
		return p.Exe, err
	}
	file, err := who.localConfigFile()
	if err != nil {
		return "", err
	}
	if needsSystemLayout(file) {
		if err := prepareSystemLayout(ctx, file, true); err != nil {
			return "", err
		}
	}
	if !inPlace {
		p, err := placeServiceBinary(ctx, version, m, true)
		if err != nil {
			return "", upgradeFailed(err)
		}
		switch {
		case p.Running:
			// Used where it is: restarted below.
		case p.Package:
			if !printPackageNewer(p, version) {
				fmt.Fprintf(os.Stderr, "  %s runs %s, release %s; nothing to upgrade\n", m.Name(), p.Exe, p.Version)
			}
			return "", nil
		case p.Replaced:
			fmt.Fprintf(os.Stderr, "  upgraded %s to release %s (%s)\n", m.Name(), p.Version, p.Exe)
			return p.Exe, nil
		default:
			fmt.Fprintf(os.Stderr, "  %s already runs release %s (%s)\n", m.Name(), p.Version, p.Exe)
			return p.Exe, nil
		}
	}
	svc, err := checkService(m, self, true)
	if inPlace && errors.Is(err, service.ErrOtherInstall) {
		// The package is upgraded; the service is not the package's.
		fmt.Fprintf(os.Stderr, "  %s\n", userText(err))
		return self, nil
	}
	if err != nil {
		return "", err
	}
	running, err := m.Running(ctx)
	if err != nil {
		return "", err
	}
	if err := m.Upgrade(ctx, svc.exe, running); err != nil {
		return "", upgradeFailed(err)
	}
	fmt.Fprintf(os.Stderr, "  upgraded %s to %s\n", m.Name(), svc.exe)
	return svc.exe, nil
}

// printPackageNewer says how to upgrade the package's binary p when the running
// one, of release version, is newer.
func printPackageNewer(p selfinstall.Placement, version string) bool {
	if selfinstall.CompareVersions(version, p.Version) <= 0 {
		return false
	}
	fmt.Fprintf(os.Stderr, "  the device service runs %s, release %s, from a system package; this copy is %s: upgrade the localport package with %s\n", p.Exe, p.Version, version, packageManager())
	return true
}

// packageManager names the host's package manager for a message.
func packageManager() string {
	for _, tool := range []string{"apt", "dnf", "yum", "zypper", "apk", "opkg"} {
		if _, err := exec.LookPath(tool); err == nil {
			return tool
		}
	}
	return "the system's package manager"
}

// warnNewerCopy tells the user that this copy, of release version, is newer
// than the installed one the device service runs. It stays silent for commands
// installing the running copy, for those no user typed (ssh runs ssh-proxy
// and ssh-cert) and in an elevated child, since its parent warned.
func (a *App) warnNewerCopy(args []string) {
	if isElevatedChild() || len(args) > 0 && (strings.HasPrefix(args[0], "__") || args[0] == "service" || args[0] == "ssh-proxy" || args[0] == "ssh-cert" || (args[0] == "up" && privilegedProcess()) || slices.Contains(args, "--service")) {
		return
	}
	installed := installedVersion()
	if installed == "" || selfinstall.CompareVersions(a.version, installed) <= 0 {
		return
	}
	exe, err := runningExecutable()
	if err != nil {
		return
	}
	command := shellWord(exe) + " service upgrade"
	if runtime.GOOS == "windows" {
		command = fmt.Sprintf("& \"%s\" service upgrade", exe)
	}
	fmt.Fprintf(a.stderr, "  this localport is %s and the device service runs %s; to upgrade the service: %s\n", a.version, installed, command)
}

// shellWord is s as one word of a POSIX shell command.
func shellWord(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool {
		return r < utf8.RuneSelf && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("/._-+@", r)
	}) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// upgradeFailed adds the service install remedy and keeps the exit status of
// the failed service manager command, when there is one.
func upgradeFailed(err error) error { return failedWithRemedy(err, "service install") }

// failedWithRemedy is err with the remedy to run command once its cause is
// fixed, exiting with the service manager's status when it has one.
func failedWithRemedy(err error, command string) error {
	err = errcode.WithRemedy(err, "fix the cause, then run "+elevatedCommand(command))
	var cmdErr *service.CommandError
	if errors.As(err, &cmdErr) && cmdErr.ExitCode > 0 {
		return &service.ExitError{Code: cmdErr.ExitCode, Err: err}
	}
	return err
}

// installService installs or rewrites the device service for the devices in
// the local config and starts it. It needs no token, so it recovers an install
// that failed after up enrolled.
func installService(who invoker, version string) error {
	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	local, err := loadLocalOrEmpty(file)
	if err != nil {
		return err
	}
	if len(local.Devices) == 0 {
		return errNoDevice.With(nil, fmt.Sprintf("%s lists no device; enrol one %s", file.Path, elevatedCommand("up <join-token>")))
	}
	_, err = installServiceLocked(file, version)
	return err
}

// installServiceLocked places the binary and installs and starts the device
// service for the devices in file. The caller holds the service-definition
// lock and passes a file with devices.
func installServiceLocked(file config.LocalConfigFile, version string) (*deviceService, error) {
	if needsSystemLayout(file) {
		// prepareService's run.lock check needs the agent group (on Windows
		// the system DACL).
		if err := prepareSystemLayout(context.Background(), file, true); err != nil {
			return nil, err
		}
	}
	svc, err := prepareService(file, version)
	if err != nil {
		return nil, err
	}
	if err := svc.installLocked(); err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "  installed and started %s for the devices in %s\n", svc.manager.Name(), file.Path)
	return svc, nil
}

// convergeRecordedInstall upgrades an install whose service was asked for
// (serviceIntended) but is missing, as after a failed service install. With
// devices in file it installs and starts the service; without any it installs
// only the binary. The caller holds the service-definition lock.
func convergeRecordedInstall(ctx context.Context, file config.LocalConfigFile, version string, m service.Manager) (selfinstall.Placement, error) {
	local, err := loadLocalOrEmpty(file)
	if err != nil {
		return selfinstall.Placement{}, err
	}
	if len(local.Devices) > 0 {
		svc, err := installServiceLocked(file, version)
		if err != nil {
			return selfinstall.Placement{}, err
		}
		return svc.placed, nil
	}
	p, err := placeCopyAlone(ctx, version, m)
	if err != nil {
		// Without a device, service install refuses: the copy is what failed.
		return p, failedWithRemedy(err, "service upgrade")
	}
	fmt.Fprintf(os.Stderr, "  %s lists no device; %s installs the device service\n", file.Path, elevatedCommand("up <join-token>"))
	return p, nil
}

// errNoDevice refuses to install a service with nothing to run.
var errNoDevice = errcode.New(errcode.NoDevice)

// purgeRunLockWait bounds how long uninstall --purge waits for the stopped
// service to release run.lock.
const purgeRunLockWait = 30 * time.Second

// keptOverrides lists the administrator's files that uninstall leaves under
// the service's names (systemd `edit --full` copies and drop-ins), nil for a
// manager that has none.
func keptOverrides(m service.Manager) ([]string, error) {
	k, ok := m.(interface{ KeptOverrides() ([]string, error) })
	if !ok {
		return nil, nil
	}
	return k.KeptOverrides()
}

func uninstallService(who invoker, purge bool) error {
	m, err := newServiceManager()
	if err != nil && !errors.Is(err, service.ErrUnsupported) {
		return err
	}
	// Setup steps write their records under this lock, so --purge removes
	// them in the same critical section as the definitions.
	unlock, lockErr := lockServiceDefinitions(context.Background())
	if lockErr != nil {
		return lockErr
	}
	defer unlock()
	runLockWait := time.Duration(0)
	switch {
	case errors.Is(err, service.ErrUnsupported):
		fmt.Fprintf(os.Stderr, "  %s\n", userText(err))
	default:
		kept, err := keptOverrides(m)
		if err != nil {
			return err
		}
		err = removeDeviceService(context.Background(), m)
		if err != nil && !errors.Is(err, service.ErrNotInstalled) {
			return err
		}
		if purge && errors.Is(err, service.ErrOtherInstall) {
			return err // the devices are that install's
		}
		if !errors.Is(err, service.ErrOtherInstall) { // that install's service runs in the policy's domains
			if err := removeSELinuxPolicy(context.Background()); err != nil {
				return err
			}
		}
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "  %s\n", userText(err))
		case len(kept) > 0:
			fmt.Fprintf(os.Stderr, "  stopped and disabled %s\n", m.Name())
			runLockWait = purgeRunLockWait
		default:
			fmt.Fprintf(os.Stderr, "  stopped and uninstalled %s\n", m.Name())
			runLockWait = purgeRunLockWait
		}
		if len(kept) > 0 {
			fmt.Fprintf(os.Stderr, "  systemd still loads these administrator files, which stay:\n")
			for _, path := range kept {
				fmt.Fprintf(os.Stderr, "    %s\n", path)
			}
			fmt.Fprintf(os.Stderr, "  delete them and run systemctl daemon-reload to remove the service completely\n")
		}
	}
	if !purge {
		return nil
	}
	return purgeSystemDevices(who, m, runLockWait)
}

// purgeSystemDevices deletes the machine-wide local config, the system store's
// device credentials and the agent state; machine and sign-in credentials
// stay. On Windows it also deletes the services' crash directories. It refuses
// while the device service is installed (m is nil without a supported service
// manager) and while run.lock is still held after runLockWait.
//
// The caller holds the service-definition lock, so no setup step writes the
// records it removes. It takes run.lock, so no run serves, then the config
// lock, so no set or up writes. Both lock files and the directory stay, so a
// concurrent command never locks an unlinked file.
func purgeSystemDevices(who invoker, m service.Manager, runLockWait time.Duration) (retErr error) {
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	home, err := who.deviceHome()
	if err != nil {
		return err
	}
	const stillValid = "  the device certificates stay valid until the devices are removed in the dashboard"
	dir := filepath.Dir(file.Path)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "  nothing to delete: %s does not exist\n%s\n", dir, stillValid)
		return nil
	} else if err != nil {
		return errStoreNotPurged.With(err, "inspect "+dir)
	}
	if m != nil {
		// A launcher definition left by a failed uninstall counts; the
		// remedy's uninstall removes it.
		installed, err := m.Installed()
		if err != nil {
			return err
		}
		if !installed {
			if installed, err = m.StatusPathOwned(); err != nil {
				return err
			}
		}
		if installed {
			return errServiceInstalled.With(nil, m.Name()+"; remove it and the devices together "+elevatedCommand("service uninstall --purge"))
		}
	}
	releaseRun, err := config.LockRun(file, runLockWait)
	if errors.Is(err, config.ErrRunLocked) {
		return errcode.WithRemedy(err, "stop the localport run or up --foreground serving the devices, then run the command again")
	}
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, releaseRun()) }()
	unlock, err := config.LockLocal(file)
	if err != nil {
		return err
	}
	defer unlock()
	if err := os.Remove(file.Path); err == nil {
		fmt.Fprintf(os.Stderr, "  deleted %s\n", file.Path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return errStoreNotPurged.With(err, "remove "+file.Path)
	}
	if err := purgeStore(home); err != nil {
		return errStoreNotPurged.With(err, "")
	}
	if needsSystemLayout(file) {
		if err := removeSetupRecords(file); err != nil {
			return err
		}
		if err := removeAgentDirs(file, service.AgentLogDir); err != nil {
			return err
		}
	}
	if root := service.CrashRoot(); root != "" && file.System {
		if err := os.RemoveAll(root); err != nil {
			return errStoreNotPurged.With(err, "remove "+root)
		}
		fmt.Fprintf(os.Stderr, "  deleted %s\n", root)
	}
	fmt.Fprintf(os.Stderr, "  %s, %s and %s remain\n%s\n", file.LockPath(), file.RunLockPath(), dir, stillValid)
	return nil
}

func usageService() { fmt.Fprint(os.Stderr, serviceUsage) }

const serviceUsage = `Usage: localport service install
       localport service upgrade
       localport service uninstall [--purge]

  Each needs root (an Administrator on Windows). Run without it, each asks
  for it once through sudo, doas, run0 or su, or UAC on Windows.

  The device service runs a localport that only root (Administrators) can
  change: the package's /usr/bin/localport, or a copy of this binary that up
  and install make in
    Linux    /usr/local/bin, or /opt/bin
    macOS    /usr/local/bin, or /Library/Application Support/Localport/bin
    Windows  %ProgramFiles%\Localport
  The second directory is used when the first is read-only or not root-only.
  A root-only localport already in one of them is upgraded there.

  install makes that copy, then installs and starts the device service for the
  devices in the machine-wide local config: systemd localport-device.service,
  OpenRC or OpenWrt procd /etc/init.d/localport-device, launchd
  io.localport.device, or the Windows service localport-device. It needs no
  join token. It is refused when the config lists no device, when the
  installed copy is newer, when another localport install owns the service,
  while a manual localport run serves the devices, and on macOS when this
  build has no Localport.app signed by Localport.

  upgrade, run from a newer localport, replaces the installed copy and
  restarts the services that were running. When they do not stay up it puts
  the previous release back. With no service installed it upgrades the copy, if
  there is one, and exits 0. A missing service set up by up or install comes
  back when the config lists devices, but not after uninstall. upgrade
  refuses what install refuses, except a config without devices and a manual
  run beside an installed service. Upgrade a package's binary with the package
  manager.

  uninstall stops and removes the device service and the copy up or install
  made, and refuses a service definition localport did not write. A package's
  binary stays. With no service installed it says so and exits 0. The device
  credentials and local config stay for a later up or install, unless --purge
  deletes them.

  --purge waits up to 30 s for the stopped service to release run.lock and is
  refused while another localport run holds it. It deletes agent.yaml, the
  device credentials under identity/ and everything in the agent state
  directory, recordings not yet uploaded included. Machine credentials from
  setup, sign-in credentials, the config lock, run.lock and the directory
  stay. On Linux and macOS it also removes an empty identity/, the emptied
  state directory and the log directory /var/log/localport. The agent
  account and group stay, since they may own files elsewhere; --purge prints
  the commands that remove them. --purge does not revoke the devices: their
  certificates stay valid until the devices are removed in the dashboard.

Flags (uninstall):
  --purge   also delete the machine-wide local config, the device credentials
            and the agent state, recordings included
`
