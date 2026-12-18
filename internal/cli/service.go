package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

// runService runs service install, upgrade and uninstall. It survives a
// terminal hangup, since restarting the service can close its terminal, and as
// root logs the outcome to the system log.
func runService(args []string) (err error) {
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
	if sub == "upgrade" && runtime.GOOS == "windows" {
		return errcode.WithRemedy(service.ErrUnsupported.With(nil, "service upgrade"), "from an elevated prompt stop both services (sc.exe stop localport-device, then sc.exe stop localport-session), replace localport.exe with the new release, then run localport service install; it re-registers and starts the services")
	}
	who = currentInvoker(false)
	if !who.privileged {
		return errcode.WithRemedy(config.ErrSystemNotRoot.With(nil, "service "+sub), "run it "+elevatedCommand("service "+sub))
	}
	switch sub {
	case "install":
		return installService(who)
	case "upgrade":
		return upgradeService(who)
	}
	return uninstallService(who, *purge)
}

// upgradeService rewrites the installed device service for the running binary,
// restarts the services that were running, then asks a root foreground run to
// restart on it. With no service installed it succeeds, so a package upgrade
// works before any device is enrolled. It skips the install check on run.lock,
// which a restarting service would fail.
func upgradeService(who invoker) error {
	if err := upgradeServiceDefinitions(who); err != nil {
		return err
	}
	return upgradeForegroundRun()
}

// requestUpgrade is launcher.RequestUpgrade; tests replace it.
var requestUpgrade = launcher.RequestUpgrade

// upgradeForegroundRun asks the root foreground run, if any, to re-execute the
// binary this command runs as; the run restarts only when it runs from that
// file. No run, a starting run or a run of another copy is not an error.
func upgradeForegroundRun() error {
	exe, err := runningExecutable()
	if err != nil {
		return errcode.New(errcode.ExecutableUnknown).With(err, "")
	}
	err = askStartingRun(context.Background(), func(ctx context.Context) error { return requestUpgrade(ctx, exe) }, nil)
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

func upgradeServiceDefinitions(who invoker) error {
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		fmt.Fprintf(os.Stderr, "  %s; nothing to upgrade\n", userText(err))
		return nil
	}
	if err != nil {
		return err
	}
	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	// Before the launcher unit, which names the policy's domain, restarts;
	// a package upgrade with no service installed updates it too.
	if err := installSELinuxPolicy(context.Background()); err != nil {
		return upgradeFailed(err)
	}
	installed, err := m.Installed()
	if err != nil {
		return err
	}
	if !installed {
		fmt.Fprintf(os.Stderr, "  no device service is installed; nothing to upgrade\n")
		return nil
	}
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	if needsSystemLayout(file) {
		if err := prepareSystemLayout(context.Background(), file, true); err != nil {
			return err
		}
	}
	svc, err := checkService(m, "", true)
	if err != nil {
		return err
	}
	if err := m.Upgrade(context.Background(), svc.exe); err != nil {
		return upgradeFailed(err)
	}
	fmt.Fprintf(os.Stderr, "  upgraded %s to %s\n", m.Name(), svc.exe)
	return nil
}

// upgradeFailed adds the service install remedy and keeps the exit status of
// the failed service manager command, when there is one.
func upgradeFailed(err error) error {
	err = errcode.WithRemedy(err, "fix the cause, then run "+elevatedCommand("service install"))
	var cmdErr *service.CommandError
	if errors.As(err, &cmdErr) && cmdErr.ExitCode > 0 {
		return &service.ExitError{Code: cmdErr.ExitCode, Err: err}
	}
	return err
}

// installService installs or rewrites the device service for the devices in
// the local config and starts it. It needs no token, so it recovers an install
// that failed after up enrolled.
func installService(who invoker) error {
	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	return installServiceLocked(who, "")
}

// installServiceLocked is installService for a caller holding the service
// configuration lock. exe is the binary the services run, or "" for the
// running one; the install transaction passes the installed localport.exe.
func installServiceLocked(who invoker, exe string) error {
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
	if needsSystemLayout(file) {
		// prepareService's run.lock check needs the agent group (on Windows
		// the system DACL).
		if err := prepareSystemLayout(context.Background(), file, true); err != nil {
			return err
		}
	}
	svc, err := prepareService(file, exe)
	if err != nil {
		return err
	}
	if err := svc.installLocked(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "  installed and started %s for the devices in %s\n", svc.manager.Name(), file.Path)
	return nil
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
		err = m.Uninstall(context.Background())
		if err != nil && !errors.Is(err, service.ErrNotInstalled) {
			return err
		}
		if err := removeSELinuxPolicy(context.Background()); err != nil {
			return err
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
	if err := os.Remove(file.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errStoreNotPurged.With(err, "remove "+file.Path)
	}
	fmt.Fprintf(os.Stderr, "  deleted %s\n", file.Path)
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

  Each needs root: run it with sudo, or from an elevated prompt on Windows.

  install installs or rewrites the device service for the devices in the
  machine-wide local config and starts it: systemd localport-device.service,
  OpenRC or OpenWrt procd /etc/init.d/localport-device, launchd
  io.localport.device, or the Windows service localport-device. It needs no
  join token. It is refused when the config lists no device, when an account
  other than root (Administrators) can replace the localport binary, on macOS
  when this build carries no Localport.app signed by Localport, and
  while a manual localport run serves the devices.

  upgrade rewrites the installed device service for this binary after an
  upgrade replaced it, and restarts only the services that were running.
  Package scripts and the install script run it. With no service installed it
  says so and exits 0. It refuses what install refuses, except a manual run
  serving the devices. On Windows, from an elevated prompt stop both
  services, replace localport.exe, then run install instead.

  uninstall stops and removes the device service, and refuses a service
  definition localport did not write. With no service installed it says so
  and exits 0. The device credentials and local config stay for a later up or
  install, unless --purge deletes them.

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
