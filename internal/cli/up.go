package cli

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/localport/agent/internal/agent"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/ui"
)

// joinTokenPrefix starts every join token the dashboard issues; it tells
// `up <join-token>` from `up <device>`. identity.TokenPin checks the rest.
const joinTokenPrefix = identity.JoinTokenPrefix

// joinTokenEnv holds the join token when up gets none as an argument; with the
// _FILE suffix it names a file holding the token, such as a Docker secret.
const joinTokenEnv = "LOCALPORT_JOIN_TOKEN"

// runUp enrols this machine as a fleet device with a single-use join token,
// records it in the local config and installs the device service, elevating
// itself when it has to. With --foreground it serves the device in this
// terminal instead. With --config it runs the tunnels of a config file; without
// a join token or --config it resumes paused devices.
func runUp(version string, args []string) (retErr error) {
	// Taken before anything else runs, so no child (the upgrade re-exec, a
	// service manager call) inherits the token variables.
	envToken := security.TakeEnvToken(joinTokenEnv)
	// A missing token in an elevated child's argv does not mean a resume.
	if !tokenOverChannel() && resumesDevices(args, envToken.Given()) {
		return runPause("up", args, false)
	}
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		configPath  = fs.String("config", "", "path to a YAML config of tunnels")
		apiURL      = fs.String("api", "", "control plane base URL (default "+identity.DefaultAPIURL+")")
		wait        = fs.Duration("wait", identity.DefaultRetryBudget, "how long to keep retrying while the control plane is unreachable (0 = one attempt)")
		noUI        = fs.Bool("noui", false, "disable the live view and emit plain logs (auto-enabled when stderr is not a TTY)")
		noMux       = fs.Bool("no-mux", false, "send each inbound connection over its own connection instead of multiplexing them; a device then serves no browser or CLI sessions; as Administrator on Windows only with --foreground or --config, as root on Linux and macOS only with --config")
		noInspect   = fs.Bool("no-inspect", false, "do not inspect HTTP requests (--config)")
		logRequests = fs.Bool("log-requests", false, "log one line per HTTP request in headless mode (--config)")
		foreground  = fs.Bool("foreground", false, "run the devices in this terminal instead of installing the service (root or Administrator): every device in the machine-wide config")
	)
	device := addDeviceFlags(fs)
	fs.Usage = func() { usageUp(fs) }

	// The join token is a leading positional, as the dashboard shows it.
	joinToken, rest := "", args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		joinToken, rest = args[0], args[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return errcode.UsageError(err)
	}
	positional := fs.Args()
	if joinToken == "" && len(positional) > 0 {
		joinToken, positional = positional[0], positional[1:]
	}
	// Flag parsing stops at the first non-flag, so a flag after a join token
	// that follows flags would be dropped while the token is spent.
	if len(positional) > 0 {
		fs.Usage()
		return errExtraArgument.With(nil, fmt.Sprintf("%q; put every flag before the join token or right after it", security.SanitizeDisplay(positional[0])))
	}
	// The agent-host image refuses a container that cannot keep sessions
	// apart from the agent, before anything is read, written or spent.
	if hostmode.Enabled() {
		if err := hostmode.Check(); err != nil {
			return err
		}
	}

	if *configPath != "" {
		if joinToken != "" {
			return errcode.New(errcode.JoinTokenWithConfig)
		}
		if err := refuseBesideConfig(fs, *configPath, append(deviceFlagNames(), "api", "wait", "foreground")...); err != nil {
			return err
		}
		return runConfigFile(version, *configPath, *noUI, *noMux, *noInspect, *logRequests)
	}
	fromEnv := false
	if tokenOverChannel() {
		// The parent sends the token when elevation.Token asks for it.
		if joinToken != "" {
			return errcode.New(errcode.ElevationChannel).With(nil, "the elevated localport takes the join token only over its channel")
		}
	} else {
		var err error
		if joinToken, fromEnv, err = checkedJoinToken(fs, joinToken, envToken); err != nil {
			return err
		}
	}
	if err := refuseGiven(fs, "apply only with --config", "no-inspect", "log-requests"); err != nil {
		return err
	}

	who := currentInvoker(false)
	if !who.privileged && !*foreground {
		if err := refuseGiven(fs, "applies only to a device run in this terminal: add --foreground", "no-mux"); err != nil {
			return err
		}
		return elevateCommand(elevatedUpArgs(args, fromEnv, *apiURL), joinToken, "enrolling this machine installs the device service, which",
			"run it "+elevatedCommand("up <join-token>")+", or serve the device in this terminal with localport up --foreground <join-token>")
	}
	if who.privileged && !*foreground {
		// The device service runs `run --service`, which keeps the mux.
		if err := refuseGiven(fs, "applies only to a device run in this terminal: add --foreground on Windows; on Linux and macOS run localport up --foreground without root", "no-mux"); err != nil {
			return err
		}
		// The service install or restart may end the terminal session this
		// runs in. The record names no argument, as the join token is one.
		ignoreHangup()
		defer func() { logOutcome([]string{"up"}, retErr, false) }()
	}
	d, err := prepareDevice(fs, device, who)
	if err != nil {
		return err
	}
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	// An early unlocked read stops up on an unreadable config before setup.
	if _, err := loadLocalOrEmpty(file); err != nil {
		return err
	}
	// As root on the system layout, an agent-account child serves the devices
	// and root enrols in process, since the store is root's.
	relayRun := needsAgentChild(file)
	if relayRun && *noMux {
		return errcode.New(errcode.NoMuxAsRoot)
	}
	if needsSystemLayout(file) {
		// The service check below locks run.lock, which needs the agent group
		// (on Windows the system DACL).
		if err := prepareSystemLayout(context.Background(), file, false); err != nil {
			return err
		}
	}
	// Prepared before the token is spent, since it can fail.
	var runL service.RunLauncher
	if relayRun && *foreground {
		if runL, err = prepareRunLauncher(); err != nil {
			return err
		}
		defer func() { retErr = errors.Join(retErr, runL.Close()) }()
	}
	// A root foreground run that serves the devices takes the new device on a
	// reload, and no service is installed beside it. Decided before the spend.
	var svc *deviceService
	var intoRun bool
	if who.privileged && !*foreground {
		if intoRun, err = foregroundRunServes(file); err != nil {
			return err
		}
		if !intoRun {
			unlock, err := lockServiceDefinitions(context.Background())
			if err != nil {
				return err
			}
			svc, err = prepareService(file, version)
			unlock()
			if err != nil {
				return err
			}
		}
	}
	req := enrolRequest{JoinToken: joinToken, APIURL: resolveAPIURL(*apiURL), Wait: *wait}
	home, err := who.deviceHome()
	if err != nil {
		return err
	}
	// A privileged up --foreground holds run.lock from before the spend and
	// opens its control endpoint right after, so up, down and set reach the
	// run while it enrols. heldRun and heldControl are the lock and socket the
	// relayed child serves under; heldReloads delivers the reload requests
	// when this process serves.
	var heldRun *os.File
	var heldControl *startingControl
	var heldReloads reloadSource
	// A run this process serves stops and re-executes as `run` on an upgrade
	// trigger, never with up's argv, which may hold a spent join token.
	run := newRunStop(context.Background(), selfArgv(upRunArgs(who.privileged, *noUI, *noMux)))
	defer run.close()
	if relayRun {
		if *foreground {
			lock, release, err := holdRunLock(context.Background(), file, "up --foreground", false)
			if err != nil {
				return err
			}
			defer func() { retErr = errors.Join(retErr, release()) }()
			heldRun = lock
			if heldControl, err = openStartingControl(); err != nil {
				return err
			}
			defer func() { retErr = errors.Join(retErr, heldControl.Close()) }()
		}
	} else {
		if who.privileged && *foreground {
			_, release, err := holdRunLock(context.Background(), file, "up --foreground", false)
			if err != nil {
				return err
			}
			defer func() { retErr = errors.Join(retErr, release()) }()
			var stop func()
			if heldReloads, stop, err = openRunControl(run); err != nil {
				return err
			}
			defer stop()
		} else if !who.privileged {
			// An unprivileged up serves the user config's devices in this
			// process, so it holds that config's run.lock from before the spend.
			_, release, err := holdRunLock(context.Background(), file, "up", false)
			if err != nil {
				return err
			}
			defer func() { retErr = errors.Join(retErr, release()) }()
		}
	}
	// serveAfterUp serves the devices once up is through, unless the service
	// does: the relayed child serves every device of the system config, as run
	// does; an unrelayed privileged run serves them under the lock and endpoint
	// held above; an unprivileged run serves its own.
	serveAfterUp := func(devices []config.LocalDevice) error {
		if relayRun {
			return runHeldAsAgent(upRunArgs(true, *noUI, false), os.Stdin, os.Stdout, heldRun, heldControl, runL.Path)
		}
		if who.privileged {
			return run.serve(func(ctx context.Context) error {
				return serveHeld(ctx, version, who, file, false, *noUI, *noMux, heldReloads)
			})
		}
		home.custody = openDeviceCustody(home, false)
		defer home.custody.close()
		if err := home.custody.serveOwnSessions(file); err != nil {
			return err
		}
		defer watchOwnExecutable(run)()
		return run.serve(func(ctx context.Context) error {
			return serveEnrolled(ctx, version, home, devices, *noUI, *noMux, nil)
		})
	}
	// The config lock, taken after run.lock as every holder of both does,
	// covers the enrolment through recordDevice, so the free place the full
	// check saw is still free when the entry is written.
	unlockConfig, err := config.LockLocal(file)
	if err != nil {
		return err
	}
	held, err := loadLocalOrEmpty(file)
	if err != nil {
		unlockConfig()
		return err
	}
	if fromEnv && *foreground {
		// A restarted container starts with its token again and serves the
		// device it enrolled. A device being removed is not held: the token
		// may enrol it again.
		if serving := held.Serving(); len(serving) > 0 {
			unlockConfig()
			fmt.Fprintf(os.Stderr, "  join token not used: this machine already holds device %s\n", serving[0].Identity)
			fmt.Fprintf(os.Stderr, "  settings   kept as enrolled; change them with localport set\n\n")
			return serveAfterUp(serving)
		}
	}
	if err := refuseFullConfig(held); err != nil {
		unlockConfig()
		return err
	}
	if tokenOverChannel() {
		token, err := elevation.Token()
		if err == nil && !strings.HasPrefix(token, joinTokenPrefix) {
			err = errNotJoinToken.With(nil, "the token the unelevated localport sent")
		}
		if err != nil {
			unlockConfig()
			return err
		}
		req.JoinToken = token
	}
	res, err := enrolInStore(home, req)
	if err != nil {
		unlockConfig()
		return err
	}
	ref := res.Ref

	inForce, err := recordDevice(file, held, fs, device, who, ref, d)
	unlockConfig()
	if isDeviceNotRecorded(err) {
		return errors.Join(err, forgetUnrecorded(home, ref))
	}
	// The device is in the config whenever its entry is in force, even when
	// recordDevice kept the stored settings; the service must then restart
	// to load the new credential.
	if svc != nil && inForce.Identity == ref {
		installErr := svc.install(ref)
		if errors.Is(installErr, errcode.New(errcode.DeviceNotFound)) {
			return errors.Join(err, installErr)
		}
		if installErr != nil {
			remedy := "fix the cause, then install the service without a new join token: " + serviceInstallCommand
			if errors.Is(installErr, errInstallChanged) {
				remedy = "another localport command changed the installed service during the enrolment; if this machine should still run the service, install it without a new join token, with a downloaded localport when the installed one is gone: " + serviceInstallCommand
			}
			return errors.Join(err, errcode.WithRemedy(
				errcode.New(errcode.EnrolledNotInstalled).With(installErr, fmt.Sprintf("device %s, service %s", ref, svc.manager.Name())), remedy))
		}
	}
	if err != nil {
		return err
	}

	if res.Host != "" {
		fmt.Fprintf(os.Stderr, "  host       %s\n", security.SanitizeDisplay(res.Host))
	}
	fmt.Fprintf(os.Stderr, "  config     %s\n", file.Path)
	printDeviceSettings(inForce)
	if svc != nil {
		fmt.Fprintf(os.Stderr, "  service    %s, running\n", svc.manager.Name())
		printUpFullDiskAccess(os.Stderr, runtime.GOOS, inForce.Enable)
		fmt.Fprintln(os.Stderr)
		return nil
	}
	if intoRun {
		// The device is recorded; an unreachable run serves it at its next
		// start, as applyConfig reports.
		_, err := applyConfig(false)
		fmt.Fprintln(os.Stderr)
		return err
	}
	fmt.Fprintln(os.Stderr)
	// Every device of the config, as run and the upgrade re-exec serve them;
	// held includes the recorded entry.
	return serveAfterUp(held.Serving())
}

// requestStatus asks the foreground run whether it serves; tests replace it.
var requestStatus = launcher.RequestStatus

// foregroundRunServes reports whether a root foreground run (run, up
// --foreground) serves the devices of file: run.lock is held and the run's
// control endpoint answers a status request, which changes nothing. A run
// still starting counts, since it reads the config when it serves. Otherwise
// the holder is the device service, which prepareService checks.
func foregroundRunServes(file config.LocalConfigFile) (bool, error) {
	release, err := config.LockRun(file, 0)
	if err == nil {
		return false, release()
	}
	if !errors.Is(err, config.ErrRunLocked) {
		return false, err
	}
	switch err := askStartingRun(context.Background(), requestStatus, nil); {
	case err == nil, errors.Is(err, launcher.ErrRunStarting):
		return true, nil
	case errors.Is(err, launcher.ErrNoForegroundRun):
		return false, nil
	case errors.Is(err, errStartingRunCheck):
		return false, startingRunUnknown(err, startingRunNothingChanged)
	case errors.Is(err, launcher.ErrControlUntrusted):
		return false, errcode.WithRemedy(errcode.New(errcode.ControlEndpointFailed).With(err, "reach the foreground run"),
			untrustedControlRemedy)
	default:
		return false, errcode.WithRemedy(errcode.New(errcode.ControlEndpointFailed).With(err, "reach the foreground run"),
			"stop the foreground run and start it again")
	}
}

// storeEnrolledKeys writes the enrolment's verified key set and pinned team
// signing root. The credential is already stored, so a failure only warns: the
// device accepts no session until ticket_keys.json loads, and a later key
// fetch or renewal writes the set once the file is readable. A file without a
// pinned root is beyond both, so that warning names a new join command.
func storeEnrolledKeys(store *identity.Store, ref identity.Ref, set *identity.DeviceKeys) {
	if set == nil {
		return
	}
	keys, err := store.TicketKeys(ref)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  warning: the device's session keys were not saved: %s\n", userText(err))
		return
	}
	// The join token's pin is the new trust anchor: a repeat enrolment after
	// a rotation replaces the held root.
	err = keys.ReplaceAtEnrolment(context.Background(), *set)
	switch {
	case errors.Is(err, identity.ErrKeySetStale):
		// A key fetch stored a newer set since the server drafted this one.
	case errors.Is(err, identity.ErrTicketKeysUnreadable):
		fmt.Fprintf(os.Stderr, "  warning: the device's session keys were not saved to %s: %s\n  the device accepts no session until that file loads. Make it owner-only and the next key fetch or renewal writes it; if it is malformed, owned by another user or not a regular file, remove it, %s and enrol the device again\n", keys.Path(), userText(err), errcode.NewJoinCommand)
	case err != nil:
		fmt.Fprintf(os.Stderr, "  warning: the device's session keys were not saved to %s: %s\n", keys.Path(), userText(err))
	}
}

// deviceService is the service a privileged up installs, checked
// before the join token is spent.
type deviceService struct {
	manager service.Manager
	exe     string
	placed  selfinstall.Placement
	exeSum  string // SHA-256 of exe when prepareService returned
	file    config.LocalConfigFile
}

// Seams that tests replace, each the function it is set to.
var (
	newServiceManager    = service.Default
	checkServiceBinary   = security.CheckServiceBinary
	enrolDevice          = (*identity.Client).EnrolDevice
	installSELinuxPolicy = service.InstallSELinuxPolicy
	removeSELinuxPolicy  = service.RemoveSELinuxPolicy
	saveIssued           = (*identity.Store).SaveIssued
	serveEnrolled        = serveDevices
	serveHeld            = serveHeldDevices
)

// serviceInstallCommand installs the device service for the enrolled
// devices without a join token.
var serviceInstallCommand = elevatedLocalport() + " service install" + elevatedNote()

// prepareService installs or upgrades the service's binary and refuses, before
// a join token is spent, what would fail the service install: no supported
// service manager, a masked unit, a checkService refusal, or a manual run
// holding run.lock. The caller holds the service-definition lock.
func prepareService(file config.LocalConfigFile, version string) (*deviceService, error) {
	m, err := newServiceManager()
	if err != nil {
		return nil, errcode.WithRemedy(err, "run the device in the foreground with --foreground")
	}
	p, err := placeServiceBinary(context.Background(), version, m, false)
	if err != nil {
		return nil, err
	}
	printPlacement(p, version)
	svc, err := checkService(m, p.Exe, false)
	if err != nil {
		return nil, err
	}
	svc.placed, svc.file = p, file
	if err := refuseManualRun(file, m); err != nil {
		return nil, err
	}
	// Recorded before the service install: if it fails, a later upgrade
	// brings the service back.
	if err := recordServiceIntent(); err != nil {
		return nil, err
	}
	if svc.exeSum, err = selfinstall.FileSum(svc.exe); err != nil {
		return nil, err
	}
	return svc, nil
}

// checkService refuses a foreign definition under the service's name, an exe
// that anyone but root can replace and, on macOS, a missing or unsigned
// Localport.app in this binary. It prints the service's systemd drop-ins. With
// allowMasked (upgrade), masked systemd units pass and stay stopped.
func checkService(m service.Manager, exe string, allowMasked bool) (*deviceService, error) {
	dropIns, err := m.Check(exe)
	if allowMasked && errors.Is(err, service.ErrMaskedUnit) {
		fmt.Fprintf(os.Stderr, "  masked device service units stay masked and stopped (systemctl list-unit-files 'localport*' lists them)\n")
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if err := checkServiceExecutable(exe); err != nil {
		return nil, err
	}
	if c, ok := m.(service.AppChecker); ok {
		if err := c.CheckApp(context.Background()); err != nil {
			return nil, err
		}
	}
	if len(dropIns) > 0 {
		fmt.Fprintf(os.Stderr, "  drop-ins extend %s: %s\n", m.Name(), strings.Join(dropIns, ", "))
	}
	return &deviceService{manager: m, exe: exe}, nil
}

// refuseManualRun refuses while run.lock is held by anything other than the
// running device service's main process: a manual run or up --foreground, or
// a service its manager is starting, stopping or restarting. The installed
// service would otherwise wait on that holder. It only tries run.lock,
// releases it at once, and reads the holder's PID only while the try fails.
func refuseManualRun(file config.LocalConfigFile, m service.Manager) error {
	release, err := config.LockRun(file, 0)
	if err == nil {
		return release()
	}
	if !errors.Is(err, config.ErrRunLocked) {
		return err
	}
	holder, byService, checkErr := runLockHolderIsService(file, m)
	if checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if byService {
		return nil
	}
	return errcode.WithRemedy(err, fmt.Sprintf("process %d holds it, not the device service %s\n  stop the localport run or up --foreground serving the devices, or retry in a few seconds if the service is restarting", holder, m.Name()))
}

// runLockHolderIsService reports run.lock's recorded holder and whether it is
// the main process of our installed device service m. Call it only while
// another process holds run.lock. A service of another install is not ours.
func runLockHolderIsService(file config.LocalConfigFile, m service.Manager) (holder int, byService bool, err error) {
	installed, err := m.Installed()
	if errors.Is(err, service.ErrOtherInstall) || errors.Is(err, service.ErrForeignUnit) {
		err = nil
	}
	if err != nil {
		return 0, false, err
	}
	if !installed {
		holder, err = config.RunLockHolder(file)
		return holder, false, err
	}
	return runLockHolderIsMainPID(file, m)
}

// runLockHolderIsMainPID reports run.lock's recorded holder and whether it is
// the main process of the installed device service m. Call it only while
// another process holds run.lock.
func runLockHolderIsMainPID(file config.LocalConfigFile, m service.Manager) (holder int, byService bool, err error) {
	if holder, err = config.RunLockHolder(file); err != nil {
		return 0, false, err
	}
	mainPID, err := m.MainPID(context.Background())
	if err != nil {
		return holder, false, err
	}
	return holder, holder != 0 && holder == mainPID, nil
}

// startingRunWait bounds how long a command waits for a foreground run that
// holds run.lock but whose control endpoint does not answer yet: the run
// takes run.lock just before it binds the endpoint. Tests shorten it.
var startingRunWait = 5 * time.Second

// startingRunRetry is the first delay between control requests to a
// starting run; it doubles up to startingRunRetryMax.
const (
	startingRunRetry    = 20 * time.Millisecond
	startingRunRetryMax = time.Second
)

// askStartingRun sends ask to the root foreground run. While ask answers
// ErrNoForegroundRun and a process other than the running device service
// holds run.lock, that holder is a foreground run about to bind its endpoint
// or a service being started or stopped, so ask is retried with backoff for up
// to startingRunWait. It returns ask's last result, or errStartingRunCheck
// wrapping the error that ended the wait. Service manager reads are recorded
// in q when it is not nil.
func askStartingRun(ctx context.Context, ask func(context.Context) error, q *serviceQuery) error {
	err := ask(ctx)
	if !errors.Is(err, launcher.ErrNoForegroundRun) {
		return err
	}
	file, fileErr := systemLocalConfig()
	if fileErr != nil {
		return fmt.Errorf("%w: %w", errStartingRunCheck, fileErr)
	}
	deadline := time.Now().Add(startingRunWait)
	for delay := startingRunRetry; ; delay = min(2*delay, startingRunRetryMax) {
		starting, checkErr := runLockHeldByOther(ctx, file, q)
		if checkErr != nil {
			return fmt.Errorf("%w: %w", errStartingRunCheck, checkErr)
		}
		left := time.Until(deadline)
		if !starting || left <= 0 {
			return err
		}
		timer := time.NewTimer(min(delay, left))
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: %w", errStartingRunCheck, ctx.Err())
		case <-timer.C:
		}
		if err = ask(ctx); !errors.Is(err, launcher.ErrNoForegroundRun) {
			return err
		}
	}
}

// errStartingRunCheck is askStartingRun's wait ending before it could tell
// whether a starting foreground run holds run.lock: reading the config, the
// lock, its holder or the service manager failed, or ctx ended.
var errStartingRunCheck = errors.New("check whether a foreground run is starting")

// Outcomes startingRunUnknown reports: up stops before it spends a join token;
// applyConfig's callers asked the run to apply the config.
const (
	startingRunNothingChanged = "nothing changed"
	startingRunNotApplied     = "not applied to the run serving the devices"
)

// startingRunUnknown codes errStartingRunCheck for the user with what the
// command left behind, and keeps the chain for errors.Is.
func startingRunUnknown(err error, outcome string) error {
	return errcode.New(errcode.StartingRunUnknown).With(err, outcome)
}

// runLockHeldByOther reports whether run.lock of file is held by a process
// that is not the running device service. A missing run.lock has no holder;
// none is created, so a service upgrade on a host that never enrolled leaves
// no file. Service manager reads are recorded in q when it is not nil.
func runLockHeldByOther(ctx context.Context, file config.LocalConfigFile, q *serviceQuery) (bool, error) {
	held, err := config.RunLockHeld(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !held {
		return false, err
	}
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	installed, err := m.Installed()
	// A service of another install runs another process.
	ours := !errors.Is(err, service.ErrOtherInstall) && !errors.Is(err, service.ErrForeignUnit)
	if err != nil && ours {
		return false, err
	}
	if !installed || !ours {
		if err == nil {
			q.record(m, false, 0)
		}
		return true, nil
	}
	holder, err := config.RunLockHolder(file)
	if err != nil {
		return false, err
	}
	mainPID, err := m.MainPID(ctx)
	if err != nil {
		return false, err
	}
	q.record(m, true, mainPID)
	return holder == 0 || holder != mainPID, nil
}

// serviceQuery is the device service's state as one command last read it:
// the starting-run check (runLockHeldByOther) records each read, and
// applyConfig acts on the last one instead of asking the manager again.
type serviceQuery struct {
	m         service.Manager
	installed bool
	mainPID   int
	// read is set once the fields hold a read.
	read bool
}

// record keeps a read; a nil q keeps nothing.
func (q *serviceQuery) record(m service.Manager, installed bool, mainPID int) {
	if q != nil {
		*q = serviceQuery{m: m, installed: installed, mainPID: mainPID, read: true}
	}
}

// state returns the last read, or reads the manager (installedDeviceService)
// and, for an installed service, its main PID.
func (q *serviceQuery) state(ctx context.Context) (m service.Manager, installed bool, mainPID int, err error) {
	if q.read {
		return q.m, q.installed, q.mainPID, nil
	}
	m, installed, err = installedDeviceService()
	if err != nil || !installed {
		return m, installed, 0, err
	}
	mainPID, err = m.MainPID(ctx)
	return m, installed, mainPID, err
}

// serviceRunLockWait is how long `run --service` waits for run.lock before it
// reads the holder as a foreground run: a restarting service manager can
// start the new process before the old one has released it. Tests shorten it.
var serviceRunLockWait = 30 * time.Second

// standbyRetry is each run.lock wait of a standing-by service; the wait
// repeats until the lock is free or the service stops.
const standbyRetry = time.Hour

// runLockedRemedy follows a refusal because another process serves the devices.
const runLockedRemedy = "stop the other localport run or up --foreground serving them"

// holdRunLock takes run.lock for a process that serves a config's devices.
// With asService (run --service) it stands by for the lock; any other caller
// is refused while the lock is held, naming the device service when it holds
// it. The caller holds the lock until it exits and calls release; lock is
// passed to the agent-account child that serves the devices.
func holdRunLock(ctx context.Context, file config.LocalConfigFile, command string, asService bool) (lock *os.File, release func() error, err error) {
	if asService {
		return holdServiceRunLock(ctx, file)
	}
	// The short wait outlasts another command's one-shot try of run.lock.
	lock, release, err = config.LockRunFile(ctx, file, runLockProbeWait)
	if err == nil || !errors.Is(err, config.ErrRunLocked) {
		return lock, release, err
	}
	m, installed, instErr := installedDeviceService()
	if instErr != nil {
		return nil, nil, errors.Join(err, instErr)
	}
	if installed {
		_, byService, checkErr := runLockHolderIsMainPID(file, m)
		if checkErr != nil {
			return nil, nil, errors.Join(err, checkErr)
		}
		if byService {
			return nil, nil, errcode.WithRemedy(err, fmt.Sprintf("the device service %s is installed: use it, or stop it with %s, then run %s again", m.Name(), elevatedStop(m), command))
		}
	}
	return nil, nil, errcode.WithRemedy(err, runLockedRemedy)
}

// runLockProbeWait is how long a run that does not stand by waits for
// run.lock before it is refused. Tests shorten it.
var runLockProbeWait = time.Second

// holdServiceRunLock takes run.lock for run --service. It waits up to
// serviceRunLockWait for a restart's previous process to exit; a lock still
// held then belongs to a foreground run, so the service logs once and waits
// with no deadline, taking the devices over when that run ends instead of
// being restarted in a loop by its manager. The wait ends with ctx.
func holdServiceRunLock(ctx context.Context, file config.LocalConfigFile) (lock *os.File, release func() error, err error) {
	lock, release, err = config.LockRunFile(ctx, file, serviceRunLockWait)
	if !errors.Is(err, config.ErrRunLocked) {
		return lock, release, err
	}
	holder := "another process"
	if pid, pidErr := config.RunLockHolder(file); pidErr == nil && pid != 0 {
		holder = fmt.Sprintf("process %d", pid)
	}
	logEventf("a foreground run (%s) holds %s and serves the devices; the device service waits and takes them over when it ends", holder, file.RunLockPath())
	for errors.Is(err, config.ErrRunLocked) {
		lock, release, err = config.LockRunFile(ctx, file, standbyRetry)
	}
	return lock, release, err
}

// runningExecutable is service.Executable; tests replace it.
var runningExecutable = service.Executable

// checkServiceExecutable refuses an exe an unprivileged user can replace.
func checkServiceExecutable(exe string) error {
	if err := checkServiceBinary(exe); err != nil {
		return errcode.WithRemedy(err, unsafeBinaryRemedy())
	}
	return nil
}

// errServiceInstalled refuses deleting the devices while the device
// service that runs them is installed.
var errServiceInstalled = errcode.New(errcode.ServiceInstalled)

// installedDeviceService returns the platform's manager and whether a device
// service carrying the marker is installed. No supported service manager, or
// a definition localport did not write, counts as none.
func installedDeviceService() (service.Manager, bool, error) {
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	installed, err := m.Installed()
	if errors.Is(err, service.ErrForeignUnit) {
		return m, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return m, installed, nil
}

var errInstallChanged = errors.New("another localport command changed the installed service while this one enrolled the device")

// install writes, enables and (re)starts the device service for ref, the device
// up enrolled. The service-definition lock was free during the enrolment, so it
// checks again: a replaced binary or an uninstalled service is
// errInstallChanged, a removed device DeviceNotFound.
func (s *deviceService) install(ref identity.Ref) error {
	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	local, err := loadLocalOrEmpty(s.file)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(local.Serving(), func(d config.LocalDevice) bool { return d.Identity == ref }) {
		return errcode.New(errcode.DeviceNotFound).With(nil, fmt.Sprintf("%s was removed from the local config while up ran", ref))
	}
	sum, err := selfinstall.FileSum(s.exe)
	if err != nil {
		return err
	}
	intended, err := serviceIntended()
	if err != nil {
		return err
	}
	if sum != s.exeSum || !intended {
		return errInstallChanged
	}
	// A new manager sees a package installed during the enrolment. The package
	// then owns the service.
	m, err := newServiceManager()
	if err != nil {
		return err
	}
	s.manager = m
	if _, err := m.Check(s.exe); err != nil {
		return err
	}
	return s.installLocked()
}

// installLocked is install for a caller that holds the service-definition lock.
func (s *deviceService) installLocked() error {
	if err := checkServiceExecutable(s.exe); err != nil {
		return err
	}
	return s.manager.Install(context.Background(), s.exe)
}

// mayHaveSpent reports whether the control plane may have redeemed the token
// despite err. An APIError below 500 is answered without redeeming, except the
// 409 for a request still in flight under the same key.
func mayHaveSpent(err error) bool {
	var apiErr *identity.APIError
	return !errors.As(err, &apiErr) || apiErr.Status >= 500 || identity.InFlight(err)
}

// errMergeConflict means the flags of a re-enrolment conflict with the
// device's stored settings, which stay in force.
var errMergeConflict = errcode.New(errcode.MergeConflict)

// deviceNotRecorded marks the failed config write of a newly enrolled
// identity, whose credential nothing would use. It adds no text.
type deviceNotRecorded struct{ err error }

func (e *deviceNotRecorded) Error() string { return e.err.Error() }

func (e *deviceNotRecorded) Unwrap() error { return e.err }

func isDeviceNotRecorded(err error) bool {
	var notRecorded *deviceNotRecorded
	return errors.As(err, &notRecorded)
}

// forgetUnrecorded removes the credential and agent state of a new identity
// whose config entry was not written.
func forgetUnrecorded(home deviceHome, ref identity.Ref) error {
	if err := removeIdentity(context.Background(), home, ref); err != nil {
		return errcode.WithRemedy(err, fmt.Sprintf("the credential of %s was not removed; remove it with: localport identity remove %s", ref, ref))
	}
	fmt.Fprintf(os.Stderr, "  removed %s, which no config entry uses\n", ref)
	return nil
}

// refuseFullConfig refuses an enrolment before the token is spent when the
// config already lists config.MaxDevices devices.
func refuseFullConfig(local *config.LocalConfig) error {
	if len(local.Devices) < config.MaxDevices {
		return nil
	}
	return errcode.WithRemedy(errcode.New(errcode.DeviceLimit).With(nil, fmt.Sprintf("%d devices", config.MaxDevices)),
		fmt.Sprintf("remove a device from this machine with %s identity remove <device>, then run up again; re-enrolling a device it already holds also needs a free place", localportCommand()))
}

// recordDevice writes an enrolled device into local and returns the entry in
// force; local is changed in place. The caller holds the config lock since it
// read local before the spend. A stored entry of the same identity takes the
// given flags as set does. A new identity, or an entry marked removing, gets
// fresh, so the newer enrolment wins over a removal in progress. An invalid
// merge leaves the config unchanged and wraps errMergeConflict.
func recordDevice(file config.LocalConfigFile, local *config.LocalConfig, fs *flag.FlagSet, flags *deviceFlags, who invoker, ref identity.Ref, fresh config.LocalDevice) (config.LocalDevice, error) {
	i := slices.IndexFunc(local.Devices, func(d config.LocalDevice) bool { return d.Identity == ref })
	if i < 0 || local.Devices[i].Removing {
		fresh.Identity = ref
		if i < 0 {
			local.Devices = append(local.Devices, fresh)
		} else {
			local.Devices[i] = fresh
		}
		if err := writeLocal(file, local, ref); err != nil {
			return config.LocalDevice{}, errcode.WithRemedy(errcode.New(errcode.EnrolledNotRecorded).With(&deviceNotRecorded{err}, "device "+ref.String()), joinTokenSpent)
		}
		return fresh, nil
	}

	stored := local.Devices[i]
	merged := stored
	if err := flags.apply(fs, &merged, who); err != nil {
		return stored, mergeConflict(ref, stored, err)
	}
	merged.Paused = false
	if merged.Equal(stored) {
		return stored, nil
	}
	local.Devices[i] = merged
	switch err := writeLocal(file, local, ref); {
	case err == nil:
		return merged, nil
	case errors.Is(err, config.ErrInvalidLocalConfig):
		return stored, mergeConflict(ref, stored, err)
	case errors.Is(err, config.ErrFilesRootMissing):
		return stored, errcode.WithRemedy(err, fmt.Sprintf("%s\n  mount or create its files root, or change it with: localport set %s --files-root DIR",
			keptSettings(ref, stored), ref.Identity))
	default:
		// The stored entry stays in force with the new credential: the flags
		// are what was lost, not the token's work.
		return stored, errcode.WithRemedy(errcode.New(errcode.EnrolledNotRecorded).With(err, "device "+ref.String()),
			fmt.Sprintf("%s\n  apply the flags with: localport set %s [flags]", keptSettings(ref, stored), ref.Identity))
	}
}

// writeLocal is config.WriteLocal; tests replace it to force a write failure.
var writeLocal = config.WriteLocal

func mergeConflict(ref identity.Ref, stored config.LocalDevice, err error) error {
	return errMergeConflict.With(err, fmt.Sprintf("%s\n  change them with: localport set %s [flags]",
		keptSettings(ref, stored), ref.Identity))
}

// keptSettings says that a re-enrolled device whose settings could not be
// merged keeps its stored ones, a pause included.
func keptSettings(ref identity.Ref, stored config.LocalDevice) string {
	kept := fmt.Sprintf("device %s keeps its new credential and its stored settings", ref)
	if stored.Paused {
		kept += fmt.Sprintf(", and stays paused until: %s up %s", elevatedLocalport(), ref.Identity)
	}
	return kept
}

// printDeviceSettings prints what a device allows.
func printDeviceSettings(d config.LocalDevice) {
	or := func(s, none string) string {
		if s == "" {
			return none
		}
		return s
	}
	enable := make([]string, len(d.Enable))
	for i, c := range d.Enable {
		enable[i] = string(c)
	}
	fmt.Fprintf(os.Stderr, "  enable     %s\n", or(strings.Join(enable, ","), "ports only"))
	fmt.Fprintf(os.Stderr, "  logins     %s\n", or(strings.Join(d.Logins, ","), "none"))
	if len(d.PasswordLogins) > 0 {
		fmt.Fprintf(os.Stderr, "  password   %s (asked at each session)\n", strings.Join(d.PasswordLogins, ","))
	}
	fmt.Fprintf(os.Stderr, "  target     %s\n", or(d.Host, "this machine"))
	fmt.Fprintf(os.Stderr, "  ports      %s\n", or(d.AllowPorts.String(), "any the dashboard allows"))
	if d.FilesRoot != "" {
		fmt.Fprintf(os.Stderr, "  files root %s\n", d.FilesRoot)
	}
	if slices.Contains(d.Enable, config.CapabilityForwarding) {
		fmt.Fprintf(os.Stderr, "  forwards   %s\n", or(d.PermitOpen.String(), "any but link-local and cloud metadata addresses"))
	}
	printAdminLogins(d)
	if d.RDP != "" {
		fmt.Fprintf(os.Stderr, "  rdp        %s\n", d.RDP)
	}
	if d.VNC != "" {
		fmt.Fprintf(os.Stderr, "  vnc        %s\n", d.VNC)
	}
}

// joinTokenSpent is the remedy printed when enrolment succeeded but its
// result could not be kept.
const joinTokenSpent = "the join token is spent: create a new join token for this device in the dashboard and run up again"

// errExtraArgument refuses an argument the command does not take.
var errExtraArgument = errcode.New(errcode.ExtraArgument)

// errNotJoinToken refuses a first argument that is not a join token.
var errNotJoinToken = errcode.New(errcode.NotJoinToken)

// checkedJoinToken returns the join token, from the argument or else from
// joinTokenEnv, and whether it came from the environment. It refuses a missing
// or malformed token before any request.
func checkedJoinToken(fs *flag.FlagSet, joinToken string, envToken security.EnvToken) (string, bool, error) {
	fromEnv := false
	if joinToken == "" {
		t, err := envToken.Resolve()
		if err != nil {
			return "", false, err
		}
		joinToken, fromEnv = t, t != ""
	}
	if joinToken == "" {
		fs.Usage()
		return "", false, errcode.New(errcode.JoinTokenRequired)
	}
	if !strings.HasPrefix(joinToken, joinTokenPrefix) {
		// A value from the environment may be any mounted secret: name its
		// variable, never echo it.
		if fromEnv {
			return "", false, errcode.WithRemedy(errNotJoinToken.With(nil, "the value of "+envToken.Source()),
				"set "+envToken.Source()+" to a join token from the dashboard")
		}
		// A device name beside an enrolment flag lands here; it is no token,
		// so it must not reach the control plane.
		return "", false, errcode.WithRemedy(errNotJoinToken.With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(joinToken))),
			"enrolment flags apply only with a join token; resume a device "+elevatedCommand("up <device>"))
	}
	if len(joinToken) > elevate.MaxToken {
		return "", false, errNotJoinToken.With(nil, fmt.Sprintf("a value of %d bytes", len(joinToken)))
	}
	return joinToken, fromEnv, nil
}

// elevatedUpArgs returns the `up` command to elevate, without the join token:
// the first argument, else the last, as runUp parses them. It adds the API URL
// this process resolved, since the elevation tool may drop the environment.
func elevatedUpArgs(args []string, fromEnv bool, apiFlag string) []string {
	rest := args
	switch {
	case fromEnv:
	case len(args) > 0 && !strings.HasPrefix(args[0], "-"):
		rest = args[1:]
	case len(args) > 0:
		rest = args[:len(args)-1]
	}
	command := []string{"up"}
	if strings.TrimSpace(apiFlag) == "" {
		command = append(command, "--api="+resolveAPIURL(""))
	}
	return append(command, rest...)
}

// prepareDevice builds and validates the device's local settings from the
// flags alone before any join token is spent: the identity, and so any stored
// entry, is unknown until enrolment. A refusal a stored entry might have
// satisfied names the re-enrol-then-set remedy.
func prepareDevice(fs *flag.FlagSet, flags *deviceFlags, who invoker) (config.LocalDevice, error) {
	var d config.LocalDevice
	err := flags.apply(fs, &d, who)
	if err == nil {
		err = d.ValidateSettings(who.goos)
	}
	if errors.Is(err, config.ErrLoginsWithoutSession) || errors.Is(err, config.ErrDesktopWithoutTarget) || errors.Is(err, errNoDefaultLogin) ||
		errors.Is(err, config.ErrRootLoginNotAllowed) || errors.Is(err, config.ErrNotOneOfLogins) {
		return d, errcode.WithRemedy(err, "before enrolment these flags are checked without the device's stored settings: re-enrol without them, then change them with localport set")
	}
	if err != nil {
		return d, err
	}
	if d.FilesRoot != "" {
		if err := config.CheckFilesRoot(d.FilesRoot); err != nil {
			return d, errcode.InvalidArgf("--files-root: %w", err)
		}
	}
	return d, nil
}

// runConfigFile runs every tunnel in a config file.
func runConfigFile(version, path string, noUI, noMux, noInspect, logRequests bool) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	cfg.NoMux = noMux
	cfg.AgentVersion = version
	mode := ui.DetectMode(noUI, os.Stderr)
	cfg.NoInspect = inspectDisabled(mode, noInspect, logRequests)

	a := agent.New(cfg)
	renderer := pickRenderer(mode, a)
	renderer.Banner(version, cfg)
	defer renderer.Shutdown()

	// Stop ends all sessions at once. The renderer shuts down first to
	// restore the terminal before teardown output.
	ctx, stop := signalContext(func() {
		renderer.Shutdown()
		a.Stop()
	})
	defer stop()

	runErr := a.Run(ctx, renderer)
	renderer.Shutdown()
	return runErr
}

// resumesDevices reports whether up's arguments resume enrolled devices
// (up [<device> | --all]) rather than enrol or run a config file: no join
// token and no flag other than --all. A bare up with a token in the
// environment (envToken) enrols.
func resumesDevices(args []string, envToken bool) bool {
	if len(args) == 0 && envToken {
		return false
	}
	for _, a := range args {
		if strings.HasPrefix(a, joinTokenPrefix) {
			return false
		}
		if name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); strings.HasPrefix(a, "-") && name != "all" {
			return false
		}
	}
	return true
}

func usageUp(fs *flag.FlagSet) {
	fmt.Fprintf(os.Stderr, `Usage: localport up <join-token> [--enable terminal,files,desktop] [--logins a,b]
                    [--files-root DIR] [--rdp[=HOST:PORT]] [--vnc[=HOST:PORT]]
                    [--host HOST] [--allow-ports LIST] [--permit-open LIST]
                    [--admin-logins a] [--foreground]
       localport up --config localport.yaml
       %[1]s up [<device> | --all]%[2]s

  Enrol this machine as a fleet device. Create the device in the dashboard,
  which shows the command with a single-use join token. The private key is
  generated here and never leaves the machine. The device's settings go to
  the local config, which only its owner can change (localport set). Running
  up with a new token for an enrolled device replaces its credential and
  resumes it when paused.

  As root (Administrator on Windows), the device is recorded in the
  machine-wide config, and up installs and starts the device service, which
  runs every enrolled device at boot: systemd localport-device.service,
  OpenRC or procd /etc/init.d/localport-device, launchd io.localport.device,
  or the Windows service localport-device. While a root foreground run
  (localport run, up --foreground) serves the devices, up enrols the device
  into that run and installs no service.

  Without root, up asks for it once through sudo, doas, run0 or su (UAC on
  Windows) and runs the same command as root. The join token reaches that
  command over a channel only it can open, never its arguments, and only
  after its checks passed. Without a terminal or any of those tools, up
  stops with exit status 77.

  Without a join token, up resumes a device paused with localport down and
  retries one the agent stopped after a refusal, then reloads the device
  service, or starts it when it is installed and stopped.

  A join token in LOCALPORT_JOIN_TOKEN, or in the file LOCALPORT_JOIN_TOKEN_FILE
  names, such as a Docker secret, works as the argument does and stays out of
  the process list. Only up --foreground leaves it unused while the machine
  holds a device, so a restarted container keeps its device.

  The service runs a copy of localport only root (Administrators) can change.
  up makes it from this binary, wherever that is, and upgrades an older copy;
  localport service --help names the directories.

  --foreground runs the devices in this terminal instead, and is refused
  while the device service or a manual run serves them. As root or
  Administrator it runs every device in the machine-wide config; on Linux and
  macOS it runs them under the agent account, as localport run --system
  does, and --no-mux is not available. up, down and set reach that run
  through its control endpoint.

  Without root, up --foreground records the device in
  $LOCALPORT_HOME/agent.yaml and runs it in this terminal, and --logins may
  name only the user running the command.

  --logins defaults to the user who ran up: when up asked for root itself,
  that account; else $SUDO_USER when set and not root; otherwise the user
  running the command. root only when listed. terminal and files act on this
  machine and are refused with --host. desktop needs --rdp or --vnc.

  --admin-logins names the --logins that may be root or, on Windows, a member
  of Administrators; sessions refuse the others. On Windows, the
  Administrator running up is added when it is one of the logins; name an
  Entra ID account yourself. --admin-logins= refuses them all.

  --config runs every tunnel in a file, which sets them all, so device flags
  are refused beside it:
    localport up --config localport.yaml

Flags:
`, elevatedLocalport(), elevatedNote())
	fs.PrintDefaults()
}

// upFactsWait bounds the wait for the launcher's first check after its start.
const upFactsWait = 10 * time.Second

// printUpFullDiskAccess prints the Full Disk Access step on a Mac whose device
// serves terminals or files. It reads the launcher's status reply, as status
// does: the request socket serves the agent account only. Without facts
// within upFactsWait it prints nothing.
func printUpFullDiskAccess(w io.Writer, goos string, enable []config.Capability) {
	if goos != "darwin" || (!slices.Contains(enable, config.CapabilityTerminal) && !slices.Contains(enable, config.CapabilityFiles)) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), upFactsWait)
	defer cancel()
	for {
		reply, _ := readReply(ctx)
		if reply.Facts != nil && !reply.Facts.CheckedAt.IsZero() {
			printFullDiskAccessStep(w, reply.Facts.Probe.FullDiskAccess)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// printAdminLogins names who may open root or Administrator sessions on d.
func printAdminLogins(d config.LocalDevice) {
	if d.AdminLogins != nil {
		fmt.Fprintf(os.Stderr, "  admins     %s\n", cmp.Or(strings.Join(d.AdminLogins, ","), "none"))
	}
}
