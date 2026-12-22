package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/localport/agent/internal/agent"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/session"
	"github.com/localport/agent/internal/status"
	"github.com/localport/agent/internal/tunnel"
	"github.com/localport/agent/internal/ui"
)

type runFlags struct {
	noUI, noMux, system, asService *bool
	logFile                        *string
}

// newRunFlags is run's flag set, shared by runRun and by root's check that a
// relayed run will serve devices (runRunAsAgent).
func newRunFlags() (*flag.FlagSet, runFlags) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	return fs, runFlags{
		noUI:      fs.Bool("noui", false, "disable the live view and emit plain logs (auto-enabled when stderr is not a TTY)"),
		noMux:     fs.Bool("no-mux", false, "send each inbound connection over its own connection instead of multiplexing them; a device then serves no browser or CLI sessions; not for the device service or as root on Linux and macOS"),
		system:    fs.Bool("system", false, "serve the machine-wide config and credentials (root or an elevated Administrator)"),
		asService: fs.Bool("service", false, "run as the installed device service (implies --system)"),
		logFile:   fs.String("log-file", "", "write stdout and stderr to this file and rotate it (launchd, OpenRC)"),
	}
}

// runServesInForeground reports whether `run` with args gets past its flags
// to serve devices in the foreground: a help request or a flag error ends it
// first, and --service runs as the device service.
func runServesInForeground(args []string) bool {
	fs, f := newRunFlags()
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs.Parse(args) == nil && fs.NArg() == 0 && !*f.asService
}

// runRun runs every device enrolled in the local config. Every generated
// service definition runs it with --service; under the Windows service
// control manager it runs inside the manager's control loop.
func runRun(version string, args []string) error {
	fs, f := newRunFlags()
	fs.SetOutput(os.Stderr)
	fs.Usage = usageRun
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}
	noUI, system, asService, logFile := f.noUI, f.system, f.asService, f.logFile
	if fs.NArg() > 0 {
		usageRun()
		return errExtraArgument.With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(fs.Arg(0))))
	}
	// A foreground run of the system devices must be one up, down and set can
	// reach, which only root's (an elevated Administrator's) is.
	if *system && !*asService && !asAgentChild && !privilegedProcess() {
		return errcode.New(errcode.SystemRunNotPrivileged)
	}
	// As with up: the device service keeps the mux, and a root run serves
	// devices enrolled as root, which --no-mux is not for.
	if *f.noMux && (*asService || asAgentChild) {
		return errcode.New(errcode.NoMuxAsRoot)
	}
	// The agent-host image refuses a container that cannot keep sessions
	// apart from the agent; the agent child's root parent checked already.
	if hostmode.Enabled() && !asAgentChild {
		if err := hostmode.Check(); err != nil {
			return err
		}
	}
	if *logFile != "" {
		// Rotation runs for the life of the process.
		if err := startLogFile(context.Background(), *logFile); err != nil {
			return err
		}
	}

	who := currentInvoker(*system || *asService)
	// Under the Windows service control manager everything, config loading
	// included, runs inside the manager's control loop.
	if underSCM, err := service.RunUnderSCM(version, func(ctx context.Context, running func()) error {
		return runEnrolledDevices(ctx, version, who, *asService, true, false, running)
	}); underSCM || err != nil {
		return err
	}
	return runEnrolledDevices(context.Background(), version, who, *asService, *noUI, *f.noMux, func() {})
}

// runEnrolledDevices serves the local config's devices while holding its
// run.lock, loading the config only once the lock is held. A privileged
// process first checks that only root or Administrators can replace its
// binary. running is called before the run.lock wait. A foreground run stops
// and re-executes on an upgrade trigger (runStop).
func runEnrolledDevices(ctx context.Context, version string, who invoker, asService, noUI, noMux bool, running func()) (retErr error) {
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	if who.privileged {
		exe, err := runningExecutable()
		if err != nil {
			return err
		}
		if err := checkServiceExecutable(exe); err != nil {
			return err
		}
	}
	// Before the run.lock wait: under the Windows service control manager the
	// service then accepts Stop, which ends the wait through ctx.
	running()
	if !who.privileged {
		_, release, err := holdRunLock(ctx, file, "localport run", asService)
		if err != nil {
			return err
		}
		defer func() { retErr = errors.Join(retErr, release()) }()
		devices, home, err := openHeldRun(who, file, asService)
		if err != nil {
			return err
		}
		defer home.custody.close()
		run := newRunStop(ctx, nil)
		defer watchOwnExecutable(run)()
		return run.serve(func(ctx context.Context) error {
			return serveDevicesOn(ctx, version, home, devices, noUI, noMux, nil, nil, nil)
		})
	}
	var release func() error
	if asAgentChild && !asService {
		// Root holds run.lock for this run and passed it (runHeldAsAgent).
		release, err = inheritedRunLock(file)
	} else {
		_, release, err = holdRunLock(ctx, file, "localport run", asService)
	}
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, release()) }()
	if asService {
		return serveHeldDevices(ctx, version, who, file, true, noUI, noMux, nil)
	}
	// The decision to re-execute is made before the control endpoint closes
	// and run.lock is released; the exec runs after both (App.Run).
	run := newRunStop(ctx, nil)
	reloads, stopControl, err := openRunControl(run)
	if err != nil {
		run.close()
		return err
	}
	defer stopControl()
	return run.serve(func(ctx context.Context) error {
		return serveHeldDevices(ctx, version, who, file, false, noUI, noMux, reloads)
	})
}

// openRunControl serves the control endpoint of a foreground run right after
// it takes run.lock: on the socket root passed for the agent child, otherwise
// on one it opens. Upgrade requests go to run. The caller calls stop before
// releasing run.lock. Tests replace it.
var openRunControl = func(run *runStop) (reloads reloadSource, stop func(), err error) {
	var ctl *launcher.ControlListener
	if asAgentChild {
		ctl, err = inheritedControl()
	} else {
		ctl, err = listenControl()
	}
	if err != nil {
		return nil, nil, controlEndpointFailed(err)
	}
	reloads, stop = serveControl(ctl, run)
	return reloads, stop, nil
}

// serveHeldDevices serves the system config's devices for the process holding
// its run.lock, publishing their states to the session launcher and
// reloading the config on each request from reloads: a foreground run's
// control endpoint, or for the service (nil) its manager's SIGHUP or
// parameter change. It subscribes before reading the config, so no request is
// lost: a foreground run answers `starting` only before this point, and the
// service's SIGHUP never takes its default exit.
func serveHeldDevices(ctx context.Context, version string, who invoker, file config.LocalConfigFile, asService, noUI, noMux bool, reloads reloadSource) error {
	if reloads == nil {
		reloads = notifyReload
	}
	sig, stopReloads := reloads()
	defer stopReloads()
	subscribed := func() (<-chan os.Signal, func()) { return sig, func() {} }
	devices, home, err := openHeldRun(who, file, asService)
	if err != nil {
		return err
	}
	defer home.custody.close()
	// Starts after the custody, which carries a run's broker; the publisher
	// and the run's status endpoint stop before run.lock is released.
	stopEndpoint := serveRunStatus(asService)
	defer stopEndpoint()
	board := status.NewBoard(os.Getpid())
	stopPublishing := startPublishing(ctx, board, home.custody.statusOpener())
	defer stopPublishing()
	load := func() ([]config.LocalDevice, error) { return servedDevices(file) }
	return serveDevicesOn(ctx, version, home, devices, noUI, noMux, load, subscribed, board)
}

// openHeldRun starts a run that holds file's run.lock: it reads the served
// devices, opens the invoker's custody and deletes the state of every device
// it does not serve. The caller closes home.custody.
func openHeldRun(who invoker, file config.LocalConfigFile, asService bool) ([]config.LocalDevice, deviceHome, error) {
	devices, err := servedDevices(file)
	if err != nil {
		return nil, deviceHome{}, err
	}
	home, err := who.withCustody(asService)
	if err != nil {
		return nil, deviceHome{}, err
	}
	sweepOrphanState(home.state, devices)
	return devices, home, nil
}

// servedDevices reads file and returns the entries a run serves, at its
// start and on every reload: none marked removing (config.LocalConfig.Serving).
func servedDevices(file config.LocalConfigFile) ([]config.LocalDevice, error) {
	cfg, err := config.LoadLocal(file)
	if err != nil {
		return nil, err
	}
	return cfg.Serving(), nil
}

// deviceHome is where a run's devices keep their credentials (store) and
// the state the run writes (state). custody, set only for a run that serves
// the devices (withCustody), is how they reach their keys.
type deviceHome struct {
	store   *identity.Store
	state   *identity.AgentState
	custody *deviceCustody
}

// deviceCustody connects a run's devices to the holder of their keys: the
// root launcher's monitor for the device service account, or a monitor this
// process serves over its own store. link carries signatures, store requests
// and the watch; sessions carries the SSH connection contexts; watch keeps
// the devices' material current.
type deviceCustody struct {
	link     *launcher.DeviceLinks
	sessions *launcher.SessionMonitors
	watch    *deviceWatch
	// served is the in-process monitor; nil under the launcher.
	served *launcher.InProcess
	// starts starts helpers and answers the probe: the run's own launcher,
	// through the broker, for the agent child of a root foreground run; nil
	// means the installed launcher.
	starts session.Launcher
	// publishStatus publishes through the run's own launcher; nil means the
	// installed launcher's (openStatus).
	publishStatus status.Opener
	// ownerOnly is set when starts runs sessions as this process's user
	// (serveOwnSessions): the devices then admit terminal, ssh and files
	// certificates only from their owner.
	ownerOnly bool
}

// openDeviceCustody opens the custody of home's devices: the launcher's
// monitor when underLauncher, otherwise a monitor served in this process over
// home.store. Tests replace it to serve a privileged run in process.
var openDeviceCustody = func(home deviceHome, underLauncher bool) *deviceCustody {
	open := launcher.DefaultClient().OpenMonitor
	var served *launcher.InProcess
	if !underLauncher {
		served = launcher.ServeInProcess(launcher.NewStoreHolder(home.store, logEventf), logEventf)
		open = served.Open
	}
	return newDeviceCustody(open, served)
}

// newDeviceCustody is the custody whose monitor connections open with open;
// served, when set, is the in-process service the custody closes last.
func newDeviceCustody(open launcher.MonitorOpener, served *launcher.InProcess) *deviceCustody {
	link := launcher.NewDeviceLinks(open)
	return &deviceCustody{link: link, sessions: launcher.NewSessionMonitors(open), watch: startDeviceWatch(link), served: served}
}

// close stops the watch and the monitor connections, which ends a watch in
// flight at once, waits for the watch, then closes the in-process monitor.
func (c *deviceCustody) close() {
	c.watch.close()
	_ = c.sessions.Close()
	_ = c.link.Close()
	c.watch.wait()
	if c.served != nil {
		c.served.Close()
	}
}

// sessionLauncher is the launcher that starts home's helpers: a test's
// (sessionLauncher), else the custody's (deviceCustody.starts); nil is the
// installed launcher's socket.
func (home deviceHome) sessionLauncher() session.Launcher {
	if sessionLauncher != nil || home.custody == nil {
		return sessionLauncher
	}
	return home.custody.starts
}

// withCustody returns the invoker's deviceHome with the custody its devices
// use: the installed launcher's for the device service; the run's own
// launcher, through the inherited broker, for the Unix agent child of a root
// foreground run; in process for an unprivileged run and an Administrator's
// foreground run on Windows. An unprivileged Unix run also starts its helpers
// as its own user. The caller closes the custody.
func (who invoker) withCustody(asService bool) (deviceHome, error) {
	home, err := who.deviceHome()
	if err != nil {
		return deviceHome{}, err
	}
	if asAgentChild && !asService {
		open, starts, err := inheritedBroker()
		if err != nil {
			return deviceHome{}, err
		}
		home.custody = newDeviceCustody(open, nil)
		home.custody.starts = starts
		home.custody.publishStatus = brokeredStatus(starts)
		return home, nil
	}
	home.custody = openDeviceCustody(home, who.privileged && (who.goos != "windows" || asService))
	if !who.privileged {
		file, err := who.localConfigFile()
		if err == nil {
			err = home.custody.serveOwnSessions(file)
		}
		if err != nil {
			home.custody.close()
			return deviceHome{}, err
		}
	}
	return home, nil
}

// deviceHome is the invoker's credential store and agent state directory.
func (who invoker) deviceHome() (deviceHome, error) {
	store, err := who.store()
	if err != nil {
		return deviceHome{}, err
	}
	state, err := who.agentState()
	if err != nil {
		return deviceHome{}, err
	}
	return deviceHome{store: store, state: state}, nil
}

// listenControl is launcher.ListenControl; tests replace it.
var listenControl = launcher.ListenControl

// openStatus publishes to the installed launcher; tests replace it.
var openStatus status.Opener = launcher.DefaultClient().OpenStatus

// statusOpener is how c's run publishes its status: through the run's own
// launcher when it may serve status (publishStatus), else through the installed
// one (openStatus).
func (c *deviceCustody) statusOpener() status.Opener {
	if c.publishStatus != nil {
		return c.publishStatus
	}
	return openStatus
}

// brokeredStatus publishes through broker, the run's own launcher. A refusal
// with CodeStatusElsewhere falls back to the installed launcher;
// CodeStatusPending matches status.ErrEndpointPending; CodeStatusUnavailable
// is RunStatusUnavailable, matching status.ErrEndpointUnavailable.
func brokeredStatus(broker launcher.Client) status.Opener {
	return func(ctx context.Context) (io.ReadWriteCloser, error) {
		conn, err := broker.OpenStatus(ctx)
		switch launcher.CodeOf(err) {
		case launcher.CodeStatusElsewhere:
			return openStatus(ctx)
		case launcher.CodeStatusPending:
			return nil, errors.Join(status.ErrEndpointPending, err)
		case launcher.CodeStatusUnavailable:
			var r *launcher.RefusalError
			errors.As(err, &r)
			return nil, errcode.New(errcode.RunStatusUnavailable).With(status.ErrEndpointUnavailable, strings.Join(r.Messages, "; "))
		}
		return conn, err
	}
}

// startPublishing runs status.Publish for board over open and returns a
// function that stops it and waits until its connection is closed.
func startPublishing(ctx context.Context, board *status.Board, open status.Opener) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		status.Publish(ctx, board, open, logEventf)
	}()
	return func() {
		cancel()
		<-done
	}
}

// sweepOrphanState deletes the agent state directory of every device not in
// devices, finishing a removal whose run ended first, an entry marked
// removing, or one dropped while no run served the config. Callers hold
// run.lock, so no other run writes there. A failure is logged and the next
// start tries again.
func sweepOrphanState(state *identity.AgentState, devices []config.LocalDevice) {
	keep := make([]identity.Ref, len(devices))
	for i, d := range devices {
		keep[i] = d.Identity
	}
	if err := state.RemoveExcept(keep); err != nil {
		logEventf("identity: the state of devices the run does not serve was not deleted: %v", err)
	}
}

// serveDevices is serveDevicesOn without a status board.
func serveDevices(parent context.Context, version string, home deviceHome, devices []config.LocalDevice, noUI, noMux bool, reload func() ([]config.LocalDevice, error)) error {
	return serveDevicesOn(parent, version, home, devices, noUI, noMux, reload, nil, nil)
}

// serveDevicesOn runs devices until a signal or parent ends the run. A device
// whose credential is missing or unreadable is logged and skipped. Without
// reload the run refuses to start when no device can and returns when the
// last one ends; with it (serveHeldDevices) it keeps running with none, and
// each request from reloads (notifyReload when nil) applies the changed
// devices. A device refused for good is marked removed or parked
// (deviceRunner.handleEnd). board, when set, receives each device's state.
func serveDevicesOn(parent context.Context, version string, home deviceHome, devices []config.LocalDevice, noUI, noMux bool, reload func() ([]config.LocalDevice, error), reloads reloadSource, board *status.Board) error {
	// Each line names its own topic (identity, session, reload).
	logEvent := func(line string) { fmt.Fprintf(os.Stderr, "  [event] %s\n", line) }
	cfg := &config.Config{AgentVersion: version, NoMux: noMux}
	var a *agent.Agent
	runner := &deviceRunner{parent: parent, home: home, logEvent: logEvent, served: map[identity.Ref]*servedDevice{},
		after:   retryAfter,
		endWake: make(chan struct{}, 1), board: board, reloads: reloads, fda: tunnel.NewFullDiskAccessState()}
	runner.configured.Store(&devices)
	// The uploader runs only after a is set.
	runner.uploads = openUploader(home.state, runner.isConfigured, func(identifier string) (recording.Client, error) {
		return deviceRecordingClient(a, identifier)
	})
	uploads := runner.uploads
	runner.notices = tunnel.NewClipboardNotices(func(identifier string) (*tunnel.ClipboardClient, error) {
		return deviceClipboardClient(a, identifier)
	})
	// With noMux no session runs, so the launcher is not probed.
	runner.probed, runner.noMux = noMux, noMux
	defer func() {
		for _, s := range runner.served {
			s.end()
		}
	}()
	for _, d := range devices {
		if spec, ok := runner.build(d, 0); ok {
			cfg.Devices = append(cfg.Devices, spec)
		}
	}
	runner.storeConfigured(devices)
	// The run.lock holder (reload set) idles with no device to run, until a
	// reload starts one or the run stops.
	if len(cfg.Devices) == 0 && reload == nil {
		return errNoDeviceStarts
	}

	mode := ui.DetectMode(noUI, os.Stderr)
	cfg.NoInspect = inspectDisabled(mode, false, false)
	a = agent.New(cfg)
	a.KeepIdle = reload != nil
	a.OnDeviceEnd = func(t *tunnel.Tunnel, err error) {
		runner.queueEnd(deviceEnd{identifier: t.Identity(), tunnel: t, err: err})
	}
	renderer := pickRenderer(mode, a)
	renderer.Banner(version, cfg)
	warnNoPortCeiling(renderer, cfg.Devices)
	defer renderer.Shutdown()

	ctx, stop := signalContext(func() {
		renderer.Shutdown()
		a.Stop()
	})
	defer stop()
	stopWithParent := context.AfterFunc(parent, func() {
		renderer.Shutdown()
		a.Stop()
		stop()
	})
	defer stopWithParent()

	// The uploader and the clipboard notice senders outlive the devices: they
	// stop after a.Run returns, so the final segments and notices of the
	// sessions the devices end are handed over first.
	var outliving []func(context.Context)
	if uploads != nil {
		outliving = append(outliving, uploads.Run)
	}
	outliving = append(outliving, runner.notices.Run)
	stopOutliving := runOutliving(outliving...)
	defer stopOutliving()
	var renewing sync.WaitGroup
	for _, s := range runner.served {
		s.start()
	}
	renewing.Go(func() { runner.watchReload(ctx, a, reload) })
	if devicesRunning != nil {
		devicesRunning()
	}
	if runnerServing != nil {
		runnerServing(runner, a)
	}
	runErr := a.Run(ctx, renderer)
	// Every device has stopped; end the reload, renewal and key refresh loops.
	stop()
	renewing.Wait()
	// Ends queued as the last tunnels stopped still mark removed or park.
	runner.handleEnds(a)
	for _, s := range runner.served {
		s.end()
	}
	runner.served = nil
	stopOutliving()
	renderer.Shutdown()
	// An edge refusal prints as its message and code (errcode.Render).
	return runErr
}

// runOutliving runs each of runs on its own goroutine and returns a stop that
// cancels them and waits for all to return.
func runOutliving(runs ...func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, run := range runs {
		wg.Go(func() { run(ctx) })
	}
	return func() {
		cancel()
		wg.Wait()
	}
}

// errNoDeviceStarts means every listed device was skipped.
var errNoDeviceStarts = errcode.New(errcode.NoDeviceStarts)

// resolveEdge is the edge address of a device's region; tests point it at a
// local address so a served device dials no real edge.
var resolveEdge = config.ResolveEdge

// devicesRunning, set by tests, runs once the loops that outlive the devices
// have started, just before the devices run.
var devicesRunning func()

// runnerServing, set by tests to queue device ends, receives the runner and
// agent at the same point.
var runnerServing func(*deviceRunner, *agent.Agent)

// startedEnrolment is the enrolment (identity.Meta.Enrolment) of the
// material device was last seen with, "" before any.
func startedEnrolment(device *identity.HeldDevice) string {
	if m := device.Latest(); m != nil {
		return m.Current.Meta.Enrolment
	}
	return ""
}

// deviceSpec builds the runtime spec of one enrolled device from its local
// config entry, its credential in its holder and the launcher probe.
func deviceSpec(device *identity.HeldDevice, d config.LocalDevice, probe sessionProbe, logEvent func(string)) (spec config.DeviceSpec, err error) {
	material, err := device.Material()
	if err != nil {
		return config.DeviceSpec{}, fmt.Errorf("device %s: %w", d.Identity, err)
	}
	m := material.Current
	if m.Meta.Device == nil {
		return config.DeviceSpec{}, fmt.Errorf("device %s: the stored credential is not a device credential", d.Identity)
	}
	host := d.Host
	if host == "" {
		host = config.DefaultDeviceHost
	}
	capabilities := make([]string, len(d.Enable))
	for i, c := range d.Enable {
		capabilities[i] = string(c)
	}
	var desktop []string
	var vncTarget, rdpTarget string
	if slices.Contains(d.Enable, config.CapabilityDesktop) {
		for _, target := range []struct{ kind, value string }{{"rdp", d.RDP}, {"vnc", d.VNC}} {
			if target.value != "" {
				desktop = append(desktop, target.kind)
			}
		}
		vncTarget, rdpTarget = d.VNC, d.RDP
	}
	// The edge names the device by the prefix in its certificate; the
	// client name only labels it in this agent's output.
	_, prefix, _ := strings.Cut(d.Identity.Identity, ".")
	logins := d.Logins
	if d.SessionAccount && d.UsesLogins() {
		// The session mint checks the login against the reported list.
		logins = []string{launcher.SessionAccount}
	}
	spec = config.DeviceSpec{
		Name:           prefix,
		Identity:       d.Identity.Identity,
		Host:           host,
		Edge:           resolveEdge(m.Meta.Device.Region),
		AllowPorts:     d.AllowPorts,
		Credential:     identity.NewDeviceRegistrar(device, logEvent),
		Capabilities:   capabilities,
		Logins:         logins,
		PasswordLogins: d.PasswordLogins,
		Desktop:        desktop,
		VNCTarget:      vncTarget,
		RDPTarget:      rdpTarget,
		SessionAccount: d.SessionAccount,
		AllowRootLogin: len(d.AdminLogins) > 0,
	}
	if d.UsesLogins() {
		spec.SessionAuth = probe.sessionAuth
	}
	return spec, nil
}

// deviceSessionState holds a device's sessions lock while it serves sessions.
// loginsRefused, when set, is why its terminal, files and forwarding sessions
// are off while desktop sessions run.
type deviceSessionState struct {
	lock          *session.SessionsLock
	loginsRefused error
}

// sessionAccountCheck is checkSessionAccount; a test replaces it.
var sessionAccountCheck = checkSessionAccount

// loginCapabilities are the session kinds the session launcher runs.
var loginCapabilities = []string{
	string(config.CapabilityTerminal), string(config.CapabilityFiles), string(config.CapabilityForwarding),
}

// deviceSessions sets spec's HintRevoked hook and, when the device enables a
// session capability, its session server. The server binds certificates to,
// and uses as SSH host key, the last acknowledged registration's certificate,
// never the stored one, which lags a renewal until it is promoted. Its key
// set is the one deviceSpec read, so a revocation hint in the first
// RegisterAck finds it. It returns nil state when no server is set, and an
// error, leaving sessions off, when another process holds the identity's
// sessions lock or the device has logins, no desktop, and this process is not
// an account the session launcher serves. With desktop it drops the login
// kinds from spec instead and reports why in the state.
func deviceSessions(home deviceHome, device *identity.HeldDevice, spec *config.DeviceSpec, uploads *recording.Uploader, notices *tunnel.ClipboardNotices, logEvent func(string)) (*deviceSessionState, error) {
	ref, keys := device.Ref(), device.Keys()
	spec.HintRevoked = hintRevoked(device, logEvent)
	if len(spec.Capabilities) == 0 || spec.Credential == nil {
		return nil, nil
	}
	var loginsRefused error
	// A test's launcher replaces the one whose account check this mirrors.
	if sessionLauncher == nil && len(spec.Logins) > 0 {
		if err := sessionAccountCheck(); err != nil {
			if !slices.Contains(spec.Capabilities, string(config.CapabilityDesktop)) {
				return nil, err
			}
			// Desktop sessions need no launcher: serve them alone.
			spec.Capabilities = slices.DeleteFunc(spec.Capabilities, func(c string) bool {
				return slices.Contains(loginCapabilities, c)
			})
			spec.Logins, spec.PasswordLogins, spec.SessionAuth = nil, nil, ""
			loginsRefused = err
		}
	}
	// The sessions lock lives in the identity's agent state directory.
	lockDir, err := home.state.EnsureIdentityDir(ref)
	var lock *session.SessionsLock
	if err == nil {
		lock, err = session.LockSessions(lockDir)
	}
	if err != nil {
		return nil, err
	}
	// Claimed under the sessions lock for the enrolment deviceSpec read: a
	// directory of another enrolment is reset, so a re-enrolled device never
	// serves the previous enrolment's pins.
	if _, err := home.state.ClaimIdentityDir(context.Background(), ref, startedEnrolment(device), session.SessionsLockFile); err != nil {
		_ = lock.Close()
		return nil, err
	}
	// A device ref always has a pin store; without one every desktop
	// handshake that needs it ends desktop_key_unavailable.
	var desktopKeys session.DesktopKeys
	if pins, err := home.state.DesktopPins(ref); err == nil {
		desktopKeys = pins
	} else {
		logEvent(fmt.Sprintf("identity: no desktop key store for %s: %s", ref, errcode.Line(err)))
	}
	spec.RecordingAnswers = &recording.AnswerKeys{Team: ref.Team, ReceiptKey: keys.ReceiptKey, Refresh: device.RefreshKeys}
	sessions := home.custody.sessions
	spec.SessionHandler = session.NewServer(session.ServerConfig{
		Prefix:      spec.Name,
		Certificate: spec.Credential.RegisteredCertificate,
		OpenContext: func(leaf *x509.Certificate) (session.HostContext, error) {
			c, err := sessions.OpenContext(leaf)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		CAKeys:         keys.CAKeys,
		RefreshKeys:    device.RefreshKeys,
		RecordingKey:   keys.RecordingKey,
		Capabilities:   spec.Capabilities,
		Logins:         spec.Logins,
		PasswordLogins: spec.PasswordLogins,
		Desktop:        spec.Desktop,
		VNCTarget:      spec.VNCTarget,
		RDPTarget:      spec.RDPTarget,
		DesktopKeys:    desktopKeys,
		OnEvent:        logEvent,
		OnClipboard:    clipboardReporter(notices, ref.Identity),
		Uploader:       uploads,
		Identifier:     ref.Identity,
		Device:         ref.String(),
		Launcher:       home.sessionLauncher(),
		OwnerOnly:      home.custody != nil && home.custody.ownerOnly,
		// nil-safe: a device without logins has no state.
		OnFullDiskAccess: spec.FullDiskAccess.Set,
	})
	spec.ClipboardNotices = notices
	return &deviceSessionState{lock: lock, loginsRefused: loginsRefused}, nil
}

// clipboardReporter queues a device's clipboard decisions on notices; nil
// when notices is nil.
func clipboardReporter(notices *tunnel.ClipboardNotices, identifier string) func(session.ClipboardDecision) {
	if notices == nil {
		return nil
	}
	return func(d session.ClipboardDecision) { notices.Note(identifier, tunnel.ClipboardNotice(d)) }
}

// hintRevoked returns the HintRevoked hook of one device: the revoked key ids
// the edge sends become hints in the holder, which fetches keys early when it
// held one of them.
func hintRevoked(device *identity.HeldDevice, logEvent func(string)) func([]string) {
	return func(kids []string) {
		if _, err := device.Hint(kids); err != nil {
			logEvent(fmt.Sprintf("identity: ignored the revoked session key ids the edge sent: %v", err))
		}
	}
}

// openUploader opens the recording spool in the agent state directory, logs
// each entry the scan dropped, and returns the uploader with the spool's
// entries queued for resume. It returns nil, logged, when the spool cannot be
// opened: Best effort sessions then run unrecorded and Strict sessions are
// refused with recording_unavailable.
func openUploader(state *identity.AgentState, configured func(identifier string) bool, client func(string) (recording.Client, error)) *recording.Uploader {
	base, dir, follow := state.Spool()
	spool, scan, err := recording.OpenSpool(base, dir, follow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  recording disabled: %s\n", userText(err))
		return nil
	}
	for _, d := range scan.Dropped {
		slog.Warn("recording spool entry dropped", slog.String("recording", d.ID), slog.String("path", d.Path), slog.Any("error", d.Err))
	}
	u := recording.NewUploader(recording.UploaderConfig{
		Spool:      spool,
		Client:     client,
		Configured: configured,
	})
	u.Resume(scan)
	return u
}

// deviceRecordingClient returns the recording client of the running device
// tunnel of identifier, or recording.ErrNoSessionMux when identifier has no
// running device tunnel.
func deviceRecordingClient(a *agent.Agent, identifier string) (recording.Client, error) {
	t := deviceTunnel(a.Tunnels(), identifier)
	if t == nil {
		return nil, recording.ErrNoSessionMux
	}
	c, err := t.RecordingClient()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// deviceClipboardClient returns the clipboard notice client of the running
// device tunnel of identifier, or tunnel.ErrNoClipboardClient.
func deviceClipboardClient(a *agent.Agent, identifier string) (*tunnel.ClipboardClient, error) {
	t := deviceTunnel(a.Tunnels(), identifier)
	if t == nil {
		return nil, tunnel.ErrNoClipboardClient
	}
	return t.ClipboardClient()
}

// deviceTunnel returns the device tunnel in tunnels whose identity is
// identifier, or nil. Labels hold only the prefix, which repeats across fleets.
func deviceTunnel(tunnels []*tunnel.Tunnel, identifier string) *tunnel.Tunnel {
	for _, t := range tunnels {
		if t.IsDevice() && t.Identity() == identifier {
			return t
		}
	}
	return nil
}

func usageRun() {
	fmt.Fprint(os.Stderr, `Usage: localport run [--noui] [--no-mux] [--system | --service] [--log-file PATH]

  Run every device enrolled on this machine, as listed in the local config:
  /etc/localport-device/agent.yaml (Linux), /Library/Application Support/
  localport-device/agent.yaml (macOS) or %ProgramData%\localport-device\
  agent.yaml (Windows) as root or Administrator, otherwise
  $LOCALPORT_HOME/agent.yaml (default ~/.localport/agent.yaml). Credentials
  live in the identity directory beside it and renew themselves. A device
  whose credential is missing or unreadable is skipped.

  As root (Administrator) only one process serves the machine-wide devices:
  run holds run.lock in the config directory and is refused when another
  process still holds it after a second. The device service runs it with
  --service. The binary must be replaceable only by root or Administrators.

Flags:
  --noui      disable the live view and emit plain logs
  --no-mux    send each inbound connection over its own connection; the
              devices then serve no browser or CLI sessions. Refused with
              --service and as root on Linux and macOS (AG157)
  --system    serve the machine-wide config and credentials; needs root or an
              elevated Administrator (AG159 otherwise)
  --service   run as the installed device service: implies --system, and
              waits for run.lock while a restarting service stops or a
              foreground run serves the devices, then serves them
  --log-file  write stdout and stderr to PATH and rotate it by size (Linux
              and macOS; the launchd and OpenRC definitions pass it)

  With --service on Linux and macOS, SIGHUP (the service manager's reload)
  re-reads the local config and restarts only the devices whose entry
  changed, was added or was removed; their open sessions end with
  config_changed. A config that fails to load keeps the running devices.
  A privileged run without --service reloads the same way when up, down or
  set asks it through its control endpoint (root or elevated Administrators
  only), and keeps running with no device to serve.
`)
}
