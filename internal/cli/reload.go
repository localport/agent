package cli

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/localport/agent/internal/agent"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/session"
	"github.com/localport/agent/internal/status"
	"github.com/localport/agent/internal/tunnel"
)

// reloadSessionWait bounds how long a reload waits for the changed devices'
// sessions to end, for all devices together, before it stops their tunnels.
const reloadSessionWait = 5 * time.Second

// endSessionsForReload ends a changed device's sessions with config_changed;
// tests replace it.
var endSessionsForReload = (*session.Server).ShutdownConfigChanged

// forceCloseSessions closes the connections a reload's wait left running
// (session.Server.ForceClose); tests replace it.
var forceCloseSessions = (*session.Server).ForceClose

// forceCloseWait bounds the wait for a device's sessions after
// forceCloseSessions; tests replace it.
var forceCloseWait = session.ForcedEndBound

// buildDeviceSpec is deviceSpec; tests replace it.
var buildDeviceSpec = deviceSpec

// retryAfter schedules a device retry (deviceRunner.after) and returns its
// stop; tests replace it.
var retryAfter = func(d time.Duration, f func()) (stop func() bool) { return time.AfterFunc(d, f).Stop }

// servedDevice is the run's state for one configured device.
type servedDevice struct {
	local config.LocalDevice
	// paused marks an entry `localport down` paused, removed a device refused
	// with a removal code (its registration is retried by retry, a reload,
	// `up` or a restart), parked a device refused for a reason only a reload,
	// `up` or a restart retries; code is the refusal behind removed or parked,
	// which may be empty. None of them runs a tunnel.
	paused  bool
	removed bool
	parked  bool
	code    string
	// launcherWait marks an entry whose credential read found no session
	// launcher, which starts after the agent or restarts; retry builds it again.
	launcherWait  bool
	launcherWaits int
	// removals counts the consecutive removal refusals of this entry with no
	// registration between them; it sets the next retry's delay. registered
	// is set once this run of the device registered with its edge.
	removals   int
	registered atomic.Bool
	// retry stops the pending retry of a removed or launcher-waiting device.
	retry    func() bool
	sessions *session.Server
	lock     *session.SessionsLock
	// watch drives device's renewal and key refresh from start to end.
	// servesSessions tells it to serve the device's sessions; onRemoved
	// receives a removal refusal the holder reports.
	device         *identity.HeldDevice
	watch          *deviceWatch
	servesSessions bool
	onRemoved      func(*identity.RemovedError)
	// enrolment is the credential's enrolment (identity.Meta.Enrolment) the
	// device was built with; onReplaced receives another one the watch sees.
	enrolment  string
	onReplaced func(enrolment string)
}

// start adds the device to the run's watch.
func (s *servedDevice) start() {
	if s.watch != nil && s.device != nil {
		s.watch.add(s.device, s.servesSessions, s.enrolment, s.onRemoved, s.onReplaced)
	}
}

// end cancels the device's pending retry, takes it out of the watch and
// releases its sessions lock after the tunnel stopped. Repeat calls do nothing.
func (s *servedDevice) end() {
	if s.retry != nil {
		s.retry()
	}
	if s.watch != nil && s.device != nil {
		s.watch.remove(s.device.Ref())
	}
	_ = s.lock.Close()
}

// deviceRunner builds and tracks the served devices of one serveDevices call.
// served is owned by the goroutine that builds the devices, then by the reload loop.
type deviceRunner struct {
	parent context.Context
	// home is the run's store, state directory and custody.
	home     deviceHome
	uploads  *recording.Uploader
	notices  *tunnel.ClipboardNotices
	logEvent func(string)
	probe    sessionProbe
	probed   bool
	// fda, shared by the devices with logins, holds the launcher's latest Full
	// Disk Access reading from a probe or session response; nil reports none.
	fda *tunnel.FullDiskAccessState
	// noMux keeps the launcher unprobed: no session runs.
	noMux  bool
	served map[identity.Ref]*servedDevice
	// configured is the config's device list, which the uploader accepts
	// recordings for; a removed device keeps its recordings.
	configured atomic.Pointer[[]config.LocalDevice]
	// board receives each device's state for the status endpoint; nil publishes none.
	board *status.Board
	// reloads subscribes to the run's reload requests; nil is notifyReload.
	reloads reloadSource

	// after runs f once d has passed and returns its stop function
	// (time.AfterFunc); tests replace it.
	after func(d time.Duration, f func()) (stop func() bool)

	// ends queues device ends for the owner goroutine; endWake signals it.
	endsMu  sync.Mutex
	ends    []deviceEnd
	endWake chan struct{}
}

// deviceEnd is an event for the owner goroutine: a tunnel's end, a removal
// refusal from renewal or key refresh (tunnel nil), a due retry of a removed
// or launcher-waiting device (retry), or a re-enrolled credential (replaced).
type deviceEnd struct {
	identifier string
	tunnel     *tunnel.Tunnel
	err        error
	retry      *servedDevice
	replaced   *servedDevice
	enrolment  string
}

// build returns the runtime spec of d and records its served state. A device
// that cannot start is logged and skipped (ok false); one whose credential read
// found no launcher waits for it. waits counts the earlier launcher waits.
func (r *deviceRunner) build(d config.LocalDevice, waits int) (spec config.DeviceSpec, ok bool) {
	if d.Paused {
		r.served[d.Identity] = &servedDevice{local: d, paused: true}
		r.publish(d.Identity, status.StatePaused, "")
		fmt.Fprintf(os.Stderr, "  skipped: %s is paused; resume it %s\n", d.Identity, elevatedCommand("up"))
		return config.DeviceSpec{}, false
	}
	if !r.probed && d.UsesLogins() {
		r.probe, r.probed = probeLauncher(r.parent, r.home.custody.starts, r.logEvent), true
		r.fda.Set(r.probe.fullDiskAccess)
	}
	device := identity.NewHeldDevice(r.home.custody.link, d.Identity)
	spec, err := buildDeviceSpec(device, d, r.probe, r.logEvent)
	if errors.Is(err, launcher.ErrUnavailable) {
		r.waitForLauncher(d, waits, err)
		return config.DeviceSpec{}, false
	}
	if err != nil {
		// err names the device.
		fmt.Fprintf(os.Stderr, "  skipped: %s\n", userText(err))
		return config.DeviceSpec{}, false
	}
	if d.UsesLogins() {
		spec.FullDiskAccess = r.fda
	}
	served := &servedDevice{local: d, device: device, watch: r.home.custody.watch,
		enrolment: startedEnrolment(device),
		onRemoved: func(err *identity.RemovedError) {
			r.queueEnd(deviceEnd{identifier: d.Identity.Identity, err: err})
		}}
	served.onReplaced = func(enrolment string) {
		r.queueEnd(deviceEnd{identifier: d.Identity.Identity, replaced: served, enrolment: enrolment})
	}
	state, err := deviceSessions(r.home, device, &spec, r.uploads, r.notices, r.logEvent)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  device %s: sessions disabled: %s\n", d.Identity, userText(err))
	} else if state != nil {
		served.lock, served.servesSessions = state.lock, true
		served.sessions, _ = spec.SessionHandler.(*session.Server)
	}
	identifier := d.Identity.Identity
	spec.OnStatus = func(st tunnel.Status) {
		if st.State == tunnel.StateActive {
			served.registered.Store(true)
		}
		r.publishTunnel(identifier, st)
	}
	if r.uploads != nil {
		spec.FlushRecordings = func(ctx context.Context) { _ = r.uploads.Flush(ctx, identifier) }
	}
	r.served[d.Identity] = served
	r.publish(d.Identity, status.StateConnecting, "")
	return spec, true
}

// reload applies devices, the re-read local config. A device whose entry
// changed or is gone ends its sessions with config_changed and stops its
// tunnel; changed and added devices then start, unchanged ones keep running.
//
// The run owns a gone device's state: its status row reads removing while its
// sessions drain, then the run deletes its state directory and only then the
// row, which identity remove waits for before deleting the credential. When
// sessions outlive the force close, the row stays removing and the next start
// deletes the directory. Reloads run one at a time on the owner goroutine, so
// a device added again under the same identity starts after the row is gone.
func (r *deviceRunner) reload(ctx context.Context, a *agent.Agent, devices []config.LocalDevice) {
	// Full Disk Access or the launcher may have changed since the last probe.
	r.probed = r.noMux
	next := make(map[identity.Ref]config.LocalDevice, len(devices))
	for _, d := range devices {
		next[d.Identity] = d
	}
	var stop []*tunnel.Tunnel
	var ended []*servedDevice
	var gone []identity.Ref
	// undrained holds the devices whose sessions outlived the force close.
	var undrainedMu sync.Mutex
	undrained := map[identity.Ref]bool{}
	// Sessions drain concurrently under one bound, so a reload waits
	// reloadSessionWait at most, not per device.
	waitCtx, cancelWait := context.WithTimeout(ctx, reloadSessionWait)
	var draining sync.WaitGroup
	for ref, s := range r.served {
		// A parked, removed or launcher-waiting device is retried at once.
		if d, ok := next[ref]; ok && d.Equal(s.local) && !s.parked && !s.removed && !s.launcherWait {
			continue
		}
		if _, ok := next[ref]; !ok {
			gone = append(gone, ref)
			r.publish(ref, status.StateRemoving, "")
		}
		if s.sessions != nil {
			draining.Go(func() {
				if !r.drainSessions(ctx, ref, s.sessions, waitCtx) {
					undrainedMu.Lock()
					undrained[ref] = true
					undrainedMu.Unlock()
				}
			})
		}
		if t := deviceTunnel(a.Tunnels(), ref.Identity); t != nil {
			stop = append(stop, t)
		}
		ended = append(ended, s)
		delete(r.served, ref)
	}
	draining.Wait()
	cancelWait()
	var added []config.LocalDevice
	for _, d := range devices {
		if _, ok := r.served[d.Identity]; !ok {
			added = append(added, d)
		}
	}
	if len(stop) == 0 && len(ended) == 0 && len(added) == 0 {
		r.logEvent("reload: no device changed")
		return
	}
	r.storeConfigured(devices)
	started, err := a.Apply(stop, func() []config.DeviceSpec {
		for _, s := range ended {
			s.end()
		}
		specs := make([]config.DeviceSpec, 0, len(added))
		for _, d := range added {
			spec, ok := r.build(d, 0)
			if !ok {
				continue
			}
			r.served[d.Identity].start()
			specs = append(specs, spec)
		}
		return specs
	})
	if err != nil {
		r.logEvent(fmt.Sprintf("reload: %v", err))
		return
	}
	for _, ref := range gone {
		if undrained[ref] {
			continue
		}
		if err := r.home.state.Remove(ref); err != nil {
			r.logEvent(fmt.Sprintf("reload: %s is not served; its state was not deleted, so it stays removing until the next start: %v", ref, err))
			continue
		}
		if r.board != nil {
			r.board.Remove(ref.Identity)
		}
	}
	// started leaves out added devices that are paused or failed to build.
	r.logEvent(fmt.Sprintf("reload: stopped %d device(s), started %d", len(ended), len(started)))
}

// drainSessions ends srv's sessions with config_changed within waitCtx, then
// force-closes the rest and waits forceCloseWait more. It reports whether all
// ended. When the run's ctx ends first it forces nothing and reports false,
// leaving the sessions to the run's shutdown.
func (r *deviceRunner) drainSessions(ctx context.Context, ref identity.Ref, srv *session.Server, waitCtx context.Context) bool {
	if endSessionsForReload(srv, waitCtx) == nil {
		return true
	}
	if ctx.Err() != nil {
		// The next start's sweep deletes the state.
		return false
	}
	r.logEvent(fmt.Sprintf("reload: the sessions of %s did not end within %v; closing their connections", ref, reloadSessionWait))
	forceCloseSessions(srv)
	forceCtx, cancel := context.WithTimeout(ctx, forceCloseWait)
	defer cancel()
	if err := endSessionsForReload(srv, forceCtx); err != nil {
		r.logEvent(fmt.Sprintf("reload: defect: the sessions of %s did not end %v after their connections were closed: %v", ref, forceCloseWait, err))
		return false
	}
	return true
}

// storeConfigured sets the device list the uploader accepts recordings for.
func (r *deviceRunner) storeConfigured(devices []config.LocalDevice) {
	kept := slices.Clone(devices)
	r.configured.Store(&kept)
}

// publish sets the board row of ref.
func (r *deviceRunner) publish(ref identity.Ref, state, code string) {
	if r.board != nil {
		r.board.Set(status.Device{Identity: ref.Identity, State: state, Code: code, Since: time.Now().UTC()})
	}
}

// publishTunnel sets the board row of a running device tunnel. A stopped
// tunnel publishes nothing: its end decides the row.
func (r *deviceRunner) publishTunnel(identifier string, st tunnel.Status) {
	if r.board == nil {
		return
	}
	row := status.Device{Identity: identifier, Since: st.Since.UTC()}
	switch st.State {
	case tunnel.StateActive:
		row.State = status.StateRunning
	case tunnel.StateDraining:
		row.State = status.StateDraining
	case tunnel.StateWaiting:
		row.State, row.Code = status.StateWaiting, st.Code
		if st.Code == identity.CodeDeviceDisabled {
			row.State = status.StateDisconnected
		}
		next := st.NextRetry.UTC()
		row.NextRetry = &next
	case tunnel.StateStopped:
		return
	default:
		row.State = status.StateConnecting
	}
	r.board.SetLive(row)
}

// queueEnd hands ev to the owner goroutine. It never blocks: it runs on
// tunnel, renewal and key refresh goroutines that handleEnd waits for.
func (r *deviceRunner) queueEnd(ev deviceEnd) {
	r.endsMu.Lock()
	r.ends = append(r.ends, ev)
	r.endsMu.Unlock()
	select {
	case r.endWake <- struct{}{}:
	default:
	}
}

// handleEnds runs handleEnd for every queued end. Owner goroutine only.
func (r *deviceRunner) handleEnds(a *agent.Agent) {
	r.endsMu.Lock()
	ends := r.ends
	r.ends = nil
	r.endsMu.Unlock()
	for _, ev := range ends {
		r.handleEnd(a, ev)
	}
}

// handleEnd handles one queued event. A retry or replaced event rebuilds the
// device. An end stops the device's tunnel and loops and releases its sessions
// lock; a removal refusal (SE018, SE041) then marks it removed and schedules a
// registration retry on the hibernation backoff, and any other refusal parks
// it. The credential and sealed recordings stay. A stale event, for a tunnel a
// reload replaced or a device ended or rebuilt since, does nothing.
func (r *deviceRunner) handleEnd(a *agent.Agent, ev deviceEnd) {
	ref, s := r.servedByIdentifier(ev.identifier)
	if ev.retry != nil {
		if s == ev.retry && (s.removed || s.launcherWait) {
			r.retryEntry(a, ref, s)
		}
		return
	}
	if ev.replaced != nil {
		// A reload or retry since then built the device on the new credential.
		if s == ev.replaced && s.enrolment != ev.enrolment && !s.paused {
			r.replaceEntry(a, ref, s)
		}
		return
	}
	if s == nil || s.paused || s.removed || s.parked || s.launcherWait {
		return
	}
	current := deviceTunnel(a.Tunnels(), ev.identifier)
	if ev.tunnel != nil && current != ev.tunnel {
		return
	}
	code, serial, removed := endAction(ev.err)
	if current != nil {
		// Stops the tunnel and waits for it. Once Run returned, none is left.
		_, _ = a.Apply([]*tunnel.Tunnel{current}, nil)
	}
	s.end()
	if errors.Is(ev.err, identity.ErrExpiredNotRenewed) {
		// Parked as any refusal, but only a new enrolment serves it again.
		if apiErr, ok := errors.AsType[*identity.APIError](ev.err); ok {
			code = apiErr.Code
		}
		s.parked, s.code = true, code
		r.logEvent(fmt.Sprintf("device %s: its certificate expired and its renewal was refused (%s); stopped, its credential and recordings are kept; enrol it again %s",
			ref, code, elevatedCommand("up <join-token>")))
		r.publish(ref, status.StateExpired, code)
		return
	}
	if !removed {
		s.parked, s.code = true, code
		r.logEvent(fmt.Sprintf("device %s: stopped until a reload, `localport up` or a restart: %v", ref, ev.err))
		r.publish(ref, status.StateParked, code)
		return
	}
	attempt := s.removals
	if s.registered.Load() {
		attempt = 0
	}
	delay := identity.RemovedRetryDelay(attempt)
	s.removed, s.code, s.removals = true, code, attempt+1
	s.retry = r.after(delay, func() { r.queueEnd(deviceEnd{identifier: ev.identifier, retry: s}) })
	r.logEvent(fmt.Sprintf("device %s: certificate %s refused with %s (removed or enrolled again); stopped, its credential and recordings are kept. Registration is retried in %v; to replace the credential, enrol it again %s",
		ref, serial, code, delay.Round(time.Second), elevatedCommand("up <join-token>")))
	if r.board != nil {
		retry := time.Now().Add(delay).UTC()
		r.board.Set(status.Device{Identity: ref.Identity, State: status.StateRemoved, Code: code, Since: time.Now().UTC(), NextRetry: &retry})
	}
}

// replaceEntry restarts device s on its re-enrolled credential, whatever its
// state: its sessions end with config_changed within reloadSessionWait, its
// tunnel stops and it is built again. The build claims its state directory for
// the new enrolment, which resets the old enrolment's pins.
func (r *deviceRunner) replaceEntry(a *agent.Agent, ref identity.Ref, s *servedDevice) {
	r.logEvent(fmt.Sprintf("device %s: enrolled again; restarting it on its new credential", ref))
	if s.sessions != nil {
		ctx, cancel := context.WithTimeout(r.parent, reloadSessionWait)
		if err := endSessionsForReload(s.sessions, ctx); err != nil {
			r.logEvent(fmt.Sprintf("device %s: its sessions did not end in time: %v", ref, err))
		}
		cancel()
	}
	if t := deviceTunnel(a.Tunnels(), ref.Identity); t != nil {
		_, _ = a.Apply([]*tunnel.Tunnel{t}, nil)
	}
	// The new credential starts with no removal history.
	s.removed, s.parked, s.launcherWait, s.removals, s.launcherWaits = false, false, false, 0, 0
	r.retryEntry(a, ref, s)
}

// retryEntry builds removed or launcher-waiting device s again and starts it,
// carrying its removal count into the new run. A build that waits for the
// launcher again counts one more wait.
func (r *deviceRunner) retryEntry(a *agent.Agent, ref identity.Ref, s *servedDevice) {
	s.end()
	delete(r.served, ref)
	if s.removed {
		r.logEvent(fmt.Sprintf("device %s: retrying its registration after %s", ref, s.code))
	}
	_, err := a.Apply(nil, func() []config.DeviceSpec {
		spec, ok := r.build(s.local, s.launcherWaits)
		if !ok {
			return nil
		}
		next := r.served[ref]
		next.removals = s.removals
		next.start()
		return []config.DeviceSpec{spec}
	})
	if err != nil {
		r.logEvent(fmt.Sprintf("device %s: %v", ref, err))
	}
}

// launcherRetryFirst and launcherRetryMax bound the delay before a device
// whose credential read found no launcher is built again: 1 s doubling to
// 30 s, each delay in its upper quarter.
const (
	launcherRetryFirst = time.Second
	launcherRetryMax   = 30 * time.Second
)

// launcherRetryDelay is the delay before launcher wait attempt (0-based).
func launcherRetryDelay(attempt int) time.Duration {
	d := launcherRetryMax
	if attempt < 5 {
		d = min(launcherRetryFirst<<attempt, launcherRetryMax)
	}
	return d - rand.N(d/4)
}

// waitForLauncher records d as waiting for the launcher, publishes it and
// schedules its retry, which a reload or the run's end cancels. err is the
// failed credential read and names the device; waits counts earlier waits.
func (r *deviceRunner) waitForLauncher(d config.LocalDevice, waits int, err error) {
	delay := launcherRetryDelay(waits)
	s := &servedDevice{local: d, launcherWait: true, launcherWaits: waits + 1}
	s.retry = r.after(delay, func() { r.queueEnd(deviceEnd{identifier: d.Identity.Identity, retry: s}) })
	r.served[d.Identity] = s
	if waits == 0 {
		r.logEvent(fmt.Sprintf("%v; waiting for the session launcher, retrying in %v", err, delay.Round(time.Second)))
	}
	if r.board != nil {
		retry := time.Now().Add(delay).UTC()
		r.board.Set(status.Device{Identity: d.Identity.Identity, State: status.StateWaiting, Since: time.Now().UTC(), NextRetry: &retry})
	}
}

// endAction classifies a device end: a removal refusal of the certificate
// serial marks the device removed; anything else parks it with its code.
func endAction(err error) (code, serial string, removed bool) {
	if removed, ok := errors.AsType[*identity.RemovedError](err); ok {
		return removed.Code, removed.Serial, true
	}
	if regErr, ok := errors.AsType[*tunnel.RegistrationError](err); ok {
		return regErr.Code, regErr.Serial, identity.IsRemovalCode(regErr.Code)
	}
	return "", "", false
}

func (r *deviceRunner) servedByIdentifier(identifier string) (identity.Ref, *servedDevice) {
	for ref, s := range r.served {
		if ref.Identity == identifier {
			return ref, s
		}
	}
	return identity.Ref{}, nil
}

// isConfigured reports whether identifier is a device of the current config.
func (r *deviceRunner) isConfigured(identifier string) bool {
	devices := r.configured.Load()
	return devices != nil && slices.ContainsFunc(*devices, func(d config.LocalDevice) bool { return d.Identity.Identity == identifier })
}

// reloadSource subscribes to reload requests, each delivered as a signal;
// stop ends the subscription.
type reloadSource func() (sig <-chan os.Signal, stop func())

// notifyReload subscribes to the service manager's reload signals; tests replace it.
var notifyReload reloadSource = reloadSignals

// logEventf writes an event line to stderr, as the devices' runner does.
func logEventf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "  [event] "+format+"\n", args...)
}

// controlEndpointFailed codes a run's failure to serve its control endpoint.
// A held endpoint (a Windows pipe another process created) is
// config.ErrRunLocked, as a held run.lock is.
func controlEndpointFailed(err error) error {
	switch {
	case errors.Is(err, launcher.ErrControlBusy):
		// This process holds run.lock, so no run holds the pipe.
		return errcode.WithRemedy(config.ErrRunLocked.With(err, ""),
			"another process holds the control endpoint's pipe name; find and stop it, then start the run again")
	case errors.Is(err, launcher.ErrControlUntrusted):
		return errcode.WithRemedy(errcode.New(errcode.ControlEndpointFailed).With(err, ""),
			"the control endpoint's directory or socket is not root's or is open to others: find what created it, remove it, and start the run again")
	}
	return errcode.WithRemedy(errcode.New(errcode.ControlEndpointFailed).With(err, ""), "start the run again; if it fails again, contact support with the output of localport --verbose run")
}

// controlReloads turns control requests into reload signals and answers each
// once a reload that read the config after it has finished, so a command such
// as identity remove acts on an applied change. Before the run subscribes,
// just before it first reads the config, a request is answered ReloadStarting
// and queues nothing: the run reads the change anyway. Later requests take a
// ticket and queue one coalesced signal, the controlReloads itself. The runner
// calls begin before it reads the config and finish after the reload, which
// answers every ticket up to begin's.
type controlReloads struct {
	sig        chan os.Signal
	subscribed atomic.Bool
	requested  atomic.Uint64

	mu sync.Mutex
	// done is the last ticket a finished reload covered; applied, the last one
	// an applied reload covered.
	done, applied uint64
	// changed is closed and replaced at each finish.
	changed chan struct{}
}

func newControlReloads() *controlReloads {
	return &controlReloads{sig: make(chan os.Signal, 1), changed: make(chan struct{})}
}

// String and Signal make controlReloads an os.Signal, so the runner tells a
// control request from a SIGHUP.
func (c *controlReloads) String() string { return "control reload request" }

func (c *controlReloads) Signal() {}

// request queues a reload and waits up to launcher.ControlReloadWait for one
// covering it to finish. It answers ReloadNotApplied when ctx ends, so an
// upgrade or shutdown never waits for the reload.
func (c *controlReloads) request(ctx context.Context) launcher.ReloadAnswer {
	if !c.subscribed.Load() {
		return launcher.ReloadStarting
	}
	ticket := c.requested.Add(1)
	select {
	case c.sig <- c:
	default:
	}
	timeout := time.NewTimer(launcher.ControlReloadWait)
	defer timeout.Stop()
	for {
		c.mu.Lock()
		done, applied, changed := c.done, c.applied, c.changed
		c.mu.Unlock()
		switch {
		case applied >= ticket:
			return launcher.ReloadApplied
		case done >= ticket:
			return launcher.ReloadNotApplied
		}
		select {
		case <-changed:
		case <-timeout.C:
			return launcher.ReloadNotApplied
		case <-ctx.Done():
			return launcher.ReloadNotApplied
		}
	}
}

// begin returns the last ticket taken, which the next config read covers.
func (c *controlReloads) begin() uint64 { return c.requested.Load() }

// finish answers every ticket up to upTo: applied when the reload read its
// config and applied it.
func (c *controlReloads) finish(upTo uint64, applied bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = max(c.done, upTo)
	if applied {
		c.applied = max(c.applied, upTo)
	}
	close(c.changed)
	c.changed = make(chan struct{})
}

// subscribe is the reloadSource of the served devices; requests are queued
// from its first call.
func (c *controlReloads) subscribe() (<-chan os.Signal, func()) {
	c.subscribed.Store(true)
	return c.sig, func() {}
}

// serveControl serves ctl until stop and delivers reload requests on the
// returned source. An upgrade request naming the file at the run's executable
// path restarts the run once it has subscribed, and before that is answered
// UpgradeStarting. One naming another file, or any upgrade on Windows, where
// runs do not restart, is answered UpgradeOtherBinary and the run keeps
// serving. stop answers every pending request, closes ctl and returns; the run
// calls it after its devices ended, so a reload requested during that teardown
// waits at most ControlReloadWait.
func serveControl(ctl *launcher.ControlListener, run *runStop) (reloads reloadSource, stop func()) {
	r := newControlReloads()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		ctl.Serve(ctx, controlRequests(r, run), logEventf)
	}()
	return r.subscribe, func() {
		cancel()
		<-served
		_ = ctl.Close()
	}
}

// controlRequests are serveControl's handlers: reloads queued on r, and
// upgrades of run's own file that trigger run once r is subscribed.
func controlRequests(r *controlReloads, run *runStop) launcher.ControlRequests {
	return launcher.ControlRequests{
		Status: r.subscribed.Load,
		Reload: r.request,
		Upgrade: func(installed launcher.FileID) launcher.UpgradeAnswer {
			if !upgradeRestarts || !run.runsFrom(installed) {
				return launcher.UpgradeOtherBinary
			}
			if !r.subscribed.Load() {
				return launcher.UpgradeStarting
			}
			run.upgrade()
			return launcher.UpgradeQueued
		},
	}
}

// watchReload owns the served devices until ctx ends: it handles queued device
// ends and, with load set, reloads on every request. A config that fails to
// load is logged and the running devices stay. It subscribes before the agent
// starts, so an early signal is queued, not lost or, on Unix, taken as the
// default SIGHUP exit.
func (r *deviceRunner) watchReload(ctx context.Context, a *agent.Agent, load func() ([]config.LocalDevice, error)) {
	var sig <-chan os.Signal
	if load != nil {
		var stop func()
		subscribe := r.reloads
		if subscribe == nil {
			subscribe = notifyReload
		}
		sig, stop = subscribe()
		defer stop()
	}
	select {
	case <-ctx.Done():
		return
	case <-a.Started():
	}
	for {
		// ack is the control request behind this reload, nil for a SIGHUP.
		var ack *controlReloads
		select {
		case <-ctx.Done():
			return
		case <-r.endWake:
			r.handleEnds(a)
			continue
		case s := <-sig:
			ack, _ = s.(*controlReloads)
		}
		var upTo uint64
		if ack != nil {
			upTo = ack.begin()
		}
		devices, err := load()
		if err != nil {
			r.logEvent(fmt.Sprintf("reload: kept the running config: %v", err))
			if ack != nil {
				ack.finish(upTo, false)
			}
			continue
		}
		r.reload(ctx, a, devices)
		if ack != nil {
			ack.finish(upTo, true)
		}
	}
}
