package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/netdeadline"
	"github.com/localport/agent/internal/ports"
	"github.com/localport/agent/internal/proto"
	"github.com/localport/agent/internal/recording"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/transport"

	"golang.org/x/net/http2"
)

const (
	dialTimeout         = 10 * time.Second
	registrationTimeout = 10 * time.Second
	// rolloverCheckInterval is how often a device session checks for a
	// pending certificate to register with.
	rolloverCheckInterval = time.Minute
	heartbeatInterval     = 30 * time.Second
	sessionDrainTimeout   = 5 * time.Second
	maxBackoff            = 30 * time.Second
	maxRedirectHops       = 5
	// controlStableAfter is how long a control session must stay up for its
	// end to reset the reconnect backoff, as with the muxes, so an edge that
	// drops each registration at once is redialled at a growing backoff.
	controlStableAfter = sessionMuxStableAfter

	// copyBufferSize is the per-direction proxy buffer, the io.Copy default.
	copyBufferSize = 32 * 1024

	// maxConcurrentDataConns caps concurrent inbound connections on mux and
	// dial-back, so a faulty edge cannot exhaust local file descriptors.
	maxConcurrentDataConns = 512

	// edgeFallbackAfter is how long an assigned edge address may fail, as in
	// an edge restart, before the agent returns to the configured connect host.
	edgeFallbackAfter = 90 * time.Second
)

// Coded failures a tunnel reports to the user (OnError, OnDataClose, Run).
// Each site wraps one with its detail; the cause stays in the chain.
var (
	ErrRegisterFailed    = errcode.New(errcode.RegisterFailed)
	ErrUntrustedRedirect = errcode.New(errcode.UntrustedRedirect)
	ErrTooManyRedirects  = errcode.New(errcode.TooManyRedirects)
	ErrInboundLimit      = errcode.New(errcode.InboundLimit)
	ErrDataDialFailed    = errcode.New(errcode.DataDialFailed)
	ErrLocalDialFailed   = errcode.New(errcode.LocalDialFailed)
	ErrPortRefused       = errcode.New(errcode.PortRefused)
	ErrRelayFailed       = errcode.New(errcode.RelayFailed)
)

// edgeIdleTimeout is the longest the control connection may stay silent
// before it is treated as dead. The edge heartbeats every 30 seconds, so
// this only trips on a link that failed without a socket error.
var edgeIdleTimeout = 2*heartbeatInterval + 15*time.Second

// netChangeProbeWindow is how long a probe heartbeat sent after a host
// network change may go unanswered before the link is declared dead. A
// healthy link acks within one round trip; an orphaned socket reconnects in
// seconds instead of waiting out edgeIdleTimeout.
var netChangeProbeWindow = 5 * time.Second

type State int32

const (
	StateIdle State = iota
	StateConnecting
	StateRegistering
	StateActive
	StateReconnecting
	StateStopped
	// StateWaiting: a device refused with a retry_after hint, or a tunnel
	// refused retryably with one, waits before the next registration
	// (Status.Code, Status.NextRetry).
	StateWaiting
	// StateDraining: a device disconnected by an admin ends its sessions and
	// delivers their recordings before it closes the connection.
	StateDraining
)

func (s State) String() string {
	switch s {
	case StateIdle:
		return "idle"
	case StateConnecting:
		return "connecting"
	case StateRegistering:
		return "registering"
	case StateActive:
		return "active"
	case StateReconnecting:
		return "reconnecting"
	case StateStopped:
		return "stopped"
	case StateWaiting:
		return "waiting"
	case StateDraining:
		return "draining"
	}
	return "unknown"
}

// Info is the registration result returned by the edge.
type Info struct {
	TunnelID   string
	TunnelName string
	Region     string
	RegionName string // display name from the edge, may be empty
	EdgeAddr   string
	PublicURL  string
	URLs       []string
	Subdomain  string
	Port       uint16
	Mode       string
	Protocol   string
	// Device marks a fleet device. Ports lists the ports it serves.
	Device bool
	Ports  []proto.DevicePort
}

// EventHandler observes tunnel lifecycle events. A nil handler is allowed.
// The label argument of every method is the tunnel's EventKey: the device
// identity of a device tunnel, the label of a tunnel.
type EventHandler interface {
	// OnStart runs once when Run starts, before any other event, with the
	// display label of key.
	OnStart(key, label string)
	OnStateChange(label string, from, to State)
	OnConnected(label string, info Info)
	OnDisconnected(label string, err error)
	OnError(label string, err error)
	OnDataConn(label string, info DataConnInfo)
	OnDataClose(label, connID, local, remote string, bytesIn, bytesOut int64, dur time.Duration, err error)
	OnHTTPRequest(label string, r RequestInfo)
	OnRedirect(label, from, to string)
	OnShutdownPolicy(label, reason, code string, limit proto.LimitType, retryable bool)
	// OnPortsUpdate reports a device's new port list.
	OnPortsUpdate(label string, ports []proto.DevicePort)
	// OnWaiting reports a wait before the next registration: the refusal code
	// and the retry time. It follows OnStateChange into StateWaiting and runs
	// again for each repeated wait.
	OnWaiting(label, code string, nextRetry time.Time)
}

// DataConnInfo describes one inbound connection. On a device, Port is the
// requested port and Consumer the requesting identity. Consumer is not sent to
// the local service.
type DataConnInfo struct {
	ConnID   string
	Target   string
	Remote   string
	Consumer string
	Port     uint16
}

// RequestInfo is the metadata of one finished HTTP request. Headers and bodies
// are not captured.
type RequestInfo struct {
	// Port is the device port of the request, 0 on a tunnel.
	Port      uint16
	Method    string
	Path      string
	Status    int
	Duration  time.Duration
	StartedAt time.Time
}

// ActiveConn is a snapshot of one live connection between edge and local service.
type ActiveConn struct {
	ID        string
	Local     string
	Remote    string
	StartedAt time.Time
	BytesIn   int64
	BytesOut  int64
}

// Stats is a snapshot of tunnel-lifetime counters.
type Stats struct {
	BytesIn           int64
	BytesOut          int64
	ConnectionsServed int64
	RequestsServed    int64
}

type Options struct {
	Label string
	Token string
	Edge  string
	// Local is the tunnel upstream address. It is empty on a device, which
	// dials Host at the port the edge names.
	Local string
	// Protocol is the tunnel protocol, empty on a device.
	Protocol string
	// Kind is proto.KindTunnel or proto.KindDevice. Empty reads as a tunnel.
	Kind string
	// Host is the device target, resolved on each dial.
	Host       string
	ClientName string
	// Identity is a device's <tunnelIdentifier>.<prefix>, empty on a tunnel.
	// Label holds the prefix only, which repeats across fleets.
	Identity string
	// AllowPorts limits the ports a device dials. Nil allows all.
	AllowPorts ports.Ceiling

	// Credential supplies a device's TLS client certificate at registration
	// and carries a renewed one from pending to current. Nil on a tunnel.
	Credential DeviceCredential
	// Capabilities, Logins and Desktop are what the device enabled locally,
	// reported on Register. The agent enforces them; the control plane also
	// issues no session certificate for a kind whose capability or desktop
	// protocol is not listed.
	Capabilities []string
	Logins       []string
	Desktop      []string
	// SessionAuth, SessionAccount and AllowRootLogin are reported on Register
	// for display only.
	SessionAuth    string
	SessionAccount bool
	AllowRootLogin bool
	// FullDiskAccess is reported on Register and by device_report, for
	// display only; nil reports none.
	FullDiskAccess *FullDiskAccessState

	// AgentVersion is sent on registration for the audit record.
	AgentVersion string

	Handler EventHandler

	// Transport configures probe order, dial timeout and WebSocket path. The
	// zero value uses TLS 1.3 with full server verification.
	Transport transport.Options

	// DisableMux serves every inbound connection over dial-back. Separate
	// connections can perform better on lossy or shaped links, where one TCP
	// connection stalls all streams. A device then binds no session mux
	// either, and the edge refuses its sessions with no_session_mux.
	DisableMux bool

	// SessionHandler serves browser and CLI sessions. A device that sets it
	// and enables terminal, files or desktop in Capabilities binds a session
	// mux per control session, unless DisableMux is set.
	SessionHandler SessionHandler
	// ClipboardNotices queues the clipboard notices of the device's desktop
	// sessions; each session mux flushes the device's queue before its conn
	// closes. Nil flushes none.
	ClipboardNotices *ClipboardNotices
	// HintRevoked receives RegisterAck.revoked_ticket_kids of a successful
	// registration. It runs on Run's goroutine and must not block.
	HintRevoked func(kids []string)
	// RecordingAnswers verifies the device's signed recording answers. Without
	// it the session mux publishes no recording client.
	RecordingAnswers *recording.AnswerKeys
	// OnStatus receives the tunnel's status on every change. It runs on the
	// tunnel's goroutines and must not block.
	OnStatus func(Status)
	// FlushRecordings waits, until ctx ends, for the device's recordings to
	// reach the server. A device disconnected by an admin runs it after its
	// sessions end and before its connection closes. Nil skips the wait.
	FlushRecordings func(ctx context.Context)

	// DisableInspect turns off the HTTP request view on http tunnels.
	DisableInspect bool
}

// DeviceCredential is the certificate source of a device;
// *identity.DeviceRegistrar implements it and documents each method.
type DeviceCredential interface {
	Present() (*identity.Presentation, error)
	Registered(p *identity.Presentation)
	Refused(ctx context.Context, p *identity.Presentation, code string) (retry bool, err error)
	Tick(p *identity.Presentation, now time.Time) (due, force bool)
}

type Tunnel struct {
	opts Options

	// newDialers builds the dialers of one connect attempt.
	newDialers func(transport.Options) []transport.Dialer
	// now and sleep pace the port mux re-establishment; now also times how
	// long a control session stayed up (Run).
	now   func() time.Time
	sleep func(context.Context, time.Duration) bool
	// after times the reconnect and hinted refusal waits; tests replace it.
	after func(time.Duration) <-chan time.Time
	// rolloverEvery is rolloverCheckInterval; tests shorten it.
	rolloverEvery time.Duration

	state   atomic.Int32
	closing atomic.Bool

	mu       sync.RWMutex
	conn     *proto.Conn
	raw      net.Conn
	edgeAddr string
	info     Info

	// sessionID is the session secret from the last RegisterAck. The next
	// Register sends it to replace the stale session.
	sessionID string
	// registeredFDA is the Full Disk Access reading the current session's
	// Register carried; its report loop starts from it.
	registeredFDA string
	// reportWake asks the report loop to send a changed reading.
	reportWake chan struct{}

	// presented is the device certificate the current session registered with;
	// mux dials reuse that registration's dialer and so its certificate.
	presented *identity.Presentation
	// rollover is set when a session ends to register with a pending
	// certificate; Run then reconnects without a backoff.
	rollover atomic.Bool

	terminalMu  sync.Mutex
	terminalErr error

	// kicked is the hinted Shutdown that ended the current session, if any.
	kicked atomic.Pointer[kick]
	// statusMu guards the fields Status reports beside state.
	statusMu   sync.Mutex
	stateSince time.Time
	waitCode   string
	nextRetry  time.Time

	// dialer is the transport chosen by the last Probe. Dial-backs reuse it
	// and a reconnect resets it.
	dialer transport.Dialer

	acMu        sync.RWMutex
	activeConns map[string]*activeConn

	// recentReqs is a ring of the newest requests; totalReqs counts all of them.
	reqMu      sync.Mutex
	recentReqs []RequestInfo
	totalReqs  atomic.Int64

	// fastProbeAt is the Unix nanosecond time OnNetworkChange armed a link
	// probe, or zero when none is pending.
	fastProbeAt atomic.Int64

	// ports is the device's allowed ports, nil on a tunnel.
	ports *devicePorts

	totalBytesIn  atomic.Int64
	totalBytesOut atomic.Int64
	totalConns    atomic.Int64

	shutdown     chan struct{}
	disconnected chan struct{}
	// endCause is why the current control session ended: the cause the first
	// signalDisconnected of the session gave. Guarded by mu; Run clears it
	// with each new disconnected channel.
	endCause error
	// retryNow ends a reconnect backoff wait; OnNetworkChange signals it while disconnected.
	retryNow chan struct{}

	// dataSlots bounds concurrent inbound connections, one slot per
	// proxyData. It persists across reconnects, so a closing connection still
	// holds its slot.
	dataSlots chan struct{}

	// sessionMux is the session mux of the current control session, nil while
	// none runs. RecordingClient reads it.
	sessionMux atomic.Pointer[sessionMux]
}

// activeConn records one live connection between edge and local service. The
// copy goroutines write the atomic byte counters and the UI reads them.
type activeConn struct {
	id        string
	local     string
	remote    string
	startedAt time.Time
	bytesIn   atomic.Int64
	bytesOut  atomic.Int64

	// Set on a device connection. Shown only in agent output.
	port     uint16
	consumer string

	edge      net.Conn
	localConn net.Conn
}

func New(opts Options) *Tunnel {
	if opts.ClientName == "" {
		opts.ClientName, _ = os.Hostname()
	}
	device := opts.Kind == proto.KindDevice
	if opts.Protocol == "" && !device {
		opts.Protocol = "http"
	}
	if device {
		// A device has no protocol. Each port has its own.
		opts.Protocol = ""
	}
	t := &Tunnel{
		opts:          opts,
		newDialers:    transport.DefaultDialers,
		now:           time.Now,
		sleep:         sleepCtx,
		after:         time.After,
		rolloverEvery: rolloverCheckInterval,
		edgeAddr:      opts.Edge,
		activeConns:   make(map[string]*activeConn),
		shutdown:      make(chan struct{}),
		disconnected:  make(chan struct{}),
		retryNow:      make(chan struct{}, 1),
		reportWake:    make(chan struct{}, 1),
		dataSlots:     make(chan struct{}, maxConcurrentDataConns),
	}
	if device {
		t.ports = newDevicePorts()
	}
	t.state.Store(int32(StateIdle))
	return t
}

// IsDevice reports whether this runtime serves a fleet device.
func (t *Tunnel) IsDevice() bool { return t.ports != nil }

// Ports lists the device's allowed ports, nil on a tunnel.
func (t *Tunnel) Ports() []proto.DevicePort {
	if t.ports == nil {
		return nil
	}
	return t.ports.List()
}

// Target returns the tunnel upstream or the device host.
func (t *Tunnel) Target() string {
	if t.IsDevice() {
		return t.opts.Host
	}
	return t.opts.Local
}

// dialTarget connects to the local target. A device first checks the requested
// port against its own port list, independent of the edge check.
func (t *Tunnel) dialTarget(port uint16) (net.Conn, int, error) {
	if !t.IsDevice() {
		conn, err := net.DialTimeout("tcp", t.opts.Local, dialTimeout)
		if err != nil {
			return nil, http.StatusBadGateway, ErrLocalDialFailed.With(err, t.opts.Local)
		}
		return conn, http.StatusOK, nil
	}
	if port == 0 {
		return nil, http.StatusForbidden, ErrPortRefused.With(nil, "the edge named no port")
	}
	if _, open := t.ports.Protocol(port); !open {
		return nil, http.StatusForbidden, ErrPortRefused.With(nil, fmt.Sprintf("port %d is not in the device's port list", port))
	}
	if !t.opts.AllowPorts.Allows(port) {
		return nil, http.StatusForbidden, ErrPortRefused.With(nil, fmt.Sprintf("port %d is outside this device's --allow-ports", port))
	}
	addr := net.JoinHostPort(t.opts.Host, strconv.Itoa(int(port)))
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, http.StatusBadGateway, ErrLocalDialFailed.With(err, addr)
	}
	return conn, http.StatusOK, nil
}

// Run runs the connect, register and serve loop until Stop or ctx
// cancellation. It returns nil on a clean stop, or an error holding a
// RegistrationError when the edge refuses the tunnel permanently.
func (t *Tunnel) Run(ctx context.Context) error {
	defer t.closeConn()
	if s := t.opts.FullDiskAccess; s != nil && t.IsDevice() {
		s.attach(t)
		defer s.detach(t)
	}
	if h := t.opts.Handler; h != nil {
		h.OnStart(t.EventKey(), t.opts.Label)
	}
	// A tunnel whose Run returned is stopped, however it ended (a reload or
	// pause stopping it, shutdown, a terminal refusal), so every handler and
	// OnStatus sees the end; a Tunnel runs once.
	defer t.setState(StateStopped)
	attempt := 0
	// refusals counts consecutive hinted refusals the tunnel waited on.
	refusals := 0
	var failingSince time.Time
	for {
		// Capture the channel now: the next iteration replaces t.disconnected.
		t.mu.Lock()
		sessionDone := make(chan struct{})
		t.disconnected, t.endCause = sessionDone, nil
		t.mu.Unlock()
		t.closing.Store(false)
		// A kick stored between Run's Swap and the channel change above
		// belongs to the previous session; kickSession stores none later.
		t.kicked.Store(nil)

		t.setState(StateConnecting)

		if err := t.connect(ctx, attempt); err != nil {
			if t.cancelled(ctx) {
				return t.consumeTerminalError()
			}
			regErr, isRegErr := errors.AsType[*RegistrationError](err)
			if isRegErr && regErr.RetryAfter > 0 && (t.IsDevice() || regErr.Retryable) {
				// The server asks for this wait. A device keeps retrying at
				// its pace and never parks; a tunnel waits only on a
				// retryable refusal and exits on the rest below.
				t.emitError(err)
				refusals++
				if !t.waitRefused(ctx, regErr.Code, regErr.RetryAfter, refusals) {
					return nil
				}
				continue
			}
			if isRegErr && !regErr.Retryable {
				t.setState(StateStopped)
				t.emitShutdown(regErr.Message, regErr.Code, regErr.LimitType, false)
				return err
			}

			// The assigned edge failed past the fallback window. Return to the
			// configured connect host.
			if failingSince.IsZero() {
				failingSince = time.Now()
			} else if time.Since(failingSince) > edgeFallbackAfter {
				t.mu.Lock()
				prev := t.edgeAddr
				t.edgeAddr = t.opts.Edge
				t.mu.Unlock()
				failingSince = time.Now()
				if prev != t.opts.Edge {
					if h := t.opts.Handler; h != nil {
						h.OnRedirect(t.EventKey(), prev, t.opts.Edge)
					}
				}
			}

			t.emitError(err)
			attempt++
			t.setState(StateReconnecting)
			if !t.wait(ctx, backoffFor(attempt)) {
				return nil
			}
			continue
		}

		failingSince = time.Time{}
		upAt := t.now()
		t.setState(StateActive)
		t.emitConnected()

		// Start the mux after registration. Dial-back serves until it binds.
		stopMux := t.startMux(ctx)
		stopSessionMux := t.startSessionMux(ctx)

		readerDone := t.runSession(ctx, sessionDone)
		kicked := t.kicked.Swap(nil)
		if kicked != nil && kicked.drain {
			t.setState(StateDraining)
			if sd := t.drainReadingControl(ctx, readerDone); sd != nil {
				// A removal, teardown or revocation during the drain.
				t.endOnShutdown(sd)
			}
		}
		stopSessionMux()
		stopMux()

		if t.cancelled(ctx) {
			return t.consumeTerminalError()
		}

		t.closeConn()
		t.mu.RLock()
		cause := t.endCause
		t.mu.RUnlock()
		t.emitDisconnected(cause)
		// Only a session that stayed up starts the backoffs over, so an edge
		// that accepts each registration and drops it is not redialled at the
		// first backoff forever.
		if t.now().Sub(upAt) >= controlStableAfter {
			attempt, refusals = 0, 0
		}

		if kicked != nil {
			refusals++
			if !t.waitRefused(ctx, kicked.code, kicked.retryAfter, refusals) {
				return nil
			}
			continue
		}
		if t.rollover.Swap(false) {
			continue
		}
		attempt++
		t.setState(StateReconnecting)
		if !t.wait(ctx, backoffFor(attempt)) {
			return nil
		}
	}
}

// hintRevokedTicketKeys hands the session CA key ids the edge names revoked
// to the HintRevoked hook.
func (t *Tunnel) hintRevokedTicketKeys(kids []string) {
	if t.opts.HintRevoked != nil && len(kids) > 0 {
		t.opts.HintRevoked(kids)
	}
}

// Stop ends the tunnel. Run stops the session mux and the port mux of the
// current control session on its way out.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	safeClose(t.shutdown)
	safeClose(t.disconnected)
	t.mu.Unlock()
	t.interruptReader()
}

func (t *Tunnel) Label() string { return t.opts.Label }

// Identity is the device identity of a device tunnel, empty on a tunnel.
func (t *Tunnel) Identity() string { return t.opts.Identity }

// EventKey names this tunnel in EventHandler calls: the device identity of a
// device tunnel, which stays unique when two fleets use one device name, and
// the label otherwise.
func (t *Tunnel) EventKey() string {
	if t.opts.Identity != "" {
		return t.opts.Identity
	}
	return t.opts.Label
}

// Stats returns the cumulative byte and connection counters.
func (t *Tunnel) Stats() Stats {
	return Stats{
		BytesIn:           t.totalBytesIn.Load(),
		BytesOut:          t.totalBytesOut.Load(),
		ConnectionsServed: t.totalConns.Load(),
		RequestsServed:    t.totalReqs.Load(),
	}
}

// ActiveConnections returns a snapshot of currently-open proxy connections.
func (t *Tunnel) ActiveConnections() []ActiveConn {
	t.acMu.RLock()
	defer t.acMu.RUnlock()
	out := make([]ActiveConn, 0, len(t.activeConns))
	for _, ac := range t.activeConns {
		out = append(out, ActiveConn{
			ID:        ac.id,
			Local:     ac.local,
			Remote:    ac.remote,
			StartedAt: ac.startedAt,
			BytesIn:   ac.bytesIn.Load(),
			BytesOut:  ac.bytesOut.Load(),
		})
	}
	return out
}

// OnNetworkChange handles a host interface or address change. It sends a probe
// heartbeat and arms netChangeProbeWindow. Any inbound frame disarms it. With
// no frame inside the window the session reconnects. When disconnected it ends
// the reconnect backoff.
func (t *Tunnel) OnNetworkChange() {
	c := t.snapshotConn()
	if c == nil {
		// Disconnected. Retry now in case the network came up.
		select {
		case t.retryNow <- struct{}{}:
		default:
		}
		return
	}
	t.fastProbeAt.Store(time.Now().UnixNano())
	// Wake the reader so it switches to the probe deadline.
	t.interruptReader()
	// Send asynchronously so a stuck socket cannot block the caller. A missing
	// ack, not the write error, marks the link dead.
	go func() { _ = c.SendHeartbeat() }()
}

func (t *Tunnel) addActiveConn(ac *activeConn) {
	t.acMu.Lock()
	t.activeConns[ac.id] = ac
	t.acMu.Unlock()
}

func (t *Tunnel) removeActiveConn(id string) {
	t.acMu.Lock()
	delete(t.activeConns, id)
	t.acMu.Unlock()
}

// closeConnsForPorts closes both sockets of every live connection on the closed ports.
func (t *Tunnel) closeConnsForPorts(ports []uint16) {
	if len(ports) == 0 {
		return
	}
	closing := make(map[uint16]struct{}, len(ports))
	for _, port := range ports {
		closing[port] = struct{}{}
	}
	t.acMu.RLock()
	defer t.acMu.RUnlock()
	for _, ac := range t.activeConns {
		if _, hit := closing[ac.port]; !hit {
			continue
		}
		if ac.edge != nil {
			_ = ac.edge.Close()
		}
		if ac.localConn != nil {
			_ = ac.localConn.Close()
		}
	}
}

func (t *Tunnel) closeActiveConns() {
	t.acMu.RLock()
	defer t.acMu.RUnlock()
	for _, ac := range t.activeConns {
		if ac.edge != nil {
			_ = ac.edge.Close()
		}
		if ac.localConn != nil {
			_ = ac.localConn.Close()
		}
	}
}

// ackReceived is a test hook run after a successful RegisterAck, before the cancellation check.
var ackReceived func(xctx context.Context)

// connect dials the edge and exchanges Register and RegisterAck, following up
// to maxRedirectHops redirects. attempt counts consecutive failures and widens
// the dial timeout. Stop or ctx cancellation ends the dial, the exchange and
// the handling of a refusal at once.
func (t *Tunnel) connect(ctx context.Context, attempt int) error {
	xctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Stop cancels xctx; the goroutine ends when connect returns.
	go func() {
		select {
		case <-t.shutdown:
			cancel()
		case <-xctx.Done():
		}
	}()
	addr := t.edgeAddr
	budget := dialBudget(t.opts.Transport.DialTimeout, attempt)

	var presented *identity.Presentation
	if t.opts.Credential != nil {
		var err error
		if presented, err = t.opts.Credential.Present(); err != nil {
			if errors.Is(err, identity.ErrPendingLost) {
				lost := identity.ErrPendingLost
				return errcode.WithRemedy(&RegistrationError{Message: lost.Msg, Code: string(lost.Code)}, lost.Remedy)
			}
			return fmt.Errorf("device credential: %w", err)
		}
	}

	for range maxRedirectHops {
		// SNI follows the zone of the dialed address. A redirect presents the
		// target zone's connect host. An explicit override takes precedence.
		topts := t.opts.Transport
		if topts.ServerName == "" {
			topts.ServerName = sniForAddr(t.opts.Edge, addr)
		}
		topts.DialTimeout = budget
		if presented != nil {
			topts.ClientCert = transport.ClientCert{Certificate: presented.Certificate, SessionCache: presented.SessionCache}
		}
		dialers := t.newDialers(topts)

		raw, chosen, err := transport.Probe(xctx, addr, budget, dialers, slog.Default())
		if err != nil {
			return fmt.Errorf("connect %s: %w", addr, err)
		}
		// registrationTimeout bounds the Register write and the RegisterAck
		// read; xctx ending moves the deadline to now. Nothing else sets a
		// deadline before Recv returns, so a cancellation is never overwritten.
		if err := netdeadline.Set(raw, raw.SetDeadline, time.Now().Add(registrationTimeout)); err != nil {
			return fmt.Errorf("connect %s: %w", addr, err)
		}
		// A failure closes raw, which ends the registration as well.
		interrupt := context.AfterFunc(xctx, func() { _ = netdeadline.Set(raw, raw.SetDeadline, time.Now()) })

		pc := proto.NewConn(raw)
		t.setState(StateRegistering)

		nonce, err := newNonce()
		if err != nil {
			raw.Close()
			return err
		}
		if err := pc.SendRegister(t.registerPayload(nonce)); err != nil {
			raw.Close()
			return ErrRegisterFailed.With(err, "send register")
		}

		msgType, body, err := pc.Recv()
		// Every path below closes raw, except a successful ack, which checks
		// xctx before it stores raw.
		if clearErr := netdeadline.Set(raw, raw.SetDeadline, time.Time{}); err == nil {
			err = clearErr
		}
		if err != nil {
			raw.Close()
			return ErrRegisterFailed.With(err, "register response")
		}

		switch msgType {
		case proto.MsgRegisterAck:
			ack, err := proto.ParseRegisterAck(body)
			if err != nil {
				raw.Close()
				return ErrRegisterFailed.With(err, "parse ack")
			}
			if !ack.Success {
				raw.Close()
				return t.refused(xctx, presented, registrationErrorFrom(ack))
			}
			if ackReceived != nil {
				ackReceived(xctx)
			}
			// The deadline func runs only once xctx is done, so xctx alone says
			// whether the exchange was cancelled as the ack arrived.
			interrupt()
			if err := xctx.Err(); err != nil {
				raw.Close()
				return err
			}
			t.mu.Lock()
			t.raw = raw
			t.conn = pc
			t.edgeAddr = addr
			t.dialer = chosen
			t.sessionID = ack.SessionID
			t.presented = presented
			var closedPorts []uint16
			if t.ports != nil {
				closedPorts = t.ports.Reset(ack.PortsVersion, ack.Ports)
			}
			t.info = Info{
				TunnelID:   ack.TunnelID,
				TunnelName: ack.TunnelName,
				Region:     ack.Region,
				RegionName: ack.RegionName,
				EdgeAddr:   addr,
				PublicURL:  ack.PublicURL,
				URLs:       ack.URLs,
				Subdomain:  ack.Subdomain,
				Port:       ack.Port,
				Mode:       ack.Mode,
				Protocol:   ack.Protocol,
			}
			t.mu.Unlock()
			if presented != nil {
				t.opts.Credential.Registered(presented)
			}
			// Close connections to ports this session does not serve.
			t.closeConnsForPorts(closedPorts)
			t.hintRevokedTicketKeys(ack.RevokedTicketKids)
			return nil

		case proto.MsgRedirect:
			rd, err := proto.ParseRedirect(body)
			raw.Close()
			if err != nil {
				return ErrRegisterFailed.With(err, "parse redirect")
			}
			if !allowedRedirectHost(rd.EdgeAddr) {
				// The address is edge text: the cause, shown by --verbose and logs only.
				return ErrUntrustedRedirect.With(fmt.Errorf("redirect to %q", sanitizeDisplay(rd.EdgeAddr)), "")
			}
			if h := t.opts.Handler; h != nil {
				h.OnRedirect(t.EventKey(), addr, rd.EdgeAddr)
			}
			addr = rd.EdgeAddr

		case proto.MsgError:
			ep, _ := proto.ParseError(body)
			raw.Close()
			if ep != nil {
				// An edge error frame is retried, as any failed attempt.
				return &RegistrationError{Message: ep.Message, Code: ep.Code, Retryable: true}
			}
			return ErrRegisterFailed.With(nil, "an unreadable edge error")

		default:
			raw.Close()
			return ErrRegisterFailed.With(nil, fmt.Sprintf("unexpected message %s", msgType))
		}
	}
	return ErrTooManyRedirects.With(nil, fmt.Sprintf("more than %d", maxRedirectHops))
}

// refused lets the device credential act on a non-retryable refusal of the
// certificate it presented, which may turn it into a retry.
func (t *Tunnel) refused(ctx context.Context, presented *identity.Presentation, regErr *RegistrationError) error {
	regErr.Serial = presentedSerial(presented)
	if presented == nil || regErr.Retryable || regErr.RetryAfter > 0 {
		return regErr
	}
	retry, err := t.opts.Credential.Refused(ctx, presented, regErr.Code)
	if err != nil {
		return &RegistrationError{Message: regErr.Message + "; renewing the device certificate failed", Code: regErr.Code,
			LimitType: regErr.LimitType, Serial: regErr.Serial, Err: err}
	}
	regErr.Retryable = retry
	return regErr
}

// rolloverLoop ends the session so the device registers with its pending
// certificate: once no connection or browser or CLI session is open, or at once
// when the current certificate is within identity.RolloverDeadline of expiry.
func (t *Tunnel) rolloverLoop(sessionDone <-chan struct{}) {
	tick := time.NewTicker(t.rolloverEvery)
	defer tick.Stop()
	for {
		select {
		case <-t.shutdown:
			return
		case <-sessionDone:
			return
		case now := <-tick.C:
			t.mu.RLock()
			presented := t.presented
			t.mu.RUnlock()
			due, force := t.opts.Credential.Tick(presented, now)
			if !due || (!force && (t.openConns() > 0 || t.liveSessions() > 0)) {
				continue
			}
			t.rollover.Store(true)
			t.signalDisconnected(errRollover)
			return
		}
	}
}

func (t *Tunnel) openConns() int {
	t.acMu.RLock()
	defer t.acMu.RUnlock()
	return len(t.activeConns)
}

// liveSessions returns the sessions the device's session handler serves.
func (t *Tunnel) liveSessions() int {
	if t.opts.SessionHandler == nil {
		return 0
	}
	return t.opts.SessionHandler.LiveSessions()
}

// runSession serves one registered session and returns when it ends,
// reporting whether every loop returned within sessionDrainTimeout, so the
// receive loop stopped reading the connection. sessionDone is passed in
// because Run replaces t.disconnected each iteration. closeActiveConns ends
// the data goroutines.
func (t *Tunnel) runSession(ctx context.Context, sessionDone <-chan struct{}) bool {
	var loops sync.WaitGroup
	loops.Go(func() { t.heartbeatLoop(sessionDone) })
	loops.Go(func() { t.receiveLoop(sessionDone) })
	if t.opts.Credential != nil {
		loops.Go(func() { t.rolloverLoop(sessionDone) })
	}
	if t.IsDevice() && t.opts.FullDiskAccess != nil {
		t.mu.RLock()
		registered := t.registeredFDA
		t.mu.RUnlock()
		loops.Go(func() { t.reportLoop(sessionDone, registered) })
	}

	select {
	case <-ctx.Done():
	case <-t.shutdown:
	case <-sessionDone:
	}

	// The loops select on sessionDone and shutdown, not ctx, so signal them
	// here. This also wakes the reader.
	t.signalDisconnected(nil)

	// Close live proxy sockets so their copy loops return. A proxyData still
	// dialing has no activeConn yet and ends within dialTimeout.
	t.closeActiveConns()

	done := make(chan struct{})
	go func() { loops.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(sessionDrainTimeout):
		return false
	}
}

func (t *Tunnel) heartbeatLoop(sessionDone <-chan struct{}) {
	tick := time.NewTicker(heartbeatInterval)
	defer tick.Stop()

	for {
		select {
		case <-t.shutdown:
			return
		case <-sessionDone:
			return
		case <-tick.C:
			c := t.snapshotConn()
			if c == nil {
				return
			}
			if err := c.SendHeartbeat(); err != nil {
				t.signalDisconnected(fmt.Errorf("send a heartbeat to the edge: %w", err))
				return
			}
		}
	}
}

// receiveLoop reads control frames. Recv blocks until the next dead link
// check, idle expiry or armed probe window, so an idle session has no
// wakeups; interruptReader wakes it when a probe is armed or the session ends.
func (t *Tunnel) receiveLoop(sessionDone <-chan struct{}) {
	lastInbound := time.Now()
	for {
		select {
		case <-t.shutdown:
			return
		case <-sessionDone:
			return
		default:
		}

		// Stop before reading from a connection of the next attempt.
		if t.closing.Load() {
			return
		}

		raw, pc := t.snapshotConnPair()
		if raw == nil || pc == nil {
			return
		}

		// A frame read by a Recv that started after arming answers the probe.
		// Compared by value since the Windows wall clock is too coarse to
		// order the arming and a fast answer.
		armed := t.fastProbeAt.Load()
		// A connection that refuses its read bound ends the session, which
		// closes it after the session mux.
		if err := raw.SetReadDeadline(t.readDeadline(lastInbound)); err != nil {
			t.signalDisconnected(controlReadFailed(err))
			return
		}
		msgType, body, err := pc.Recv()
		if err != nil {
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				// Deadline reached by expiry or interrupt. The probe window
				// counts from arming, so silence before it is ignored.
				if at := t.fastProbeAt.Load(); at != 0 && time.Since(time.Unix(0, at)) > netChangeProbeWindow {
					t.signalDisconnected(fmt.Errorf("the edge did not answer within %v of a network change", netChangeProbeWindow))
					return
				}
				if time.Since(lastInbound) > edgeIdleTimeout {
					t.signalDisconnected(fmt.Errorf("nothing from the edge for %v", edgeIdleTimeout))
					return
				}
				continue
			}
			t.signalDisconnected(controlReadFailed(err))
			return
		}
		lastInbound = time.Now()
		if armed != 0 {
			t.fastProbeAt.CompareAndSwap(armed, 0)
		}
		t.dispatch(msgType, body, sessionDone)
	}
}

// readDeadline returns the next dead link check, idle expiry or the armed
// probe window, whichever is earlier.
func (t *Tunnel) readDeadline(lastInbound time.Time) time.Time {
	deadline := lastInbound.Add(edgeIdleTimeout)
	if at := t.fastProbeAt.Load(); at != 0 {
		if probe := time.Unix(0, at).Add(netChangeProbeWindow); probe.Before(deadline) {
			deadline = probe
		}
	}
	return deadline
}

// interruptReader wakes a Recv parked on a long deadline so the receive loop
// re-evaluates now (a probe was armed, or the session is tearing down). A frame
// cut mid-read fails the next length check and the session reconnects; this
// happens only when the link just changed or is closing.
func (t *Tunnel) interruptReader() {
	t.mu.RLock()
	raw := t.raw
	t.mu.RUnlock()
	if raw != nil {
		// Not closed on failure: the session closes raw after its mux. The
		// reader then wakes at the bounded deadline it set before its Recv.
		_ = raw.SetReadDeadline(time.Now())
	}
}

// dispatch handles one message of the control session that sessionDone ends.
func (t *Tunnel) dispatch(msgType proto.MessageType, body []byte, sessionDone <-chan struct{}) {
	switch msgType {
	case proto.MsgNewConnection:
		nc, err := proto.ParseNewConnection(body)
		if err != nil {
			return
		}
		// Take a slot before dialing, since the limit protects local
		// descriptors. When full, drop the request without a reply and let the
		// edge time it out.
		select {
		case t.dataSlots <- struct{}{}:
		default:
			t.emitError(ErrInboundLimit.With(nil, fmt.Sprintf("%d already in flight", maxConcurrentDataConns)))
			return
		}

		// ParseNewConnection already sanitized the fields.
		go t.proxyData(nc.ConnectionID, nc.RemoteAddr, connTarget{
			port:     nc.TargetPort,
			protocol: nc.TargetProtocol,
			consumer: nc.Consumer,
		})

	case proto.MsgPortsUpdate:
		if t.ports == nil {
			return
		}
		pu, err := proto.ParsePortsUpdate(body)
		if err != nil {
			return
		}
		removed, applied := t.ports.Set(pu.Version, pu.Ports)
		// Ack the current version even for a stale update, in case an earlier
		// ack was lost.
		if c := t.snapshotConn(); c != nil {
			_ = c.SendPortsAck(&proto.PortsAckPayload{Version: t.ports.Version()})
		}
		if !applied {
			return
		}
		// dialTarget refuses new connections to closed ports; close the live ones.
		t.closeConnsForPorts(removed)
		if h := t.opts.Handler; h != nil {
			h.OnPortsUpdate(t.EventKey(), t.ports.List())
		}

	case proto.MsgHeartbeat:
		hb, _ := proto.ParseHeartbeat(body)
		if hb == nil {
			return
		}
		if c := t.snapshotConn(); c != nil {
			_ = c.SendHeartbeatAck(hb.Timestamp)
		}

	case proto.MsgHeartbeatAck, proto.MsgSetActive:
		// Liveness and fanout hints; the edge routes fanout itself.

	case proto.MsgShutdown:
		sd, _ := proto.ParseShutdown(body)
		if k := t.kickOf(sd); k != nil {
			// The control plane lifts it without local action: close this
			// session, after a drain on an admin's Disconnect, and retry.
			t.kickSession(k, sessionDone, shutdownCause(sd))
			return
		}
		if terminalShutdown(sd) {
			t.endOnShutdown(sd)
			return
		}
		t.signalDisconnected(shutdownCause(sd))

	case proto.MsgError:
		ep, _ := proto.ParseError(body)
		if ep != nil {
			t.emitError(fmt.Errorf("[%s] %s", ep.Code, ep.Message))
		}
	}
}

const edgeBaseDomain = "localport.dev"

// allowedRedirectHost reports whether addr is an edge the agent may follow a
// redirect to. The host must be a valid DNS name before the suffix check, which
// alone would accept "evil.com/x.localport.dev".
func allowedRedirectHost(addr string) bool {
	host, _ := transport.SplitHostPort(addr)
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !validHostname(host) {
		return false
	}
	return host == edgeBaseDomain || strings.HasSuffix(host, "."+edgeBaseDomain)
}

// validHostname reports whether s is a lowercase DNS name of at most 253
// characters, with labels of 1 to 63 [a-z0-9-] characters that do not start or
// end with a hyphen.
func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

// sanitizeDisplay strips terminal control characters from a wire value.
func sanitizeDisplay(s string) string { return security.SanitizeDisplay(s) }

const maxRecentRequests = 100

// isHTTPProto reports the tunnels the agent can read as HTTP; the rest are
// opaque and not inspected.
func isHTTPProto(proto string) bool {
	return proto == "http" || proto == "https"
}

// newInspectorFor returns the request inspector for one stream, nil when
// inspection is off or the protocol is not HTTP. A device inspects by the
// port's protocol; a tunnel by its own, with port 0.
func (t *Tunnel) newInspectorFor(protocolName string, port uint16) *httpInspector {
	if !t.IsDevice() {
		protocolName, port = t.opts.Protocol, 0
	}
	if t.opts.DisableInspect || !isHTTPProto(protocolName) {
		return nil
	}
	return t.buildInspector(port)
}

func (t *Tunnel) buildInspector(port uint16) *httpInspector {
	label := t.EventKey()
	handler := t.opts.Handler
	return newHTTPInspector(func(r RequestInfo) {
		r.Port = port
		t.recordRequest(r)
		if handler != nil {
			handler.OnHTTPRequest(label, r)
		}
	})
}

func (t *Tunnel) recordRequest(r RequestInfo) {
	t.totalReqs.Add(1)
	t.reqMu.Lock()
	if len(t.recentReqs) == maxRecentRequests {
		copy(t.recentReqs, t.recentReqs[1:])
		t.recentReqs[len(t.recentReqs)-1] = r
	} else {
		t.recentReqs = append(t.recentReqs, r)
	}
	t.reqMu.Unlock()
}

// RecentRequests copies the ring, newest last.
func (t *Tunnel) RecentRequests() []RequestInfo {
	t.reqMu.Lock()
	defer t.reqMu.Unlock()
	if len(t.recentReqs) == 0 {
		return nil
	}
	return append([]RequestInfo(nil), t.recentReqs...)
}

// connTarget describes an inbound device connection, the port, its protocol
// and the consumer. It is zero on a tunnel.
type connTarget struct {
	port     uint16
	protocol string
	consumer string
}

func (t *Tunnel) proxyData(connID, remote string, target connTarget) {
	// dispatch took the slot.
	defer func() { <-t.dataSlots }()

	t.mu.RLock()
	addr := t.edgeAddr
	dialer := t.dialer
	t.mu.RUnlock()

	ac := &activeConn{
		id:        connID,
		local:     t.opts.Local,
		remote:    remote,
		startedAt: time.Now(),
	}
	closeEvt := func(in, out int64, err error) {
		if h := t.opts.Handler; h != nil {
			h.OnDataClose(t.EventKey(), connID, t.opts.Local, remote, in, out, time.Since(ac.startedAt), err)
		}
	}
	if dialer == nil {
		closeEvt(0, 0, ErrDataDialFailed.With(nil, "no control connection"))
		return
	}

	host, port := transport.SplitHostPort(addr)
	dialCtx, cancelDial := context.WithTimeout(context.Background(), dialTimeout)
	edge, err := dialer.Dial(dialCtx, host, port)
	cancelDial()
	if err != nil {
		closeEvt(0, 0, ErrDataDialFailed.With(err, string(dialer.Kind())))
		return
	}
	pc := proto.NewConn(edge)

	// Dial the local service before reporting ready, as on the mux path. The
	// edge answers the visitor with a non-OK status. The dial uses part of the
	// edge connect-back timeout.
	local, status, dialErr := t.dialTarget(target.port)
	if dialErr != nil {
		_ = pc.SendConnectionReady(&proto.ConnectionReadyPayload{ConnectionID: connID, Status: status})
		edge.Close()
		closeEvt(0, 0, dialErr)
		return
	}
	if err := pc.SendConnectionReady(&proto.ConnectionReadyPayload{ConnectionID: connID, Status: http.StatusOK}); err != nil {
		local.Close()
		edge.Close()
		closeEvt(0, 0, ErrDataDialFailed.With(err, "connection ready"))
		return
	}

	t.serveData(ac, connID, edge, local, remote, target)
}

// serveData copies between the edge and local connections and reports the
// connection in the live view.
func (t *Tunnel) serveData(ac *activeConn, connID string, edge, local net.Conn, remote string, target connTarget) {
	closeEvt := func(in, out int64, err error) {
		if h := t.opts.Handler; h != nil {
			h.OnDataClose(t.EventKey(), connID, ac.local, remote, in, out, time.Since(ac.startedAt), err)
		}
	}

	ac.edge = edge
	ac.localConn = local
	if t.IsDevice() {
		ac.local = net.JoinHostPort(t.opts.Host, strconv.Itoa(int(target.port)))
		ac.port = target.port
		ac.consumer = target.consumer
	}
	t.addActiveConn(ac)
	t.totalConns.Add(1)
	defer t.removeActiveConn(connID)

	if h := t.opts.Handler; h != nil {
		h.OnDataConn(t.EventKey(), DataConnInfo{
			ConnID:   connID,
			Target:   ac.local,
			Remote:   remote,
			Consumer: target.consumer,
			Port:     target.port,
		})
	}

	// The inspector reads a copy of the traffic; on a device it uses the port protocol.
	reqSrc, respSrc := io.Reader(edge), io.Reader(local)
	if insp := t.newInspectorFor(target.protocol, target.port); insp != nil {
		reqSrc = insp.wrapRequest(edge)
		respSrc = insp.wrapResponse(local)
	}

	var (
		wg            sync.WaitGroup
		inErr, outErr error
	)
	wg.Go(func() {
		inErr = copyWithCounters(local, reqSrc, &ac.bytesIn, &t.totalBytesIn)
		halfCloseOrClose(local)
	})
	wg.Go(func() {
		outErr = copyWithCounters(edge, respSrc, &ac.bytesOut, &t.totalBytesOut)
		halfCloseOrClose(edge)
	})
	wg.Wait()
	edge.Close()
	local.Close()

	closeEvt(ac.bytesIn.Load(), ac.bytesOut.Load(), firstCopyError(inErr, outErr))
}

// halfCloseOrClose signals EOF to the peer. It half-closes when supported and
// closes otherwise, so the paired copy loop returns.
func halfCloseOrClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// copyBufPool holds per-direction proxy buffers, two per connection. It stores
// slice pointers because boxing a slice header allocates.
var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufferSize)
		return &buf
	},
}

// copyWithCounters copies src to dst, adding each write to every counter,
// and returns nil at end of stream, else the read or write error. It avoids
// io.Copy, whose splice path between TCP connections bypasses the counters.
func copyWithCounters(dst io.Writer, src io.Reader, counters ...*atomic.Int64) error {
	bufp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufp)
	buf := *bufp
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				for _, c := range counters {
					c.Add(int64(nw))
				}
			}
			if werr != nil {
				return werr
			}
			if nr != nw {
				return io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

// ignoreClosed drops errors from a normal peer close, ECONNRESET or EPIPE on
// dial-back and RST_STREAM with CANCEL, NO_ERROR or STREAM_CLOSED on the mux.
// Keep in sync with access.isNormalClose.
func ignoreClosed(err error) error {
	if err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, http.ErrBodyReadAfterClose) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) {
		return nil
	}
	if streamErr, ok := errors.AsType[http2.StreamError](err); ok {
		switch streamErr.Code {
		case http2.ErrCodeCancel, http2.ErrCodeNo, http2.ErrCodeStreamClosed:
			return nil
		}
	}
	return err
}

// firstCopyError returns the first error from either copy direction that is
// not a normal close, wrapped in ErrRelayFailed.
func firstCopyError(errs ...error) error {
	for _, err := range errs {
		if e := ignoreClosed(err); e != nil {
			return ErrRelayFailed.With(e, "")
		}
	}
	return nil
}

func (t *Tunnel) closeConn() {
	t.closing.Store(true)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil {
		_ = t.conn.SendShutdown("agent disconnecting")
	}
	if t.raw != nil {
		_ = t.raw.Close()
		t.raw = nil
	}
	t.conn = nil
}

// kickSession records k for Run and ends the control session with cause, only
// while sessionDone is still the current session's channel: a reader that
// outlived its session never kicks the next one. Run replaces the channel
// under mu. As signalDisconnected, it keeps a cause recorded first.
func (t *Tunnel) kickSession(k *kick, sessionDone <-chan struct{}, cause error) {
	t.mu.Lock()
	current := (<-chan struct{})(t.disconnected) == sessionDone
	if current {
		t.kicked.Store(k)
		select {
		case <-t.disconnected:
		default:
			t.endCause = cause
		}
		safeClose(t.disconnected)
	}
	t.mu.Unlock()
	if current {
		t.interruptReader()
	}
}

// terminalShutdown reports whether sd, once kickOf has taken a device's
// hinted Shutdown, ends the tunnel: it is not retryable.
func terminalShutdown(sd *proto.ShutdownPayload) bool {
	return sd != nil && sd.Retryable != nil && !*sd.Retryable
}

// errRollover ends a device session so the next one presents the renewed certificate.
var errRollover = errors.New("reconnecting with the renewed certificate")

// shutdownCause is the disconnect cause of a retryable Shutdown sd (nil when
// it did not parse), its wire text stripped of terminal controls.
func shutdownCause(sd *proto.ShutdownPayload) error {
	msg := "the edge ended the session"
	if sd == nil {
		return errors.New(msg)
	}
	if reason := sanitizeDisplay(sd.Reason); reason != "" {
		msg += ": " + reason
	}
	if code := sanitizeDisplay(sd.Code); code != "" {
		msg += " [" + code + "]"
	}
	return errors.New(msg)
}

// controlReadFailed is the disconnect cause of a failed control read: the
// edge closing the connection reads as io.EOF.
func controlReadFailed(err error) error {
	if errors.Is(err, io.EOF) {
		return errors.New("the edge closed the control connection")
	}
	return fmt.Errorf("read the control connection: %w", err)
}

// endOnShutdown records the terminal Shutdown sd as the tunnel's error,
// reports it and stops the tunnel.
func (t *Tunnel) endOnShutdown(sd *proto.ShutdownPayload) {
	reason := sd.Reason
	if reason == "" {
		reason = "edge closed the tunnel"
	}
	t.mu.RLock()
	presented := t.presented
	t.mu.RUnlock()
	t.setTerminalError(&RegistrationError{
		Message:   reason,
		Code:      sd.Code,
		LimitType: sd.LimitType,
		Serial:    presentedSerial(presented),
	})
	t.emitShutdown(reason, sd.Code, sd.LimitType, false)
	t.Stop()
}

// signalDisconnected ends the current control session with cause, the reason
// OnDisconnected reports; only the first cause of a session is kept, and a
// nil cause (a teardown already under way) records none.
func (t *Tunnel) signalDisconnected(cause error) {
	t.mu.Lock()
	select {
	case <-t.disconnected:
	default:
		t.endCause = cause
	}
	safeClose(t.disconnected)
	t.mu.Unlock()
	// Wake a reader parked on a long deadline so it observes the signal
	// (no-op when the reader itself is the caller).
	t.interruptReader()
}

// setState enters s and reports whether the state changed. A change sets
// Since and notifies the handler and OnStatus.
func (t *Tunnel) setState(s State) bool {
	// statusMu orders the change with Status, so it never pairs the new state
	// with the old Since.
	t.statusMu.Lock()
	old := State(t.state.Load())
	// A stopped tunnel stays stopped, whatever event arrives late.
	if old == s || old == StateStopped {
		t.statusMu.Unlock()
		return false
	}
	t.state.Store(int32(s))
	t.stateSince = t.now()
	t.statusMu.Unlock()
	if h := t.opts.Handler; h != nil {
		h.OnStateChange(t.EventKey(), old, s)
	}
	t.notifyStatus()
	return true
}

func (t *Tunnel) setTerminalError(err error) {
	t.terminalMu.Lock()
	defer t.terminalMu.Unlock()
	if t.terminalErr == nil {
		t.terminalErr = err
	}
}

func (t *Tunnel) consumeTerminalError() error {
	t.terminalMu.Lock()
	defer t.terminalMu.Unlock()
	return t.terminalErr
}

func (t *Tunnel) snapshotConn() *proto.Conn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.conn
}

func (t *Tunnel) snapshotConnPair() (net.Conn, *proto.Conn) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.raw, t.conn
}

func (t *Tunnel) emitConnected() {
	h := t.opts.Handler
	if h == nil {
		return
	}
	t.mu.RLock()
	info := t.info
	t.mu.RUnlock()
	info.Device = t.IsDevice()
	info.Ports = t.Ports()
	h.OnConnected(t.EventKey(), info)
}
func (t *Tunnel) emitDisconnected(err error) {
	if h := t.opts.Handler; h != nil {
		h.OnDisconnected(t.EventKey(), err)
	}
}
func (t *Tunnel) emitError(err error) {
	if h := t.opts.Handler; h != nil {
		h.OnError(t.EventKey(), err)
	}
}
func (t *Tunnel) emitShutdown(reason, code string, limit proto.LimitType, retryable bool) {
	if h := t.opts.Handler; h != nil {
		h.OnShutdownPolicy(t.EventKey(), reason, code, limit, retryable)
	}
}

func (t *Tunnel) cancelled(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-t.shutdown:
		return true
	default:
		return false
	}
}

func (t *Tunnel) wait(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-t.shutdown:
		return false
	case <-t.retryNow:
		return true
	case <-t.after(d):
		return true
	}
}

// backoffFor returns a 1.5^(n-1) second delay capped at maxBackoff with
// up to 25% jitter added on top.
func backoffFor(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	base := time.Duration(float64(time.Second) * math.Pow(1.5, float64(attempt-1)))
	base = min(base, maxBackoff)
	return base + jitter(base/4)
}

func jitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return time.Duration(int(b[0])) * limit / 256
}

// RegistrationError is in Run's error when the edge refuses the tunnel, or
// when a device's credential lost its renewed certificate (local code AG001).
type RegistrationError struct {
	// Message and Code are the edge's, sanitized by the proto parsers, or
	// the local AG001 message and code.
	Message   string
	Code      string
	LimitType proto.LimitType
	Retryable bool
	// RetryAfter is the edge's retry_after hint: the control plane lifts the
	// refusal without local action, or the edge's reconnect back-off ends.
	// Zero when absent.
	RetryAfter time.Duration
	// Serial is the refused device certificate's serial, empty for a tunnel.
	Serial string
	// Err is a local failure after the refusal, such as a failed certificate renewal.
	Err error
}

// Error is the message, its limit, and the cause for logs.
func (e *RegistrationError) Error() string {
	s := e.RemoteMessage()
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *RegistrationError) Unwrap() error { return e.Err }

// RemoteMessage is the message and its limit, without the cause (errcode.Remote).
func (e *RegistrationError) RemoteMessage() string {
	s := e.Message
	if e.LimitType != "" && e.LimitType != proto.LimitUnspecified {
		s += " [limit=" + string(e.LimitType) + "]"
	}
	return s
}

// RemoteCode is the edge's code, or AG001 (errcode.Remote).
func (e *RegistrationError) RemoteCode() string { return e.Code }

// registrationErrorFrom is the refusal of ack, whose text
// proto.ParseRegisterAck has sanitized.
func registrationErrorFrom(ack *proto.RegisterAckPayload) *RegistrationError {
	msg := ack.Error
	if msg == "" {
		msg = "registration rejected"
	}
	retryable := true
	if ack.Retryable != nil {
		retryable = *ack.Retryable
	}
	return &RegistrationError{
		Message:    msg,
		Code:       ack.ErrorCode,
		LimitType:  ack.LimitType,
		Retryable:  retryable,
		RetryAfter: time.Duration(ack.RetryAfter) * time.Second,
	}
}

// dialBudget returns the per-transport dial budget: the configured timeout,
// else 2 s doubling per consecutive failure up to 16 s, so fallback stays
// fast on healthy networks and slow links can still finish a TLS handshake.
// The winning dialer keeps the widened budget for data dials.
func dialBudget(configured time.Duration, attempt int) time.Duration {
	if configured != 0 {
		return configured
	}
	if attempt > 3 {
		attempt = 3
	}
	return 2 * time.Second << attempt
}

// sniForAddr returns the SNI for a dial address. The configured edge host is
// used as is. A redirect target gets its zone connect host, the first label
// replaced by the connect label. Without a zone it returns the host.
func sniForAddr(originalEdge, addr string) string {
	origHost, _ := transport.SplitHostPort(originalEdge)
	addrHost, _ := transport.SplitHostPort(addr)
	if addrHost == "" || addrHost == origHost {
		return origHost
	}
	if _, err := netip.ParseAddr(origHost); err == nil {
		return origHost
	}
	connectLabel, _, ok := strings.Cut(origHost, ".")
	if !ok || connectLabel == "" {
		return origHost
	}
	_, zone, ok := strings.Cut(addrHost, ".")
	if !ok || zone == "" {
		return origHost
	}
	return connectLabel + "." + zone
}

// registerPayload is the Register of a new control session. It records the
// Full Disk Access reading it carries, which that session's report loop
// starts from, so a change after this read is reported once registered.
func (t *Tunnel) registerPayload(nonce string) *proto.RegisterPayload {
	t.mu.Lock()
	resumeID := t.sessionID
	fda := t.opts.FullDiskAccess.Load()
	t.registeredFDA = fda
	t.mu.Unlock()
	return &proto.RegisterPayload{
		Token:           t.opts.Token,
		Kind:            t.opts.Kind,
		Protocol:        t.opts.Protocol,
		ClientName:      t.opts.ClientName,
		AllowedPorts:    wirePortRanges(t.opts.AllowPorts),
		Timestamp:       time.Now().Unix(),
		Nonce:           nonce,
		AgentVersion:    t.opts.AgentVersion,
		AgentOS:         runtime.GOOS + "/" + runtime.GOARCH,
		ResumeSessionID: resumeID,
		Capabilities:    t.opts.Capabilities,
		Logins:          t.opts.Logins,
		Desktop:         t.opts.Desktop,
		SessionAuth:     t.opts.SessionAuth,
		SessionAccount:  t.opts.SessionAccount,
		AllowRootLogin:  t.opts.AllowRootLogin,
		FullDiskAccess:  fda,
	}
}

func newNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// safeClose closes ch unless it is already closed. Callers must hold t.mu.
func safeClose(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

// wirePortRanges converts a ceiling for the Register payload.
func wirePortRanges(c ports.Ceiling) []proto.PortRange {
	if len(c) == 0 {
		return nil
	}
	out := make([]proto.PortRange, len(c))
	for i, r := range c {
		out[i] = proto.PortRange{From: r.From, To: r.To}
	}
	return out
}

// presentedSerial is p's certificate serial, empty for nil.
func presentedSerial(p *identity.Presentation) string {
	if p == nil {
		return ""
	}
	return p.Serial
}
