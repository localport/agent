package launcher

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net"
	"sync"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/recording"
)

// MonitorOpener opens a monitor connection: Client.OpenMonitor for the
// launcher, InProcess.Open for a holder this process serves.
type MonitorOpener func(ctx context.Context) (*Monitor, error)

// MonitorLink is one of the agent's monitor connections, opened on first use
// and opened again on the call after it ended (a launcher restart, a failed
// exchange). A call on a connection that ends fails; the next call reopens.
// A ConnContext belongs to the connection it opened on and ends with it. It
// implements identity.DeviceHolder and is safe for concurrent use.
type MonitorLink struct {
	open MonitorOpener

	mu     sync.Mutex
	m      *Monitor
	closed bool
}

// NewMonitorLink returns a link that opens its connections with open.
func NewMonitorLink(open MonitorOpener) *MonitorLink { return &MonitorLink{open: open} }

var _ identity.DeviceHolder = (*MonitorLink)(nil)

// monitor returns the open connection, opening one when there is none or
// the last one ended.
func (l *MonitorLink) monitor() (*Monitor, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrMonitorClosed
	}
	if l.m != nil && !l.m.ended() {
		return l.m, nil
	}
	m, err := l.open(context.Background())
	if err != nil {
		return nil, err
	}
	l.m = m
	return m, nil
}

// Close ends the connection; later calls return ErrMonitorClosed.
func (l *MonitorLink) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.m == nil {
		return nil
	}
	return l.m.Close()
}

func (l *MonitorLink) signature(req MonitorRequest) ([]byte, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.signature(req)
}

// TLSSigner returns the signer of leaf's key for a TLS 1.3 client handshake
// (Monitor.TLSSigner), on whichever connection is open when it signs.
func (l *MonitorLink) TLSSigner(leaf *x509.Certificate) crypto.Signer {
	return &deviceSigner{m: l, leaf: leaf, key: SPKIHash(leaf)}
}

// OpenContext opens a connection context (Monitor.OpenContext).
func (l *MonitorLink) OpenContext(leaf *x509.Certificate) (*ConnContext, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.OpenContext(leaf)
}

// Material is Monitor.Material.
func (l *MonitorLink) Material(ref identity.Ref) (*identity.DeviceMaterial, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.Material(ref)
}

// RenewPending is Monitor.RenewPending.
func (l *MonitorLink) RenewPending(ref identity.Ref, serial string) error {
	m, err := l.monitor()
	if err != nil {
		return err
	}
	return m.RenewPending(ref, serial)
}

// RefreshKeys is Monitor.RefreshKeys.
func (l *MonitorLink) RefreshKeys(ref identity.Ref) (bool, error) {
	m, err := l.monitor()
	if err != nil {
		return false, err
	}
	return m.RefreshKeys(ref)
}

// Watch is Monitor.Watch.
func (l *MonitorLink) Watch(devices []WatchedDevice) ([]WatchedMaterial, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.Watch(devices)
}

// Promote is Monitor.Promote.
func (l *MonitorLink) Promote(ref identity.Ref, serial string) (*identity.DeviceMaterial, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.Promote(ref, serial)
}

// Hint is Monitor.Hint.
func (l *MonitorLink) Hint(ref identity.Ref, kids []string) (bool, *identity.DeviceMaterial, error) {
	m, err := l.monitor()
	if err != nil {
		return false, nil, err
	}
	return m.Hint(ref, kids)
}

// SignRecordingOpen is Monitor.SignRecordingOpen.
func (l *MonitorLink) SignRecordingOpen(leaf *x509.Certificate, r RecordingOpenSign) ([]byte, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.SignRecordingOpen(leaf, r)
}

// SignRecordingOpenFailed is Monitor.SignRecordingOpenFailed.
func (l *MonitorLink) SignRecordingOpenFailed(leaf *x509.Certificate, r RecordingOpenFailedSign) ([]byte, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.SignRecordingOpenFailed(leaf, r)
}

// SignRecordingComplete is Monitor.SignRecordingComplete.
func (l *MonitorLink) SignRecordingComplete(leaf *x509.Certificate, r RecordingCompleteSign) ([]byte, error) {
	m, err := l.monitor()
	if err != nil {
		return nil, err
	}
	return m.SignRecordingComplete(leaf, r)
}

// SignRecordingRequest is Monitor.SignRecordingRequest.
func (l *MonitorLink) SignRecordingRequest(leaf *x509.Certificate, r RecordingRequestSign) (recording.RequestProof, error) {
	m, err := l.monitor()
	if err != nil {
		return recording.RequestProof{}, err
	}
	return m.SignRecordingRequest(leaf, r)
}

// DeviceLinks is the device service's identity.DeviceHolder over three
// monitor links: sign carries TLS and recording signatures (the signer
// TLSSigner returns), store carries material, promotion, hints and refresh
// requests, and watch carries the watch long poll. A watch takes up to
// watchTimeout; on its own link it delays no signature or store request.
type DeviceLinks struct {
	sign  *MonitorLink
	store *MonitorLink
	watch *MonitorLink
}

// NewDeviceLinks returns the three links, each opening connections with open.
func NewDeviceLinks(open MonitorOpener) *DeviceLinks {
	return &DeviceLinks{sign: NewMonitorLink(open), store: NewMonitorLink(open), watch: NewMonitorLink(open)}
}

var _ identity.DeviceHolder = (*DeviceLinks)(nil)

// Close ends the links.
func (d *DeviceLinks) Close() error {
	return errors.Join(d.sign.Close(), d.store.Close(), d.watch.Close())
}

// TLSSigner is MonitorLink.TLSSigner on the signing link.
func (d *DeviceLinks) TLSSigner(leaf *x509.Certificate) crypto.Signer { return d.sign.TLSSigner(leaf) }

// Material is MonitorLink.Material on the store link.
func (d *DeviceLinks) Material(ref identity.Ref) (*identity.DeviceMaterial, error) {
	return d.store.Material(ref)
}

// RenewPending is MonitorLink.RenewPending on the store link.
func (d *DeviceLinks) RenewPending(ref identity.Ref, serial string) error {
	return d.store.RenewPending(ref, serial)
}

// RefreshKeys is MonitorLink.RefreshKeys on the store link.
func (d *DeviceLinks) RefreshKeys(ref identity.Ref) (bool, error) { return d.store.RefreshKeys(ref) }

// Watch is MonitorLink.Watch on the watch link.
func (d *DeviceLinks) Watch(devices []WatchedDevice) ([]WatchedMaterial, error) {
	return d.watch.Watch(devices)
}

// Promote is MonitorLink.Promote on the store link.
func (d *DeviceLinks) Promote(ref identity.Ref, serial string) (*identity.DeviceMaterial, error) {
	return d.store.Promote(ref, serial)
}

// Hint is MonitorLink.Hint on the store link.
func (d *DeviceLinks) Hint(ref identity.Ref, kids []string) (bool, *identity.DeviceMaterial, error) {
	return d.store.Hint(ref, kids)
}

// sessionLinks is how many monitor connections carry connection contexts:
// with maxConnContexts each they reach the launcher's maxContexts, and with
// the agent's three DeviceLinks links they stay under maxMonitors.
const sessionLinks = maxContexts / maxConnContexts

// SessionMonitors opens connection contexts on up to sessionLinks monitor
// connections, each opened when the ones before it are full.
type SessionMonitors struct {
	links []*MonitorLink
}

// NewSessionMonitors returns a context opener that opens connections with open.
func NewSessionMonitors(open MonitorOpener) *SessionMonitors {
	p := &SessionMonitors{links: make([]*MonitorLink, sessionLinks)}
	for i := range p.links {
		p.links[i] = NewMonitorLink(open)
	}
	return p
}

// OpenContext opens a context on the first connection with room. It returns
// the last refusal or failure when none has room.
func (p *SessionMonitors) OpenContext(leaf *x509.Certificate) (*ConnContext, error) {
	var last error
	for _, l := range p.links {
		c, err := l.OpenContext(leaf)
		if err == nil {
			return c, nil
		}
		last = err
		if CodeOf(err) != CodeContextLimit {
			return nil, err
		}
	}
	return nil, last
}

// Close ends every connection and with them every context.
func (p *SessionMonitors) Close() error {
	var errs []error
	for _, l := range p.links {
		errs = append(errs, l.Close())
	}
	return errors.Join(errs...)
}

// InProcess serves monitor connections inside this process over a
// StoreHolder, for an agent that may open its store itself: the key stays in
// this process and the agent's code takes the same path as with the launcher.
type InProcess struct {
	svc    *monitorService
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// ServeInProcess returns the in-process service over holder. Close ends it.
func ServeInProcess(holder *StoreHolder, log func(format string, args ...any)) *InProcess {
	ctx, cancel := context.WithCancel(context.Background())
	return &InProcess{svc: serverMonitor(nil, holder, log), ctx: ctx, cancel: cancel}
}

// Open opens a monitor connection to the service. It takes a slot of the
// service's maxMonitors as a launcher connection does.
func (p *InProcess) Open(context.Context) (*Monitor, error) {
	agent, served := net.Pipe()
	ok, open := p.svc.enter(served)
	if !ok {
		agent.Close()
		served.Close()
		if !open {
			return nil, ErrMonitorClosed
		}
		return nil, Refusal(CodeMonitorLimit)
	}
	p.wg.Go(func() {
		defer p.svc.leave(served)
		p.svc.serve(p.ctx, served)
	})
	return newMonitor(agent), nil
}

// Close closes every connection, waits for their requests in flight and
// releases the holder's begun renewal.
func (p *InProcess) Close() {
	p.svc.stop()
	p.cancel()
	p.wg.Wait()
}
