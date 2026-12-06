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

// MonitorLink is one of the agent's monitor connections, opened on first use.
// A call on a connection that ends (a launcher restart, a failed exchange)
// fails and the next call reopens it. It carries no connection contexts
// (SessionMonitors). It is an identity.DeviceHolder, safe for concurrent use.
type MonitorLink struct {
	open MonitorOpener

	mu     sync.Mutex
	m      *Monitor
	closed bool
	// opening is closed when the open in progress ends; nil when none runs.
	// The open runs without mu, so Close never waits for it.
	opening chan struct{}
}

// NewMonitorLink returns a link that opens its connections with open.
func NewMonitorLink(open MonitorOpener) *MonitorLink { return &MonitorLink{open: open} }

var _ identity.DeviceHolder = (*MonitorLink)(nil)

// monitor returns the open connection, opening one when there is none or
// the last one ended. One open runs at a time; other callers wait for it.
// A connection opened after Close is closed at once.
func (l *MonitorLink) monitor() (*Monitor, error) {
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, ErrMonitorClosed
		}
		if m := l.m; m != nil && !m.ended() {
			l.mu.Unlock()
			return m, nil
		}
		if wait := l.opening; wait != nil {
			l.mu.Unlock()
			<-wait
			continue
		}
		done := make(chan struct{})
		l.opening = done
		l.mu.Unlock()

		m, err := l.open(context.Background())
		l.mu.Lock()
		l.opening = nil
		close(done)
		if err == nil && l.closed {
			_ = m.Close()
			m, err = nil, ErrMonitorClosed
		}
		if err == nil {
			l.m = m
		}
		l.mu.Unlock()
		return m, err
	}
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
func (l *MonitorLink) RefreshKeys(ref identity.Ref) (identity.FetchID, error) {
	m, err := l.monitor()
	if err != nil {
		return identity.FetchID{}, err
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
func (d *DeviceLinks) RefreshKeys(ref identity.Ref) (identity.FetchID, error) {
	return d.store.RefreshKeys(ref)
}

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

// SessionMonitors opens each connection context on a monitor connection of
// its own, as OpenSSH runs one monitor per connection: a request that waits
// in the launcher (a Windows logon) holds up no other connection. The context
// owns its connection and closes it at End.
type SessionMonitors struct {
	open MonitorOpener

	mu     sync.Mutex
	live   map[*Monitor]struct{}
	closed bool
}

// NewSessionMonitors returns a context opener that opens connections with open.
func NewSessionMonitors(open MonitorOpener) *SessionMonitors {
	return &SessionMonitors{open: open, live: make(map[*Monitor]struct{})}
}

// OpenContext opens a monitor connection and a context on it. A failed
// context open closes the connection.
func (p *SessionMonitors) OpenContext(leaf *x509.Certificate) (*ConnContext, error) {
	m, err := p.open(context.Background())
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = m.Close()
		return nil, ErrMonitorClosed
	}
	p.live[m] = struct{}{}
	p.mu.Unlock()
	c, err := m.OpenContext(leaf)
	if err != nil {
		p.release(m)
		return nil, err
	}
	c.release = func() { p.release(m) }
	return c, nil
}

// release closes m and forgets it.
func (p *SessionMonitors) release(m *Monitor) {
	p.mu.Lock()
	delete(p.live, m)
	p.mu.Unlock()
	_ = m.Close()
}

// Close ends every open connection and its contexts. Later opens fail.
func (p *SessionMonitors) Close() error {
	p.mu.Lock()
	p.closed = true
	live := make([]*Monitor, 0, len(p.live))
	for m := range p.live {
		live = append(live, m)
	}
	clear(p.live)
	p.mu.Unlock()
	var errs []error
	for _, m := range live {
		errs = append(errs, m.Close())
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
	return &InProcess{svc: serverMonitor(nil, holder, 0, log), ctx: ctx, cancel: cancel}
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
