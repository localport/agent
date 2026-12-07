package identity

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// Edge refusal codes the registrar acts on, from RegisterAck.error_code.
const (
	// codeCertExpired: the device certificate is outside its validity period.
	codeCertExpired = "SE006"
	// codeDeviceCertRefused: the certificate is not the device's current or
	// pending one, or the device is revoked or removed.
	codeDeviceCertRefused = "SE031"
)

// RolloverDeadline is how long before the current certificate expires the
// device switches to a pending one even while sessions are open.
const RolloverDeadline = 24 * time.Hour

// ErrPendingLost means the renewed certificate this process already
// registered with is gone from the store, and the certificate before it may be
// superseded. Enrolling the device again is the only way back.
var ErrPendingLost = errcode.New(errcode.PendingLost)

// DeviceRegistrar chooses the certificate a device registers with and carries
// a renewed certificate from pending to current:
//
//   - A pending certificate, when one exists, is always presented, so a
//     restart after the control plane promoted it registers with it.
//   - Once a pending certificate was presented, its predecessor never is: the
//     control plane may have superseded it. A current certificate that is
//     neither (a new enrolment) is presented.
//   - Promote, which deletes the previous key, runs only after a RegisterAck
//     on the pending certificate and is retried until it lands or the holder
//     reports the pending certificate replaced or gone.
//   - Each presented serial has its own TLS session cache, so the first
//     handshake after a switch sends the new certificate instead of resuming.
//
// It signs through the device's holder and is safe for concurrent use.
type DeviceRegistrar struct {
	device  *HeldDevice
	ref     Ref
	onEvent func(string)

	mu sync.Mutex
	// attempted is the serial of the last pending certificate presented;
	// attemptedFrom, its predecessor, is never presented again.
	attempted, attemptedFrom string
	// unpromoted is an acknowledged serial Promote has not made current yet.
	unpromoted  string
	cacheSerial string
	cache       tls.ClientSessionCache
	// registered is the certificate of the last acknowledged Presentation.
	registered *tls.Certificate
}

// Presentation is the certificate offered at one registration.
type Presentation struct {
	Certificate  *tls.Certificate
	Serial       string
	Pending      bool
	SessionCache tls.ClientSessionCache
}

// NewDeviceRegistrar returns the registrar of device. onEvent, optional,
// receives one line per rollover transition.
func NewDeviceRegistrar(device *HeldDevice, onEvent func(string)) *DeviceRegistrar {
	return &DeviceRegistrar{device: device, ref: device.Ref(), onEvent: onEvent}
}

func (r *DeviceRegistrar) log(format string, args ...any) {
	if r.onEvent != nil {
		r.onEvent(fmt.Sprintf(format, args...))
	}
}

// Present returns the certificate for the next registration. A holder error
// is returned as is for the caller to retry; nothing is deleted.
func (r *DeviceRegistrar) Present() (*Presentation, error) {
	m, err := r.device.Material()
	if err != nil {
		return nil, err
	}
	chosen, pending := m.Current, m.Pending != nil
	if pending {
		chosen = *m.Pending
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	serial := chosen.Meta.Serial
	if !pending && r.attempted != "" && serial != r.attempted {
		// A current serial other than the attempted one and its predecessor
		// is a new enrolment (Save drops pending.json), which starts over.
		if r.attemptedFrom == "" || serial == r.attemptedFrom {
			return nil, ErrPendingLost
		}
		r.log("identity: %s was enrolled again; registering with certificate %s", r.ref, serial)
		r.attempted, r.attemptedFrom = "", ""
	}
	cert, err := r.device.TLSCertificate(chosen)
	if err != nil {
		return nil, err
	}
	if pending {
		r.attempted, r.attemptedFrom = serial, chosen.Meta.RenewedFrom
	}
	if r.cacheSerial != serial {
		r.cache = tls.NewLRUClientSessionCache(4)
		r.cacheSerial = serial
	}
	return &Presentation{Certificate: cert, Serial: serial, Pending: pending, SessionCache: r.cache}, nil
}

// Registered records that the edge accepted p: RegisteredCertificate returns
// p's certificate from then on. A pending certificate is promoted to current;
// when the store cannot promote it yet, Tick retries.
func (r *DeviceRegistrar) Registered(p *Presentation) {
	r.mu.Lock()
	r.registered = p.Certificate
	if !p.Pending {
		r.mu.Unlock()
		return
	}
	r.unpromoted = p.Serial
	r.mu.Unlock()
	r.promote()
}

// RegisteredCertificate returns the certificate, with its key, of the last
// acknowledged registration, and false before the first. It can differ from
// Store.Load between a RegisterAck on a renewed certificate and its promotion;
// the edge binds sessions to this one.
func (r *DeviceRegistrar) RegisteredCertificate() (*tls.Certificate, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registered, r.registered != nil
}

func (r *DeviceRegistrar) promote() {
	r.mu.Lock()
	serial := r.unpromoted
	r.mu.Unlock()
	if serial == "" {
		return
	}
	// A reconnect before the promotion landed acknowledges the same serial
	// again; Promote then only finishes cleanup and is not reported.
	already := false
	if m, err := r.device.Material(); err == nil {
		already = m.Current.Meta.Serial == serial
	}
	err := r.device.Promote(serial)
	done := err == nil || errors.Is(err, ErrPendingChanged) || errors.Is(err, ErrNoPending)
	switch {
	case err == nil && already:
	case err == nil:
		r.log("identity: %s now registers with its renewed certificate", r.ref)
	case errors.Is(err, ErrRenewalInProgress), errors.Is(err, ErrStoreBusy):
	case done:
		r.log("identity: %s: renewed certificate not promoted: %s", r.ref, errcode.Line(err))
	default:
		r.log("identity: %s: promoting the renewed certificate failed, retrying: %s", r.ref, errcode.Line(err))
	}
	if done {
		r.mu.Lock()
		if r.unpromoted == serial {
			r.unpromoted = ""
		}
		r.mu.Unlock()
	}
}

// Refused acts on a registration the edge refused with code and reports
// whether to retry:
//
//   - SE006 (expired) retries: the holder renews an expired certificate and
//     the next registration presents it, until the holder reports a
//     definitive renewal refusal (DeviceMaterial.Refused).
//   - SE031 on a pending certificate retries after asking the holder to renew
//     again from the pending key (DeviceHolder.RenewPending), until a
//     definitive renewal refusal.
//
// Any other code keeps the edge's verdict (retry is false).
func (r *DeviceRegistrar) Refused(ctx context.Context, p *Presentation, code string) (retry bool, err error) {
	switch {
	case code == codeCertExpired:
		if refused := r.renewalRefused(); refused != nil {
			return false, ErrExpiredNotRenewed.With(refused, r.ref.String())
		}
		return true, nil
	case code == codeDeviceCertRefused && p.Pending:
		if refused := r.renewalRefused(); refused != nil {
			return false, refused
		}
		if err := r.device.RenewPending(p.Serial); err != nil {
			r.log("identity: %s: renewing the refused certificate failed, retrying: %s", r.ref, errcode.Line(err))
		}
		return true, nil
	}
	return false, nil
}

// ErrExpiredNotRenewed ends a device whose certificate expired (SE006) while
// its renewal stands refused; only a new enrolment serves it again. It wraps
// the renewal refusal.
var ErrExpiredNotRenewed = errcode.New(errcode.ExpiredNotRenewed)

// renewalRefused is the definitive renewal refusal the holder last
// reported for the device, nil when none stands.
func (r *DeviceRegistrar) renewalRefused() error {
	if m := r.device.Latest(); m != nil && m.Refused != nil {
		return m.Refused.Err()
	}
	return nil
}

// DefinitiveRefusal reports whether the control plane refused a renewal for
// good: any 4xx except 429, the in-flight 409 (InFlight) and SE040, which an
// admin's Reconnect lifts; or a credential that does not renew.
func DefinitiveRefusal(err error) bool {
	if errors.Is(err, ErrNotRenewable) {
		return true
	}
	apiErr, ok := errors.AsType[*APIError](err)
	return ok && apiErr.Status >= 400 && apiErr.Status < 500 &&
		apiErr.Status != http.StatusTooManyRequests && !InFlight(err) && apiErr.Code != CodeDeviceDisabled
}

// Tick retries a promotion the store refused earlier and reports whether a
// session registered with p should end so the device registers with its
// pending certificate: due when the pending serial differs from p's, forced
// once the current certificate is within RolloverDeadline of expiry. A holder
// error reports nothing due.
func (r *DeviceRegistrar) Tick(p *Presentation, now time.Time) (due, force bool) {
	r.promote()
	if p == nil {
		return false, false
	}
	m, err := r.device.Material()
	if err != nil || m.Pending == nil || m.Pending.Meta.Serial == p.Serial {
		return false, false
	}
	return true, !now.Before(m.Current.Meta.NotAfter.Add(-RolloverDeadline))
}
