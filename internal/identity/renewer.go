package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/localport/agent/internal/errcode"
)

const (
	// maxSleep caps one sleep, so a machine that suspends for a week, or whose
	// credential another process renewed, re-evaluates on a bounded schedule.
	maxSleep = 6 * time.Hour

	// Retries back off in minutes: a setup-token certificate's renew_after
	// leaves at least an hour before expiry, and an expired device
	// certificate still renews.
	minRetry = time.Minute
	maxRetry = time.Hour

	// minInterval floors the gap between renewal attempts, so a certificate
	// issued already past its renew_after does not renew in a tight loop.
	minInterval = time.Minute
)

// Renewer keeps one credential fresh on the renew_after the control plane
// sets. A consumer credential renews in this process from Store; a device
// credential renews through its custody (Device) in the process that holds
// the store, which keeps the key and stores the result.
type Renewer struct {
	// Store holds a consumer credential; Device is set instead for a device.
	Store  *Store
	Device *CustodyDevice
	Ref    Ref
	// OnEvent receives one line per notable transition. Optional.
	OnEvent func(string)

	// OnRefused, optional, receives each renewal DefinitiveRefusal reports,
	// and nil after a renewal lands. An expired certificate whose renewal was
	// refused is not sent again: the loop re-reads the credential every
	// maxRetry until it names another serial.
	OnRefused func(error)
	// OnRemoved, optional, receives a refusal that says the device was
	// deleted; the loop then ends.
	OnRemoved func(*RemovedError)

	// Client, when set, replaces NewClient(APIURL); tests set it.
	Client *Client

	// sleep, when set, replaces sleepCtx in Run. Tests drive the loop.
	sleep func(context.Context, time.Duration) bool
}

func (r *Renewer) wait(ctx context.Context, d time.Duration) bool {
	if r.sleep != nil {
		return r.sleep(ctx, d)
	}
	return sleepCtx(ctx, d)
}

func (r *Renewer) lock() (release func(), held bool, err error) {
	return r.Store.tryLock(r.Ref)
}

func (r *Renewer) log(format string, args ...any) {
	if r.OnEvent != nil {
		r.OnEvent(fmt.Sprintf(format, args...))
	}
}

// ErrRenewalInProgress means another writer, in any process, holds the
// credential's renewal lock; wait rather than renew beside it.
var ErrRenewalInProgress = errcode.New(errcode.RenewalInProgress)

// RenewOnce renews now and stores the result. A device credential renews from
// its current certificate and is stored as pending, replacing any earlier
// one, until the holder's Promote; its result carries no key.
//
// Renewals of one credential are serialized across processes by its file
// lock: `localport access` and a cron `localport identity renew` both write,
// and two renewals minutes apart orphan a certificate against the live cap.
// A device's custody holds the lock from BeginRenewal until the answer is
// stored or abandoned.
func (r *Renewer) RenewOnce(ctx context.Context) (*Material, error) {
	if r.Device != nil {
		return r.renewDevice(ctx, "")
	}
	release, held, err := r.lock()
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, ErrRenewalInProgress
	}
	defer release()

	cur, err := r.Store.Load(r.Ref)
	if err != nil {
		return nil, err
	}
	client := r.Client
	if client == nil {
		if client, err = NewClient(cur.Meta.APIURL); err != nil {
			return nil, err
		}
	}
	return r.renewLocked(ctx, client, cur)
}

// renewLocked renews the consumer credential cur through client and stores
// the result. The caller holds the renewal lock.
func (r *Renewer) renewLocked(ctx context.Context, client *Client, cur *Material) (*Material, error) {
	next, err := client.Renew(ctx, cur)
	if err != nil {
		return nil, err
	}
	if _, err := r.Store.saveLocked(next); err != nil {
		return nil, err
	}
	return next, nil
}

// renewDevice renews the device's current credential, or its pending one when
// pendingSerial names it, through its custody, which makes the next key,
// signs the proof, verifies the answer and stores it as pending with its key
// set. A definitive refusal is a *RemovedError or *RefusedError naming the
// serial presented. Its other errors match RenewPending's.
func (r *Renewer) renewDevice(ctx context.Context, pendingSerial string) (*Material, error) {
	m, err := r.Device.Material()
	if err != nil {
		return nil, err
	}
	from := m.Current
	if pendingSerial != "" {
		switch {
		case m.Pending == nil:
			return nil, ErrNoPending
		case m.Pending.Meta.Serial != pendingSerial:
			return nil, ErrPendingChanged
		}
		from = *m.Pending
	}
	leaf, err := from.Leaf()
	if err != nil {
		return nil, errUnreadable.With(err, r.Ref.String())
	}
	client := r.Client
	if client == nil {
		if client, err = NewClient(from.Meta.APIURL); err != nil {
			return nil, err
		}
	}
	csr, err := r.Device.custody.BeginRenewal(leaf)
	if err != nil {
		return nil, err
	}
	body, err := client.RenewDevice(ctx, leaf, csr, func() ([]byte, error) { return r.Device.custody.SignRenewal(leaf, csr) })
	if err != nil {
		// Free the lock at once, so a save or promotion does not wait on a
		// renewal that ended.
		if abandonErr := r.Device.custody.AbandonRenewal(leaf, csr); abandonErr != nil {
			r.log("identity: could not end the failed renewal of %s: %v", r.Ref, abandonErr)
		}
		// The refused certificate is the one presented.
		return nil, renewalRefusal(err, from.Meta.Serial)
	}
	next, err := r.Device.StoreRenewal(body)
	if err != nil {
		return nil, err
	}
	return &Material{CertPEM: next.CertPEM, Meta: next.Meta}, nil
}

// RenewPending renews the device's pending credential with serial from its
// own key and stores the result as the next pending one. The holder runs it
// when the edge refuses the pending certificate as neither current nor
// pending. It returns ErrNoPending when nothing is pending,
// ErrPendingChanged when another credential is, and ErrRenewalInProgress
// while another renewal runs.
func (r *Renewer) RenewPending(ctx context.Context, serial string) (*Material, error) {
	if serial == "" {
		return nil, ErrNoPending
	}
	next, err := r.renewDevice(ctx, serial)
	if err != nil {
		return nil, err
	}
	r.log("identity: renewed %s from its pending certificate, valid until %s", next.Meta.Identity, next.Meta.NotAfter.Format(time.RFC3339))
	return next, nil
}

// schedule returns the current metadata and the one that governs the next
// renewal: the pending device renewal once it exists, since renewing before
// its promotion would only replace it.
func (r *Renewer) schedule() (cur, effective Meta, err error) {
	if r.Device == nil {
		m, err := r.Store.Load(r.Ref)
		if err != nil {
			return Meta{}, Meta{}, err
		}
		return m.Meta, m.Meta, nil
	}
	m, err := r.Device.Material()
	if err != nil {
		return Meta{}, Meta{}, err
	}
	effective = m.Current.Meta
	if m.Pending != nil {
		effective = m.Pending.Meta
	}
	return m.Current.Meta, effective, nil
}

// renewalDue returns when the credential effective next renews and whether it
// renews at all. An expired certificate is due now, since the device route
// accepts it and waiting only extends the outage.
func renewalDue(effective Meta) (time.Time, bool) {
	due, ok := effective.NextRenewal()
	if !ok {
		return time.Time{}, false
	}
	if now := time.Now(); !effective.NotAfter.After(now) {
		return now, true
	}
	return due, true
}

// Run renews in the background until ctx ends. Every cycle re-reads the file:
// another process may have renewed, and signing from a stale certificate offers
// a serial the server has already superseded.
func (r *Renewer) Run(ctx context.Context) {
	backoff := minRetry
	var lastAttempt time.Time
	// refusedExpired is the serial of an expired certificate whose renewal
	// was refused for good; it is not sent again while it stays effective.
	refusedExpired := ""
	for {
		cur, effective, err := r.schedule()
		if err != nil {
			r.log("identity: cannot read credential: %s", errcode.Line(err))
			if !r.wait(ctx, backoff) {
				return
			}
			backoff = nextRetry(backoff)
			continue
		}
		if refusedExpired != "" {
			if effective.Serial == refusedExpired {
				if !r.wait(ctx, maxRetry) {
					return
				}
				continue
			}
			refusedExpired, backoff = "", minRetry
		}

		// Without renew_after the certificate serves until it expires.
		due, ok := renewalDue(effective)
		if !ok {
			r.log("identity: %s does not renew; it expires %s", r.Ref, cur.NotAfter.Format(time.RFC3339))
			return
		}
		if wait := time.Until(due); wait > 0 {
			if !r.wait(ctx, min(wait, maxSleep)) {
				return
			}
			continue
		}

		if since := time.Since(lastAttempt); !lastAttempt.IsZero() && since < minInterval {
			if !r.wait(ctx, minInterval-since) {
				return
			}
			continue
		}
		lastAttempt = time.Now()

		next, err := r.RenewOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Every later attempt would get the same answer.
			if errors.Is(err, ErrNotRenewable) {
				r.log("identity: %s", errcode.Line(err))
				return
			}
			// Another writer is renewing; the next cycle reads its result.
			if errors.Is(err, ErrRenewalInProgress) {
				if !r.wait(ctx, minInterval) {
					return
				}
				continue
			}
			if removed, ok := errors.AsType[*RemovedError](err); ok && r.OnRemoved != nil {
				r.log("identity: %s: renewal refused: %s", r.Ref, errcode.Line(err))
				r.OnRemoved(removed)
				return
			}
			if DefinitiveRefusal(err) {
				if r.OnRefused != nil {
					r.OnRefused(err)
				}
				if !effective.NotAfter.After(time.Now()) {
					r.log("identity: %s: the expired certificate's renewal was refused: %s; it is not retried until the credential changes: enrol the device again", r.Ref, errcode.Line(err))
					refusedExpired = effective.Serial
					continue
				}
			}
			// The certificate stays in use while the renewal retries. A longer
			// Retry-After is waited out, up to maxRetry.
			base := backoff
			if asked, ok := serverRetryAfter(err); ok && asked > base {
				base = min(asked, maxRetry)
			}
			wait := renewalWait(base)
			r.log("identity: renewal failed, retrying in %s: %s", wait.Round(time.Second), errcode.Line(err))
			if !r.wait(ctx, wait) {
				return
			}
			backoff = nextRetry(backoff)
			continue
		}
		backoff = minRetry
		if r.OnRefused != nil {
			r.OnRefused(nil)
		}
		r.log("identity: renewed %s, valid until %s", next.Meta.Identity, next.Meta.NotAfter.Format(time.RFC3339))
	}
}

func nextRetry(d time.Duration) time.Duration {
	if d *= 2; d > maxRetry {
		return maxRetry
	}
	return d
}

// renewalWait is the wait before the next renewal attempt: base plus up to
// half of base, never earlier than base (a Retry-After is honoured). The
// spread grows with the backoff, so devices refused together at a long
// backoff do not return in step.
func renewalWait(base time.Duration) time.Duration {
	return base + jitter(base/2)
}

// sleepCtx reports whether the sleep completed rather than being cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
