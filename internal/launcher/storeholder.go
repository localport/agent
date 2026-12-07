package launcher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// watchTimeout bounds one watch with no change: the holder then answers it
// empty and the agent sends the next one.
const watchTimeout = 25 * time.Second

const keyFetchNonceLen = 32

// errNoRenewal is a renewal step for a device with no renewal begun, or with
// another request: never begun, stored or abandoned.
var errNoRenewal = errors.New("launcher: no such renewal of the device")

// StoreHolder holds the device credentials of an identity.Store and runs their
// lifecycle: the KeyHolder the monitor signs with, the custody the renewal and
// key refresh loops run over (identity.DeviceCustody), and the agent's store
// requests (docs/PROTOCOL.md "Launcher monitor"). A device's renewal and key
// refresh run while a monitor connection watches it. The root launcher holds
// the system store; a root foreground run's parent, or an agent that may open
// its store itself, holds one in process. It is safe for concurrent use.
//
// Lock order: a KeyRefresher's lock before lmu; mu and lmu are never held
// together, and no KeyRefresher method is called with lmu held.
type StoreHolder struct {
	store *identity.Store
	log   func(format string, args ...any)
	// client, when set, is the lifecycle's control plane client; tests set it.
	client *identity.Client
	// watchWait is watchTimeout; tests shorten it.
	watchWait time.Duration
	// replyBound is the size a watch answer fits in, MaxMonitorMessage;
	// tests lower it.
	replyBound int
	// onReload, when set, runs each time the held keys are read from the
	// store again; tests count reads with it.
	onReload func()
	// removedDelay is identity.RemovedRetryDelay; tests replace it.
	removedDelay func(attempt int) time.Duration
	// onPendingWait, when set, runs before a RenewPending run waits for a
	// renewal in flight (woke false) and after the wait (woke true);
	// onBackoff, when set, runs before a lifecycle waits out a removal
	// backoff left. Tests hold or observe the runs there.
	onPendingWait func(woke bool)
	onBackoff     func(wait time.Duration)
	// onMaterialKeys, when set, runs after a material read took the key set
	// and before it reads the device's standing; tests end a fetch there.
	onMaterialKeys func()
	// onRefresherStart, when set, runs on a key refresher's goroutine
	// before its first material read and Run; tests hold the start there.
	onRefresherStart func()
	// onLifeStart, when set, runs under lmu as a device's lifecycle starts;
	// tests count the starts.
	onLifeStart func(identity.Ref)
	// instance names this holder in the key set fetches it numbers
	// (identity.FetchID), drawn at random in NewStoreHolder.
	instance uint64

	// ctx ends at Close; every lifecycle goroutine and store write runs under it.
	ctx    context.Context
	cancel context.CancelFunc
	loops  sync.WaitGroup

	mu sync.Mutex
	// held caches each device's held keys by the serials they were loaded
	// for, and index every held key by its SPKIHash, both as of gen (the
	// store generation read before they were); indexed is false until the
	// first read. keysGen is the generation each key set was loaded at.
	held    map[identity.Ref]heldCredential
	index   map[[sha256.Size]byte]HeldKey
	gen     identity.Generation
	indexed bool
	keysGen map[identity.Ref]identity.Generation
	// renewals holds each device's renewal begun, until stored or abandoned.
	// renewalEnds holds its channel, closed when the renewal lock is released
	// (after StoreRenewal's write returns, so after renewals dropped it).
	// fetches holds the last key fetch nonce signed per device.
	renewals    map[identity.Ref]*heldRenewal
	renewalEnds map[identity.Ref]chan struct{}
	fetches     map[identity.Ref]keyFetch

	lmu sync.Mutex
	// lives holds the lifecycle of each watched device; watches the devices
	// each watching connection names, with whether it serves their sessions.
	lives   map[identity.Ref]*deviceLife
	watches map[any]map[identity.Ref]bool
	// standings holds what each device keeps across its lifecycles.
	standings map[identity.Ref]*deviceStanding
	// pendingRuns holds, for each device with a renewal from the pending key
	// running (RenewPending), the latest pending serial a request asked for.
	pendingRuns map[identity.Ref]string
	// changed is closed and replaced on every change a watch reports.
	changed chan struct{}
	closed  bool
}

type heldCredential struct {
	cur, pending string
	keys         []HeldKey
}

// heldRenewal is a renewal begun: the key it renews (spki, serial from), the
// next key and the request over it, the key set's hint mark at the start, the
// renewal lock it holds until stored or abandoned, and its renewalEnds end.
type heldRenewal struct {
	spki     []byte
	from     string
	key      identity.Key
	csr      []byte
	hintMark uint64
	release  func()
	end      chan struct{}
}

// keyFetch is the last key fetch proof signed for a device: its nonce and the
// key set's hint mark read then.
type keyFetch struct {
	nonce    []byte
	hintMark uint64
}

// deviceLife is one watched device's lifecycle: the renewal loop, the key
// refresh loop once a watch serves the device's sessions, and whether a key
// fetch runs. Its fields are guarded by StoreHolder.lmu.
type deviceLife struct {
	device    *identity.CustodyDevice
	ctx       context.Context
	cancel    context.CancelFunc
	refresher *identity.KeyRefresher
	fetching  bool
}

// deviceStanding is what the holder keeps of a device across its
// lifecycles, from the first event to Close: the last definitive refusal and
// the serial it refused, the last removal refusal (its Serial the refused
// credential), the removal episodes since a renewal landed and the end of
// the last removal backoff, and the key set fetch sequence (the last number
// given and the last one ended). A refusal is reported while its serial is
// the device's current or pending one and dropped once it is neither; the
// removal count and backoff go with the removal. Guarded by StoreHolder.lmu.
type deviceStanding struct {
	refused       *identity.Refusal
	refusedSerial string
	removed       *identity.Refusal
	removals      int
	backoffEnd    time.Time

	fetchGiven, fetchEnded uint64
}

// landed clears the refusals and the removal backoff after a renewal landed.
func (s *deviceStanding) landed() {
	s.refused, s.refusedSerial = nil, ""
	s.dropRemoval()
}

func (s *deviceStanding) dropRemoval() {
	s.removed, s.removals, s.backoffEnd = nil, 0, time.Time{}
}

// dropStale drops each refusal whose serial is neither cur nor pending.
func (s *deviceStanding) dropStale(cur, pending string) {
	bound := func(serial string) bool { return serial == cur || (pending != "" && serial == pending) }
	if s.refused != nil && !bound(s.refusedSerial) {
		s.refused, s.refusedSerial = nil, ""
	}
	if s.removed != nil && !bound(s.removed.Serial) {
		s.dropRemoval()
	}
}

var _ identity.DeviceCustody = (*StoreHolder)(nil)

// NewStoreHolder returns the holder of store's device credentials. log gets
// the store and lifecycle detail the agent sees only as a code or state.
func NewStoreHolder(store *identity.Store, log func(format string, args ...any)) *StoreHolder {
	ctx, cancel := context.WithCancel(context.Background())
	var instance [8]byte
	_, _ = rand.Read(instance[:]) // crypto/rand.Read never fails
	return &StoreHolder{store: store, log: log, watchWait: watchTimeout, replyBound: MaxMonitorMessage, ctx: ctx, cancel: cancel,
		removedDelay: identity.RemovedRetryDelay, instance: binary.BigEndian.Uint64(instance[:]),
		held: map[identity.Ref]heldCredential{}, index: map[[sha256.Size]byte]HeldKey{},
		keysGen:  map[identity.Ref]identity.Generation{},
		renewals: map[identity.Ref]*heldRenewal{}, renewalEnds: map[identity.Ref]chan struct{}{},
		fetches: map[identity.Ref]keyFetch{},
		lives:   map[identity.Ref]*deviceLife{}, watches: map[any]map[identity.Ref]bool{},
		standings: map[identity.Ref]*deviceStanding{}, pendingRuns: map[identity.Ref]string{},
		changed: make(chan struct{})}
}

// Key returns the held key, a stored device's current credential or pending
// renewal, whose certificate's SPKIHash is spki, or Refusal(CodeKeyUnknown).
// It reads the store only when its generation changed since the last read.
func (h *StoreHolder) Key(spki []byte) (HeldKey, error) {
	if len(spki) != sha256.Size {
		return HeldKey{}, Refusal(CodeBadInput)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.refreshLocked(); err != nil {
		return HeldKey{}, err
	}
	k, ok := h.index[[sha256.Size]byte(spki)]
	if !ok {
		return HeldKey{}, Refusal(CodeKeyUnknown)
	}
	return k, nil
}

// refreshLocked reads every stored device's held keys again when the store
// generation changed since the last read, and rebuilds the index. A device
// whose serials did not change is not read again; one that cannot be read is
// logged and left out. The caller holds mu.
func (h *StoreHolder) refreshLocked() error {
	gen := h.store.Generation()
	if h.indexed && gen.Same(h.gen) {
		return nil
	}
	if h.onReload != nil {
		h.onReload()
	}
	refs, err := h.store.List()
	if err != nil {
		return err
	}
	index := map[[sha256.Size]byte]HeldKey{}
	seen := make(map[identity.Ref]bool, len(refs))
	for _, ref := range refs {
		if ref.Kind != identity.KindDevice {
			continue
		}
		seen[ref] = true
		cred, err := h.credentialLocked(ref)
		if err != nil {
			h.log("launcher monitor: device %s: %s", ref, errcode.Line(err))
			continue
		}
		for _, k := range cred.keys {
			index[[sha256.Size]byte(SPKIHash(k.Leaf))] = k
		}
	}
	for ref := range h.held {
		if !seen[ref] {
			delete(h.held, ref)
		}
	}
	h.index, h.gen, h.indexed = index, gen, true
	return nil
}

// credentialLocked returns ref's held keys, read again when its serials
// changed. The caller holds mu.
func (h *StoreHolder) credentialLocked(ref identity.Ref) (heldCredential, error) {
	cur, pending, err := h.store.DeviceSerials(ref)
	if err != nil {
		return heldCredential{}, err
	}
	if c, ok := h.held[ref]; ok && c.cur == cur && c.pending == pending {
		return c, nil
	}
	m, err := h.store.Load(ref)
	if err != nil {
		return heldCredential{}, err
	}
	materials := []*identity.Material{m}
	if pending != "" {
		p, err := h.store.LoadPending(ref)
		if err != nil {
			return heldCredential{}, err
		}
		materials = append(materials, p)
	}
	c := heldCredential{cur: cur, pending: pending}
	for _, m := range materials {
		cert, err := m.TLSCertificate()
		if err != nil {
			return heldCredential{}, err
		}
		c.keys = append(c.keys, HeldKey{Signer: m.Key, Leaf: cert.Leaf, Name: m.Meta.Identity, Team: m.Meta.Team, Ref: ref})
	}
	h.held[ref] = c
	return c, nil
}

// BeginRenewal generates the next key of a renewal of leaf's credential,
// takes the credential's renewal lock and returns the request over the key.
// It returns identity.ErrRenewalInProgress while another renewal of the
// device, in this or another process, holds the lock.
func (h *StoreHolder) BeginRenewal(leaf *x509.Certificate) ([]byte, error) {
	spki := SPKIHash(leaf)
	k, err := h.Key(spki)
	if err != nil {
		return nil, err
	}
	mark := h.hintMark(k.Ref)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.renewals[k.Ref] != nil {
		return nil, identity.ErrRenewalInProgress
	}
	release, held, err := h.store.TryRenewalLock(k.Ref)
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, identity.ErrRenewalInProgress
	}
	key, err := identity.NewDeviceKey()
	if err != nil {
		release()
		return nil, err
	}
	csr, err := identity.NewCSR(k.Name, key)
	if err != nil {
		release()
		return nil, err
	}
	end := make(chan struct{})
	h.renewals[k.Ref] = &heldRenewal{spki: spki, from: k.Leaf.SerialNumber.Text(16), key: key, csr: csr, hintMark: mark, release: release, end: end}
	h.renewalEnds[k.Ref] = end
	return csr, nil
}

// endRenewalLocked releases r's renewal lock and signals its end. The caller
// holds mu and has removed r from renewals.
func (h *StoreHolder) endRenewalLocked(ref identity.Ref, r *heldRenewal) {
	r.release()
	if h.renewalEnds[ref] == r.end {
		delete(h.renewalEnds, ref)
	}
	close(r.end)
}

// SignRenewal signs the renewal proof (identity.RenewalDigest) over csr, the
// request of the renewal of leaf's credential begun, the current minute and
// the certificate's serial.
func (h *StoreHolder) SignRenewal(leaf *x509.Certificate, csr []byte) ([]byte, error) {
	spki := SPKIHash(leaf)
	k, err := h.Key(spki)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	r := h.renewals[k.Ref]
	h.mu.Unlock()
	if r == nil || !bytes.Equal(r.spki, spki) || !bytes.Equal(r.csr, csr) {
		return nil, errNoRenewal
	}
	return signDigest(k, identity.RenewalDigest(csr, time.Now().Unix()/60, r.from))
}

// AbandonRenewal ends the renewal of leaf's credential whose request is csr
// and releases its lock. Any other state is left as it is.
func (h *StoreHolder) AbandonRenewal(leaf *x509.Certificate, csr []byte) error {
	spki := SPKIHash(leaf)
	h.mu.Lock()
	defer h.mu.Unlock()
	for ref, r := range h.renewals {
		if bytes.Equal(r.spki, spki) && bytes.Equal(r.csr, csr) {
			delete(h.renewals, ref)
			h.endRenewalLocked(ref, r)
		}
	}
	return nil
}

// StoreRenewal verifies and stores body, the answer to ref's renewal begun
// (identity.Store.StoreDeviceRenewal), and ends the renewal whatever the
// outcome. The renewal stands when only the answer's key set fails to store.
func (h *StoreHolder) StoreRenewal(ref identity.Ref, body []byte) (*identity.DeviceMaterial, error) {
	h.mu.Lock()
	r := h.renewals[ref]
	delete(h.renewals, ref)
	h.mu.Unlock()
	if r == nil {
		return nil, errNoRenewal
	}
	// The lock stays held until the write returns.
	defer func() {
		h.mu.Lock()
		h.endRenewalLocked(ref, r)
		h.mu.Unlock()
	}()
	next, keysErr, err := h.store.StoreDeviceRenewal(h.ctx, identity.KeySetLockWait, ref, r.from, r.key, body, r.hintMark)
	if err != nil {
		return nil, err
	}
	if keysErr != nil {
		h.log("launcher: renewed %s, but its session CA keys were not stored: %v", ref, keysErr)
	}
	h.log("launcher: stored the renewal of %s, valid until %s", ref, next.Meta.NotAfter.Format(time.RFC3339))
	h.notify()
	return h.Material(ref)
}

// SignKeyFetch signs the key fetch proof over nonce and leaf's certificate
// serial and records nonce as the last one signed for its device.
func (h *StoreHolder) SignKeyFetch(leaf *x509.Certificate, nonce []byte) ([]byte, error) {
	if len(nonce) != keyFetchNonceLen {
		return nil, Refusal(CodeBadInput)
	}
	k, err := h.Key(SPKIHash(leaf))
	if err != nil {
		return nil, err
	}
	sig, err := signDigest(k, identity.DeviceKeysDigest(nonce, k.Leaf.SerialNumber.Text(16)))
	if err != nil {
		return nil, err
	}
	mark := h.hintMark(k.Ref)
	h.mu.Lock()
	h.fetches[k.Ref] = keyFetch{nonce: bytes.Clone(nonce), hintMark: mark}
	h.mu.Unlock()
	return sig, nil
}

// StoreKeySet verifies and stores body, the key fetch answer to the request
// that carried nonce, which must be the last nonce signed for ref.
func (h *StoreHolder) StoreKeySet(ref identity.Ref, nonce, body []byte) (*identity.DeviceMaterial, error) {
	h.mu.Lock()
	f, ok := h.fetches[ref]
	if ok && bytes.Equal(f.nonce, nonce) {
		delete(h.fetches, ref)
	}
	h.mu.Unlock()
	if !ok || !bytes.Equal(f.nonce, nonce) {
		return nil, Refusal(CodeBadInput)
	}
	err := h.store.StoreDeviceKeySet(h.ctx, identity.KeySetLockWait, ref, nonce, body, f.hintMark)
	h.notify()
	if err != nil {
		return nil, err
	}
	return h.Material(ref)
}

// hintMark is ref's key set hint mark, 0 when it has none.
func (h *StoreHolder) hintMark(ref identity.Ref) uint64 {
	keys, err := h.store.TicketKeys(ref)
	if err != nil {
		return 0
	}
	return keys.HintMark()
}

// Material reads ref's public material and its lifecycle state.
func (h *StoreHolder) Material(ref identity.Ref) (*identity.DeviceMaterial, error) {
	m, _, err := h.material(ref)
	return m, err
}

// CAKeys returns the session CA keys of ref's key set, read again when the
// store generation changed (material).
func (h *StoreHolder) CAKeys(ref identity.Ref) ([]ed25519.PublicKey, error) {
	_, keys, err := h.material(ref)
	if err != nil {
		return nil, err
	}
	return keys.CAKeys(), nil
}

// material reads ref's public material and lifecycle state and returns its
// key set. The key set is read from its file again whenever the store
// generation changed since it was last read, so a write by another process
// (the root CLI, a Windows Administrator foreground run) is seen at once.
func (h *StoreHolder) material(ref identity.Ref) (*identity.DeviceMaterial, *identity.TicketKeys, error) {
	gen := h.store.Generation()
	cur, pending, err := h.store.DeviceCerts(ref)
	if errors.Is(err, fs.ErrNotExist) && h.credentialGone(ref) {
		// The credential is gone: a refusal of it describes nothing now, and
		// its lifecycle ends until a watch names it again with a credential.
		h.lmu.Lock()
		if s := h.standings[ref]; s != nil {
			s.refused, s.refusedSerial = nil, ""
			s.dropRemoval()
		}
		h.dropWatchedLocked(ref)
		h.lmu.Unlock()
	}
	if err != nil {
		return nil, nil, err
	}
	// The last ended fetch is read before the key set: a fetch stores its set
	// before its end raises fetchEnded, so the set read next holds that fetch's.
	var ended uint64
	h.lmu.Lock()
	if s := h.standings[ref]; s != nil {
		ended = s.fetchEnded
	}
	h.lmu.Unlock()
	keys, err := h.store.TicketKeys(ref)
	if err != nil {
		return nil, nil, err
	}
	h.mu.Lock()
	loaded, ok := h.keysGen[ref]
	stale := !ok || !loaded.Same(gen)
	h.mu.Unlock()
	if stale {
		switch err := keys.Load(); {
		case errors.Is(err, identity.ErrRecordingKeyDropped):
			h.log("launcher: %s: %v; the next key fetch or renewal stores it again", ref, err)
		case err != nil:
			// Served as empty; the next key fetch stores a set.
			h.log("launcher: cannot read the session keys of %s: %s", ref, errcode.Line(err))
		}
		h.mu.Lock()
		h.keysGen[ref] = gen
		h.mu.Unlock()
	}
	m := &identity.DeviceMaterial{Current: cur, Pending: pending, Keys: keys.View(), Generation: identity.NewMaterialGeneration(gen)}
	if h.onMaterialKeys != nil {
		h.onMaterialKeys()
	}
	var pendingSerial string
	if pending != nil {
		pendingSerial = pending.Meta.Serial
	}
	h.lmu.Lock()
	if l := h.lives[ref]; l != nil {
		m.Fetching = l.fetching
	}
	if s := h.standings[ref]; s != nil {
		s.dropStale(cur.Meta.Serial, pendingSerial)
		m.Refused, m.Removed = s.refused, s.removed
	}
	h.lmu.Unlock()
	m.Fetched = &identity.FetchID{Instance: h.instance, Number: ended}
	return m, keys, nil
}

// Promote makes ref's pending credential with serial current, after the
// edge accepted it.
func (h *StoreHolder) Promote(ref identity.Ref, serial string) (*identity.DeviceMaterial, error) {
	err := h.store.Promote(ref, serial)
	h.notify()
	if err != nil {
		return nil, err
	}
	return h.Material(ref)
}

// Hint puts each held key among kids under an edge hint and, when one was
// held, brings the device's next key fetch forward. A malformed kid refuses
// the list CodeBadInput.
func (h *StoreHolder) Hint(ref identity.Ref, kids []string) (bool, *identity.DeviceMaterial, error) {
	m, keys, err := h.material(ref)
	if err != nil {
		return false, nil, err
	}
	added, err := keys.Hint(kids)
	if err != nil {
		return false, nil, fmt.Errorf("%w: %w", Refusal(CodeBadInput), err)
	}
	m.Keys = keys.View()
	if added {
		if f := h.refresher(ref); f != nil {
			f.Hint()
		}
		h.notify()
	}
	return added, m, nil
}

// RenewPending asks for a renewal of ref from its pending credential with
// serial, which the edge refused, and returns without waiting. The request
// is recorded as the device's latest; one run per device renews the latest
// request while it is still the pending credential (runPending). A serial
// that is not pending fails with ErrNoPending or ErrPendingChanged.
func (h *StoreHolder) RenewPending(ref identity.Ref, serial string) error {
	_, pending, err := h.store.DeviceSerials(ref)
	switch {
	case err != nil:
		return err
	case pending == "":
		return identity.ErrNoPending
	case pending != serial:
		return identity.ErrPendingChanged
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.closed {
		return nil
	}
	_, running := h.pendingRuns[ref]
	h.pendingRuns[ref] = serial
	if !running {
		h.loops.Go(func() { h.runPending(ref, serial) })
	}
	return nil
}

// runPending renews ref from its pending credential with serial, then from
// each later request's serial, until the latest request is answered. A
// renewal of the device in flight is waited out (waitRenewalEnd) within
// identity.PendingRenewalWait of the first wait for the serial. A serial that
// stopped being pending ends the attempt without a renewal, since the watch
// reports the new pending credential. The result goes to the device's
// standing; a failure other than a definitive refusal is logged.
func (h *StoreHolder) runPending(ref identity.Ref, serial string) {
	r := &identity.Renewer{Device: identity.NewCustodyDevice(h, ref), Ref: ref, OnEvent: h.event, Client: h.client}
	var waitUntil time.Time
	ownEndSeen := true
	for {
		_, err := r.RenewPending(h.ctx, serial)
		if errors.Is(err, identity.ErrRenewalInProgress) {
			if waitUntil.IsZero() {
				waitUntil = time.Now().Add(identity.PendingRenewalWait)
			}
			if h.onPendingWait != nil {
				h.onPendingWait(false)
			}
			waited := h.waitRenewalEnd(ref, waitUntil, &ownEndSeen)
			if h.onPendingWait != nil {
				h.onPendingWait(true)
			}
			if waited {
				continue
			}
		}
		next, more := h.endPendingAttempt(ref, serial, err)
		if !more {
			return
		}
		serial, waitUntil, ownEndSeen = next, time.Time{}, true
	}
}

// endPendingAttempt records the result of a renewal of ref from its pending
// credential with serial and returns the next request's serial, with more
// false when serial is still the latest request, which is then cleared.
func (h *StoreHolder) endPendingAttempt(ref identity.Ref, serial string, err error) (next string, more bool) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	removed, isRemoved := errors.AsType[*identity.RemovedError](err)
	switch {
	case err == nil:
		h.standingLocked(ref).landed()
	case isRemoved:
		h.recordRemovalLocked(ref, removed, true)
	case identity.DefinitiveRefusal(err):
		h.refuseLocked(ref, err)
	case errors.Is(err, identity.ErrPendingChanged), errors.Is(err, identity.ErrNoPending), h.ctx.Err() != nil:
	default:
		h.log("launcher: renewing %s from its pending certificate %s failed: %s", ref, serial, errcode.Line(err))
	}
	h.rotateLocked()
	if latest := h.pendingRuns[ref]; latest != serial && !h.closed {
		return latest, true
	}
	delete(h.pendingRuns, ref)
	return "", false
}

// waitRenewalEnd waits, bounded by until and the holder's context, for the
// renewal of ref in flight to end, and reports whether to try again. A
// renewal this holder began is waited for until its lock is released. With
// none begun here the lock is another process's, or the renewal ended since
// the attempt: the first such wait after a signalled end retries at once,
// any later one after identity.RenewalRetryInterval. ownEndSeen carries
// that state between calls.
func (h *StoreHolder) waitRenewalEnd(ref identity.Ref, until time.Time, ownEndSeen *bool) bool {
	left := time.Until(until)
	if left <= 0 {
		return false
	}
	h.mu.Lock()
	end := h.renewalEnds[ref]
	h.mu.Unlock()
	var retry <-chan time.Time
	switch {
	case end != nil:
		*ownEndSeen = true
	case *ownEndSeen:
		*ownEndSeen = false
		return true
	default:
		t := time.NewTimer(min(identity.RenewalRetryInterval, left))
		defer t.Stop()
		retry = t.C
	}
	bound := time.NewTimer(left)
	defer bound.Stop()
	select {
	case <-end:
		return true
	case <-retry:
		return true
	case <-bound.C:
		return false
	case <-h.ctx.Done():
		return false
	}
}

// RefreshKeys starts or joins a fetch of ref's key set and returns, without
// waiting, the fetch to wait for: the one started or joined, the last one
// ended when keyRefreshFloor holds it back or no key refresh runs (the
// device's sessions are not watched), or the zero FetchID when the device
// had no fetch in this holder.
func (h *StoreHolder) RefreshKeys(ref identity.Ref) (identity.FetchID, error) {
	if f := h.refresher(ref); f != nil {
		n, err := f.Start()
		switch {
		case err == nil:
			return h.fetchID(n), nil
		case !errors.Is(err, identity.ErrKeyRefresherStopped):
			return identity.FetchID{}, err
		}
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if s := h.standings[ref]; s != nil {
		return h.fetchID(s.fetchEnded), nil
	}
	return identity.FetchID{}, nil
}

// fetchID names this holder's fetch number n, the zero FetchID for 0.
func (h *StoreHolder) fetchID(n uint64) identity.FetchID {
	if n == 0 {
		return identity.FetchID{}
	}
	return identity.FetchID{Instance: h.instance, Number: n}
}

// refresher is ref's key refresher, nil when none runs.
func (h *StoreHolder) refresher(ref identity.Ref) *identity.KeyRefresher {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if l := h.lives[ref]; l != nil {
		return l.refresher
	}
	return nil
}

// WatchEntry is one device a watch names: the material version the agent
// holds (nil for none) and whether it serves the device's sessions.
type WatchEntry struct {
	Ref      identity.Ref
	Version  []byte
	Sessions bool
}

// WatchChange is a watched device whose material differs from the version
// its watch named.
type WatchChange struct {
	Ref      identity.Ref
	Version  []byte
	Material *identity.DeviceMaterial
}

// Watch makes entries the devices owner watches, replacing its earlier watch,
// and returns the devices whose material differs from the named versions: at
// once, else at the next change, else empty after watchTimeout. A watch of no
// device answers empty at once. A device without a stored credential is left
// out and never answered; a device's lifecycle runs while some owner's latest
// watch names it with a stored credential. Another process's write is seen at
// the next answer. The caller ends owner's watch with Unwatch.
func (h *StoreHolder) Watch(ctx context.Context, owner any, entries []WatchEntry) ([]WatchChange, error) {
	if len(entries) == 0 {
		// A watch of no device only ends the owner's earlier watch.
		return nil, h.setWatch(owner, nil)
	}
	entries = h.stored(entries)
	if err := h.setWatch(owner, entries); err != nil {
		return nil, err
	}
	timeout := time.NewTimer(h.watchWait)
	defer timeout.Stop()
	for {
		h.lmu.Lock()
		wake, closed := h.changed, h.closed
		h.lmu.Unlock()
		if closed {
			return nil, ErrMonitorClosed
		}
		if changes := h.changes(entries); len(changes) > 0 {
			return changes, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wake:
		case <-timeout.C:
			return nil, nil
		}
	}
}

// Unwatch ends owner's watch and the lifecycle of each device left unwatched.
func (h *StoreHolder) Unwatch(owner any) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	delete(h.watches, owner)
	h.syncLivesLocked()
}

// watchEntryOverhead bounds the bytes a watch reply spends on one changed
// device besides its material's content (device name, version, generation,
// field names), and on the reply's envelope.
const watchEntryOverhead = 1 << 10

// changes is the entries whose material differs from their version, as many
// as one monitor message carries; the rest still differ at the next watch. A
// device whose material cannot be read, or whose material alone exceeds the
// message bound, is logged and left out.
func (h *StoreHolder) changes(entries []WatchEntry) []WatchChange {
	var out []WatchChange
	used := watchEntryOverhead
	for _, e := range entries {
		m, err := h.Material(e.Ref)
		if err != nil {
			h.log("launcher: watch of %s: %s", e.Ref, errcode.Line(err))
			continue
		}
		v, size, err := materialVersion(m)
		if err != nil {
			h.log("launcher: watch of %s: %v", e.Ref, err)
			continue
		}
		if bytes.Equal(v, e.Version) {
			continue
		}
		size += watchEntryOverhead
		if watchEntryOverhead+size > h.replyBound {
			h.log("launcher: watch of %s: its material is %d bytes, over the monitor message bound", e.Ref, size)
			continue
		}
		if used+size > h.replyBound {
			break
		}
		used += size
		out = append(out, WatchChange{Ref: e.Ref, Version: v, Material: m})
	}
	return out
}

// MaterialVersion is the version a watch compares: the SHA-256 of m's JSON
// encoding without its generation, which orders map keys. The generation
// only orders replies, so a store write that leaves the content as it was
// is not a change.
func MaterialVersion(m *identity.DeviceMaterial) ([]byte, error) {
	v, _, err := materialVersion(m)
	return v, err
}

// materialVersion is MaterialVersion and the size of the encoding it hashed.
func materialVersion(m *identity.DeviceMaterial) ([]byte, int, error) {
	content := *m
	content.Generation = nil
	b, err := json.Marshal(&content)
	if err != nil {
		return nil, 0, err
	}
	sum := sha256.Sum256(b)
	return sum[:], len(b), nil
}

// stored is the entries whose device has a stored credential. One whose
// metadata is unreadable for another reason stays, and its watch reports it.
func (h *StoreHolder) stored(entries []WatchEntry) []WatchEntry {
	out := entries[:0:0]
	for _, e := range entries {
		if !h.credentialGone(e.Ref) {
			out = append(out, e)
		}
	}
	return out
}

// credentialGone reports whether ref's metadata is absent. A missing
// certificate file beside metadata is an unreadable credential, not a gone one.
func (h *StoreHolder) credentialGone(ref identity.Ref) bool {
	_, _, err := h.store.DeviceSerials(ref)
	return errors.Is(err, fs.ErrNotExist)
}

// dropWatchedLocked ends ref's lifecycle and removes it from every watch, so
// no later watch change restarts it; an owner's next watch names it again
// once a credential is stored. The caller holds lmu.
func (h *StoreHolder) dropWatchedLocked(ref identity.Ref) {
	for _, refs := range h.watches {
		delete(refs, ref)
	}
	if l := h.lives[ref]; l != nil {
		l.cancel()
		delete(h.lives, ref)
	}
}

func (h *StoreHolder) setWatch(owner any, entries []WatchEntry) error {
	next := make(map[identity.Ref]bool, len(entries))
	for _, e := range entries {
		next[e.Ref] = next[e.Ref] || e.Sessions
	}
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.closed {
		return ErrMonitorClosed
	}
	h.watches[owner] = next
	h.syncLivesLocked()
	return nil
}

// syncLivesLocked starts the lifecycle of each watched device without one,
// its key refresh when a watch serves its sessions, and stops the lifecycle
// of each device no watch names. The caller holds lmu.
func (h *StoreHolder) syncLivesLocked() {
	want := map[identity.Ref]bool{}
	for _, refs := range h.watches {
		for ref, sessions := range refs {
			want[ref] = want[ref] || sessions
		}
	}
	for ref, l := range h.lives {
		if _, ok := want[ref]; !ok {
			l.cancel()
			delete(h.lives, ref)
		}
	}
	if h.closed {
		return
	}
	for ref, sessions := range want {
		l := h.lives[ref]
		if l == nil {
			l = h.startLifeLocked(ref)
		}
		if sessions && l.refresher == nil {
			h.startRefresherLocked(ref, l)
		}
	}
}

// startLifeLocked starts ref's renewal loop. The caller holds lmu.
func (h *StoreHolder) startLifeLocked(ref identity.Ref) *deviceLife {
	ctx, cancel := context.WithCancel(h.ctx)
	l := &deviceLife{device: identity.NewCustodyDevice(h, ref), ctx: ctx, cancel: cancel}
	h.lives[ref] = l
	if h.onLifeStart != nil {
		h.onLifeStart(ref)
	}
	h.loops.Go(func() { h.runRenewals(ctx, ref, l) })
	return l
}

// startRefresherLocked starts ref's key refresh loop after a first read of
// its material, which Run needs. The caller holds lmu.
func (h *StoreHolder) startRefresherLocked(ref identity.Ref, l *deviceLife) {
	f := &identity.KeyRefresher{Device: l.device, OnEvent: h.event, Client: h.client,
		NextFetch: func() uint64 {
			h.lmu.Lock()
			defer h.lmu.Unlock()
			s := h.standingLocked(ref)
			s.fetchGiven++
			return s.fetchGiven
		},
		OnFetching: func(fetching bool, fetch uint64) {
			h.lmu.Lock()
			defer h.lmu.Unlock()
			if h.lives[ref] == l {
				l.fetching = fetching
			}
			// Whatever lifecycle the fetch belonged to: an older one's fetch
			// ending late never lowers the number.
			if s := h.standingLocked(ref); !fetching && fetch > s.fetchEnded {
				s.fetchEnded = fetch
			}
			h.rotateLocked()
		},
		OnRemoved: func(e *identity.RemovedError) {
			h.setStanding(func() { h.recordRemovalLocked(ref, e, false) })
		},
	}
	// A RefreshKeys before Run reaches it reserves Run's first fetch
	// (KeyRefresher.Start), so it never answers a fetch that does not run.
	l.refresher = f
	onStart := h.onRefresherStart
	h.loops.Go(func() {
		if onStart != nil {
			onStart()
		}
		if _, err := l.device.Material(); err != nil {
			h.log("launcher: key refresh of %s: %s", ref, errcode.Line(err))
		}
		f.Run(l.ctx)
	})
}

// runRenewals renews ref until ctx ends, while its credential renews. It
// starts once the device's removal backoff ended, which may outlive an
// earlier lifecycle. A removal refusal ends a Renewer run and records a
// removal episode; the next run starts after its hibernation backoff
// (identity.RemovedRetryDelay of the episodes since a renewal landed), and
// nothing is deleted.
func (h *StoreHolder) runRenewals(ctx context.Context, ref identity.Ref, l *deviceLife) {
	if m, err := l.device.Material(); err == nil && !m.Current.Meta.Source.Renewable() {
		return
	}
	for {
		if !h.waitRemovalBackoff(ctx, ref) {
			return
		}
		removed := false
		r := &identity.Renewer{Device: l.device, Ref: ref, OnEvent: h.event, Client: h.client,
			OnRefused: func(err error) {
				h.setStanding(func() {
					if err == nil {
						h.standingLocked(ref).landed()
					} else {
						h.refuseLocked(ref, err)
					}
				})
			},
			OnRemoved: func(e *identity.RemovedError) {
				removed = true
				h.setStanding(func() { h.recordRemovalLocked(ref, e, true) })
			},
		}
		r.Run(ctx)
		if !removed {
			return
		}
	}
}

// waitRemovalBackoff waits until ref's removal backoff ends, or a renewal
// that landed cleared it, and reports whether ctx was still live then. Every
// standing change rotates h.changed, which makes the wait read the end again.
func (h *StoreHolder) waitRemovalBackoff(ctx context.Context, ref identity.Ref) bool {
	for first := true; ; first = false {
		h.lmu.Lock()
		var end time.Time
		if s := h.standings[ref]; s != nil {
			end = s.backoffEnd
		}
		wake := h.changed
		h.lmu.Unlock()
		wait := time.Until(end)
		if wait <= 0 {
			return ctx.Err() == nil
		}
		if first && h.onBackoff != nil {
			h.onBackoff(wait)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// standingLocked is ref's standing, created if missing. The caller holds lmu.
func (h *StoreHolder) standingLocked(ref identity.Ref) *deviceStanding {
	s := h.standings[ref]
	if s == nil {
		s = &deviceStanding{}
		h.standings[ref] = s
	}
	return s
}

// refuseLocked records err, a definitive renewal refusal, bound to the
// serial its *identity.RefusedError names. The caller holds lmu.
func (h *StoreHolder) refuseLocked(ref identity.Ref, err error) {
	s := h.standingLocked(ref)
	s.refused, s.refusedSerial = identity.NewRefusal(err, ""), ""
	if refused, ok := errors.AsType[*identity.RefusedError](err); ok {
		s.refusedSerial = refused.Serial
	}
}

// recordRemovalLocked records e, a removal refusal, under lmu. episode, set
// for a renewal's refusal, also counts a removal episode and starts its backoff.
func (h *StoreHolder) recordRemovalLocked(ref identity.Ref, e *identity.RemovedError, episode bool) {
	s := h.standingLocked(ref)
	s.removed = removalOf(e)
	if episode {
		s.backoffEnd = time.Now().Add(h.removedDelay(s.removals))
		s.removals++
	}
}

// removalOf is e as the material's removal refusal.
func removalOf(e *identity.RemovedError) *identity.Refusal {
	if r := identity.NewRefusal(e.Err, e.Serial); r != nil {
		return r
	}
	return &identity.Refusal{Code: e.Code, Serial: e.Serial}
}

// setStanding runs f, a standing change, under lmu and wakes the watches.
func (h *StoreHolder) setStanding(f func()) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	f()
	h.rotateLocked()
}

// notify wakes the watches after a store write.
func (h *StoreHolder) notify() {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	h.rotateLocked()
}

func (h *StoreHolder) rotateLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

func (h *StoreHolder) event(line string) { h.log("%s", line) }

// Close stops every lifecycle and waits for its loops, ends the watches and
// releases every renewal begun. A second call does nothing.
func (h *StoreHolder) Close() {
	h.lmu.Lock()
	if h.closed {
		h.lmu.Unlock()
		return
	}
	h.closed = true
	for ref, l := range h.lives {
		l.cancel()
		delete(h.lives, ref)
	}
	clear(h.standings)
	h.rotateLocked()
	h.lmu.Unlock()
	h.cancel()
	h.loops.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	for ref, r := range h.renewals {
		delete(h.renewals, ref)
		h.endRenewalLocked(ref, r)
	}
}
