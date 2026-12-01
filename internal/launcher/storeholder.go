package launcher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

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
	// onReload, when set, runs each time the held keys are read from the
	// store again; tests count reads with it.
	onReload func()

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
	// renewals holds each device's renewal begun, until stored or abandoned;
	// fetches the last key fetch nonce signed per device.
	renewals map[identity.Ref]*heldRenewal
	fetches  map[identity.Ref]keyFetch

	lmu sync.Mutex
	// lives holds the lifecycle of each watched device; watches the devices
	// each watching connection names, with whether it serves their sessions.
	lives   map[identity.Ref]*deviceLife
	watches map[any]map[identity.Ref]bool
	// pendingRuns holds the devices with a renewal from the pending key
	// running (RenewPending).
	pendingRuns map[identity.Ref]bool
	// changed is closed and replaced on every change a watch reports.
	changed chan struct{}
	closed  bool
}

type heldCredential struct {
	cur, pending string
	keys         []HeldKey
}

// heldRenewal is a renewal begun: the key it renews (spki, serial from), the
// next key and the request over it, the key set's hint mark read at the
// start, and the renewal lock it holds until stored or abandoned.
type heldRenewal struct {
	spki     []byte
	from     string
	key      identity.Key
	csr      []byte
	hintMark uint64
	release  func()
}

// keyFetch is the last key fetch proof signed for a device: its nonce and the
// key set's hint mark read then.
type keyFetch struct {
	nonce    []byte
	hintMark uint64
}

// deviceLife is one watched device's lifecycle: the renewal loop, the key
// refresh loop once a watch serves the device's sessions, and the state
// material reports. Its fields are guarded by StoreHolder.lmu.
type deviceLife struct {
	device    *identity.CustodyDevice
	ctx       context.Context
	cancel    context.CancelFunc
	refresher *identity.KeyRefresher
	fetching  bool
	refused   *identity.Refusal
	removed   *identity.Refusal
}

var _ identity.DeviceCustody = (*StoreHolder)(nil)

// NewStoreHolder returns the holder of store's device credentials. log gets
// the store and lifecycle detail the agent sees only as a code or state.
func NewStoreHolder(store *identity.Store, log func(format string, args ...any)) *StoreHolder {
	ctx, cancel := context.WithCancel(context.Background())
	return &StoreHolder{store: store, log: log, watchWait: watchTimeout, ctx: ctx, cancel: cancel,
		held: map[identity.Ref]heldCredential{}, index: map[[sha256.Size]byte]HeldKey{},
		keysGen:  map[identity.Ref]identity.Generation{},
		renewals: map[identity.Ref]*heldRenewal{}, fetches: map[identity.Ref]keyFetch{},
		lives: map[identity.Ref]*deviceLife{}, watches: map[any]map[identity.Ref]bool{},
		pendingRuns: map[identity.Ref]bool{}, changed: make(chan struct{})}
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
	gen, err := h.store.Generation()
	if err != nil {
		return err
	}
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
			h.log("launcher monitor: device %s: %v", ref, err)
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
	h.renewals[k.Ref] = &heldRenewal{spki: spki, from: k.Leaf.SerialNumber.Text(16), key: key, csr: csr, hintMark: mark, release: release}
	return csr, nil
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
			r.release()
			delete(h.renewals, ref)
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
	defer r.release()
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
	gen, err := h.store.Generation()
	if err != nil {
		return nil, nil, err
	}
	cur, pending, err := h.store.DeviceCerts(ref)
	if err != nil {
		return nil, nil, err
	}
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
			// Served as empty: the next key fetch stores a set and logs the
			// remedy.
			h.log("launcher: cannot read the session keys of %s: %v", ref, err)
		}
		h.mu.Lock()
		h.keysGen[ref] = gen
		h.mu.Unlock()
	}
	m := &identity.DeviceMaterial{Current: cur, Pending: pending, Keys: keys.View()}
	h.lmu.Lock()
	if l := h.lives[ref]; l != nil {
		m.Fetching, m.Refused, m.Removed = l.fetching, l.refused, l.removed
	}
	h.lmu.Unlock()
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

// RenewPending starts a renewal of ref from its pending credential with
// serial, which the edge refused, unless one runs, and returns without
// waiting. A serial that is not the pending one is identity.ErrNoPending or
// identity.ErrPendingChanged.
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
	if h.closed || h.pendingRuns[ref] {
		return nil
	}
	h.pendingRuns[ref] = true
	h.loops.Go(func() {
		r := &identity.Renewer{Device: identity.NewCustodyDevice(h, ref), Ref: ref, OnEvent: h.event, Client: h.client}
		_, err := r.RenewPending(h.ctx)
		h.lmu.Lock()
		delete(h.pendingRuns, ref)
		h.lmu.Unlock()
		switch removed, isRemoved := errors.AsType[*identity.RemovedError](err); {
		case err == nil:
			h.setState(ref, func(l *deviceLife) { l.refused, l.removed = nil, nil })
		case isRemoved:
			h.setState(ref, func(l *deviceLife) { l.removed = removalOf(removed) })
		case identity.DefinitiveRefusal(err):
			h.setState(ref, func(l *deviceLife) { l.refused = identity.NewRefusal(err, "") })
		case !errors.Is(err, identity.ErrRenewalInProgress) && h.ctx.Err() == nil:
			h.log("launcher: renewing %s from its pending certificate failed: %v", ref, err)
		}
	})
	return nil
}

// RefreshKeys starts or joins a fetch of ref's key set and returns without
// waiting: fetching is false when no fetch runs (keyRefreshFloor, or the
// device's sessions are not watched).
func (h *StoreHolder) RefreshKeys(ref identity.Ref) (fetching bool, err error) {
	f := h.refresher(ref)
	if f == nil {
		return false, nil
	}
	fetching, err = f.Start()
	if errors.Is(err, identity.ErrKeyRefresherStopped) {
		return false, nil
	}
	return fetching, err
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

// Watch makes entries the devices owner watches, replacing its earlier
// watch, and returns the devices whose material differs from the versions
// named: at once, else at the next change, else empty after watchTimeout; a
// watch of no device answers empty at once. A device is watched while some
// owner's latest watch names it; its
// lifecycle runs only then. A write by another process is seen at the next
// answer. The caller ends owner's watch with Unwatch.
func (h *StoreHolder) Watch(ctx context.Context, owner any, entries []WatchEntry) ([]WatchChange, error) {
	if err := h.setWatch(owner, entries); err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		// A watch of no device only ends the owner's earlier watch.
		return nil, nil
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

// changes is the entries whose material differs from their version. A
// device whose material cannot be read is logged and left out.
func (h *StoreHolder) changes(entries []WatchEntry) []WatchChange {
	var out []WatchChange
	for _, e := range entries {
		m, err := h.Material(e.Ref)
		if err != nil {
			h.log("launcher: watch of %s: %v", e.Ref, err)
			continue
		}
		v, err := MaterialVersion(m)
		if err != nil {
			h.log("launcher: watch of %s: %v", e.Ref, err)
			continue
		}
		if !bytes.Equal(v, e.Version) {
			out = append(out, WatchChange{Ref: e.Ref, Version: v, Material: m})
		}
	}
	return out
}

// MaterialVersion is the version a watch compares: the SHA-256 of m's JSON
// encoding, which orders map keys.
func MaterialVersion(m *identity.DeviceMaterial) ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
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
	h.loops.Go(func() { h.runRenewals(ctx, ref, l) })
	return l
}

// startRefresherLocked starts ref's key refresh loop after a first read of
// its material, which Run needs. The caller holds lmu.
func (h *StoreHolder) startRefresherLocked(ref identity.Ref, l *deviceLife) {
	f := &identity.KeyRefresher{Device: l.device, OnEvent: h.event, Client: h.client,
		OnFetching: func(fetching bool) { h.setLifeState(ref, l, func(l *deviceLife) { l.fetching = fetching }) },
		OnRemoved: func(e *identity.RemovedError) {
			h.setLifeState(ref, l, func(l *deviceLife) { l.removed = removalOf(e) })
		},
	}
	l.refresher = f
	h.loops.Go(func() {
		if _, err := l.device.Material(); err != nil {
			h.log("launcher: key refresh of %s: %v", ref, err)
		}
		f.Run(l.ctx)
	})
}

// runRenewals renews ref until ctx ends, while its credential renews. A
// removal refusal ends a Renewer run; the next starts after the hibernation
// backoff (identity.RemovedRetryDelay), and nothing is deleted.
func (h *StoreHolder) runRenewals(ctx context.Context, ref identity.Ref, l *deviceLife) {
	if m, err := l.device.Material(); err == nil && !m.Current.Meta.Source.Renewable() {
		return
	}
	for removals := 0; ; removals++ {
		removed := false
		r := &identity.Renewer{Device: l.device, Ref: ref, OnEvent: h.event, Client: h.client,
			OnRefused: func(err error) {
				h.setLifeState(ref, l, func(l *deviceLife) {
					l.refused = identity.NewRefusal(err, "")
					if err == nil {
						l.removed = nil
					}
				})
			},
			OnRemoved: func(e *identity.RemovedError) {
				removed = true
				h.setLifeState(ref, l, func(l *deviceLife) { l.removed = removalOf(e) })
			},
		}
		r.Run(ctx)
		if !removed {
			return
		}
		t := time.NewTimer(identity.RemovedRetryDelay(removals))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// removalOf is e as the material's removal refusal.
func removalOf(e *identity.RemovedError) *identity.Refusal {
	if r := identity.NewRefusal(e.Err, e.Serial); r != nil {
		return r
	}
	return &identity.Refusal{Code: e.Code, Serial: e.Serial}
}

// setLifeState applies f to l when l is still ref's lifecycle and wakes the
// watches.
func (h *StoreHolder) setLifeState(ref identity.Ref, l *deviceLife, f func(*deviceLife)) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.lives[ref] == l {
		f(l)
		h.rotateLocked()
	}
}

// setState applies f to ref's lifecycle, when it has one, and wakes the
// watches.
func (h *StoreHolder) setState(ref identity.Ref, f func(*deviceLife)) {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if l := h.lives[ref]; l != nil {
		f(l)
	}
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
	h.rotateLocked()
	h.lmu.Unlock()
	h.cancel()
	h.loops.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	for ref, r := range h.renewals {
		r.release()
		delete(h.renewals, ref)
	}
}
