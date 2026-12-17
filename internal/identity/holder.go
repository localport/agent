package identity

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// DeviceHolder is the custody of device credentials the device service
// reaches: the launcher's monitor (launcher.DeviceLinks) over the system
// store, a root foreground run's parent, or in process over a store this
// process may open. The holder runs each device's renewal and key refresh;
// the device service holds public material only and asks for signatures,
// promotion and refreshes. Implementations are safe for concurrent use.
type DeviceHolder interface {
	// Material returns ref's credentials, held key set and lifecycle state.
	Material(ref Ref) (*DeviceMaterial, error)
	// TLSSigner signs TLS 1.3 client handshakes with leaf's key.
	TLSSigner(leaf *x509.Certificate) crypto.Signer
	// Promote makes ref's pending credential with serial current
	// (Store.Promote), after the edge accepted it.
	Promote(ref Ref, serial string) (*DeviceMaterial, error)
	// Hint puts the held kids among kids under an edge hint
	// (TicketKeys.Hint) and brings the next key fetch forward; added reports
	// whether one was held.
	Hint(ref Ref, kids []string) (added bool, m *DeviceMaterial, err error)
	// RenewPending starts or joins a renewal of ref from its pending
	// credential with serial, which the edge refused, without waiting for it.
	// A serial that is not pending returns ErrNoPending or ErrPendingChanged.
	RenewPending(ref Ref, serial string) error
	// RefreshKeys starts, or joins, a fetch of ref's key set and returns,
	// without waiting for it, the fetch to wait for: the one started or
	// joined, the last one ended when keyRefreshFloor holds the fetch back,
	// or the zero FetchID when the device had no fetch in the holder.
	RefreshKeys(ref Ref) (FetchID, error)
}

// FetchID names a key set fetch: the holder instance, drawn at random when
// the holder starts, and the fetch's number in the device's sequence, which
// only grows for the holder's life. Number 0 names no fetch.
type FetchID struct {
	Instance uint64 `json:"instance"`
	Number   uint64 `json:"number"`
}

// covers reports whether f, a material's last ended fetch, is want or a
// later fetch of the same holder.
func (f *FetchID) covers(want FetchID) bool {
	return f != nil && f.Instance == want.Instance && f.Number >= want.Number
}

// DeviceCustody is the custody of device keys inside the process that holds
// the store (launcher.StoreHolder). The device lifecycle (Renewer,
// KeyRefresher) runs over it there; it never crosses a process boundary.
type DeviceCustody interface {
	// Material returns ref's credentials and held key set.
	Material(ref Ref) (*DeviceMaterial, error)
	// SignKeyFetch signs a key fetch proof over nonce with leaf's key.
	SignKeyFetch(leaf *x509.Certificate, nonce []byte) ([]byte, error)
	// BeginRenewal generates the next key of a renewal of leaf's credential,
	// takes the credential's renewal lock and returns the DER request over
	// the key. It returns ErrRenewalInProgress while another renewal or
	// writer holds the lock.
	BeginRenewal(leaf *x509.Certificate) ([]byte, error)
	// SignRenewal signs the renewal proof over csr, the request BeginRenewal
	// returned, with leaf's key.
	SignRenewal(leaf *x509.Certificate, csr []byte) ([]byte, error)
	// AbandonRenewal ends the renewal BeginRenewal began with csr and
	// releases the credential's renewal lock; one that already ended is left
	// as it is.
	AbandonRenewal(leaf *x509.Certificate, csr []byte) error
	// StoreRenewal verifies and stores the answer to ref's renewal
	// (Store.StoreDeviceRenewal) and ends the renewal.
	StoreRenewal(ref Ref, body []byte) (*DeviceMaterial, error)
	// StoreKeySet verifies and stores a key fetch answer to the request that
	// carried nonce, the last one signed for ref (Store.StoreDeviceKeySet).
	StoreKeySet(ref Ref, nonce, body []byte) (*DeviceMaterial, error)
}

// DeviceMaterial is a device's public material: its current credential, the
// pending renewal that belongs to it (nil when none), its held key set, and
// the holder's lifecycle state for it.
type DeviceMaterial struct {
	Current DeviceCert  `json:"current"`
	Pending *DeviceCert `json:"pending,omitempty"`
	Keys    KeySetView  `json:"keys"`
	// Fetching is set while a key set fetch runs.
	Fetching bool `json:"fetching,omitempty"`
	// Fetched is the holder's last ended key set fetch of the device, Number
	// 0 before the first.
	Fetched *FetchID `json:"fetched,omitempty"`
	// Refused is the last definitive renewal refusal, until a renewal lands.
	Refused *Refusal `json:"refused,omitempty"`
	// Removed is the last refusal of a renewal or key fetch that says the
	// device was deleted; a landed renewal clears it.
	Removed *Refusal `json:"removed,omitempty"`
	// Generation is the store generation the holder read before this
	// material; nil when the store had no known generation.
	Generation *MaterialGeneration `json:"generation,omitempty"`
}

// MaterialGeneration is a store Generation as a reply carries it: the
// epoch in hex and the write count.
type MaterialGeneration struct {
	Epoch string `json:"epoch"`
	Count int64  `json:"count"`
}

// NewMaterialGeneration is g as a reply carries it, nil when g is not known.
func NewMaterialGeneration(g Generation) *MaterialGeneration {
	epoch, count, ok := g.Known()
	if !ok {
		return nil
	}
	return &MaterialGeneration{Epoch: hex.EncodeToString(epoch[:]), Count: count}
}

// olderThan reports whether g was read before o: the same epoch and a lower
// count. Another epoch (a purge between them) or an unknown one is not
// older. Equal counts are not older: the holder reads the generation before
// the data, so a reply labelled N may hold newer data, and the write that
// made it bumps to N+1, which a later reply carries.
func (g *MaterialGeneration) olderThan(o *MaterialGeneration) bool {
	return g != nil && o != nil && g.Epoch == o.Epoch && g.Count < o.Count
}

// Refusal is a control plane refusal the holder reports in a device's
// material: the API error's status, code and message, and for a removal the
// serial of the refused certificate.
type Refusal struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	Serial  string `json:"serial,omitempty"`
}

// maxRefusalMessage bounds the message a Refusal carries.
const maxRefusalMessage = 512

// NewRefusal is the refusal err reports: an *APIError's status, code and
// message (cut to maxRefusalMessage), with serial for a removal, or an agent
// error's code with status 0 (ErrNotRenewable). It returns nil for nil and
// for any other error.
func NewRefusal(err error, serial string) *Refusal {
	apiErr, ok := errors.AsType[*APIError](err)
	if !ok {
		if coded, isCoded := errors.AsType[*errcode.Error](err); isCoded {
			return &Refusal{Code: string(coded.Code), Serial: serial}
		}
		return nil
	}
	msg := apiErr.Message
	if len(msg) > maxRefusalMessage {
		msg = msg[:maxRefusalMessage]
	}
	return &Refusal{Status: apiErr.Status, Code: apiErr.Code, Message: msg, Serial: serial}
}

// Err is the refusal as the error it reports: the control plane's answer,
// or for status 0 the agent error with its code.
func (r *Refusal) Err() error {
	if r.Status == 0 {
		return errcode.New(errcode.Code(r.Code))
	}
	return &APIError{Status: r.Status, Code: r.Code, Message: r.Message}
}

// RemovedErr is a removal refusal as a *RemovedError.
func (r *Refusal) RemovedErr() *RemovedError {
	return &RemovedError{Code: r.Code, Serial: r.Serial, Err: r.Err()}
}

// HeldDevice is the device service's view of one device credential in a
// DeviceHolder. Every reply carrying public material refreshes its cache
// (Keys, Latest), so a store write shows once it is answered or watched.
type HeldDevice struct {
	holder DeviceHolder
	ref    Ref
	keys   KeyView

	mu sync.Mutex
	// latest is the last material seen; changed is closed and replaced each
	// time one is seen.
	latest  *DeviceMaterial
	changed chan struct{}
}

// NewHeldDevice returns the view of device ref in holder. Its key set is
// empty until the first call that carries material.
func NewHeldDevice(holder DeviceHolder, ref Ref) *HeldDevice {
	return &HeldDevice{holder: holder, ref: ref, keys: KeyView{now: time.Now}, changed: make(chan struct{})}
}

// Ref is the device's credential.
func (d *HeldDevice) Ref() Ref { return d.ref }

// Keys is the cached key set.
func (d *HeldDevice) Keys() *KeyView { return &d.keys }

// Latest is the last material seen, nil before the first.
func (d *HeldDevice) Latest() *DeviceMaterial {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.latest
}

// Seen caches m, material the holder answered, and wakes callers waiting on a
// change. Material older than the cached one is ignored, so a late reply
// never rolls the key set or credential state back: from the same holder
// instance with an older last ended fetch, or with an older store generation.
// Replies of several connections may arrive out of order; d.mu orders the
// check and the cache write.
func (d *HeldDevice) Seen(m *DeviceMaterial) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old := d.latest; old != nil {
		fetchedOlder := old.Fetched != nil && m.Fetched != nil &&
			m.Fetched.Instance == old.Fetched.Instance && m.Fetched.Number < old.Fetched.Number
		if fetchedOlder || m.Generation.olderThan(old.Generation) {
			return
		}
	}
	d.keys.set(m.Keys)
	d.latest = m
	close(d.changed)
	d.changed = make(chan struct{})
}

// seen caches m when err is nil and returns m and err.
func (d *HeldDevice) seen(m *DeviceMaterial, err error) (*DeviceMaterial, error) {
	if err == nil {
		d.Seen(m)
	}
	return m, err
}

// Material reads the device's material from the holder.
func (d *HeldDevice) Material() (*DeviceMaterial, error) { return d.seen(d.holder.Material(d.ref)) }

// Promote makes the pending credential with serial current.
func (d *HeldDevice) Promote(serial string) error {
	_, err := d.seen(d.holder.Promote(d.ref, serial))
	return err
}

// RenewPending is DeviceHolder.RenewPending for this device.
func (d *HeldDevice) RenewPending(serial string) error { return d.holder.RenewPending(d.ref, serial) }

// RefreshKeys asks the holder to fetch the key set and waits, bounded by ctx,
// until a material shows that fetch, or a later one of the same holder
// instance, ended, whether or not it stored a set. A material of another
// instance (a restarted launcher) does not end the wait. When the holder
// names no fetch it returns at once.
func (d *HeldDevice) RefreshKeys(ctx context.Context) error {
	want, err := d.holder.RefreshKeys(d.ref)
	if err != nil || want.Number == 0 {
		return err
	}
	for {
		d.mu.Lock()
		done := d.latest != nil && d.latest.Fetched.covers(want)
		wake := d.changed
		d.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
		}
	}
}

// Hint puts held kids among kids under an edge hint; added reports whether
// one was held.
func (d *HeldDevice) Hint(kids []string) (bool, error) {
	added, m, err := d.holder.Hint(d.ref, kids)
	_, err = d.seen(m, err)
	return added, err
}

// CustodyDevice is one device credential in a DeviceCustody: the view the
// lifecycle (Renewer, KeyRefresher) runs over in the store's process.
type CustodyDevice struct {
	custody DeviceCustody
	ref     Ref
	keys    KeyView
}

// NewCustodyDevice returns the view of device ref in custody. Its key set is
// empty until the first call that carries material.
func NewCustodyDevice(custody DeviceCustody, ref Ref) *CustodyDevice {
	return &CustodyDevice{custody: custody, ref: ref, keys: KeyView{now: time.Now}}
}

// Ref is the device's credential.
func (d *CustodyDevice) Ref() Ref { return d.ref }

// Keys is the cached key set.
func (d *CustodyDevice) Keys() *KeyView { return &d.keys }

func (d *CustodyDevice) seen(m *DeviceMaterial, err error) (*DeviceMaterial, error) {
	if err == nil {
		d.keys.set(m.Keys)
	}
	return m, err
}

// Material reads the device's material.
func (d *CustodyDevice) Material() (*DeviceMaterial, error) {
	return d.seen(d.custody.Material(d.ref))
}

// StoreRenewal has the custody verify and store body, the answer to the
// device's renewal, and returns the pending credential it stored.
func (d *CustodyDevice) StoreRenewal(body []byte) (DeviceCert, error) {
	m, err := d.seen(d.custody.StoreRenewal(d.ref, body))
	if err != nil {
		return DeviceCert{}, err
	}
	if m.Pending == nil {
		return DeviceCert{}, errAnswer.With(nil, "the holder stored the renewal but holds no pending credential")
	}
	return *m.Pending, nil
}

// StoreKeySet has the custody verify and store body, the key fetch answer
// to the request that carried nonce.
func (d *CustodyDevice) StoreKeySet(nonce, body []byte) error {
	_, err := d.seen(d.custody.StoreKeySet(d.ref, nonce, body))
	return err
}

// TLSCertificate returns c's chain with leaf's key in the holder as signer.
func (d *HeldDevice) TLSCertificate(c DeviceCert) (*tls.Certificate, error) {
	leaf, err := c.Leaf()
	if err != nil {
		return nil, errUnreadable.With(err, d.ref.String())
	}
	return &tls.Certificate{Certificate: c.DERChain(), PrivateKey: d.holder.TLSSigner(leaf), Leaf: leaf}, nil
}

// KeyView is the device service's in-memory copy of a device's held key set
// (KeySetView), refreshed from each reply that carries it. A kid the holder
// holds under an edge hint is refused for suspectTTL from its hint, as the
// holder's TicketKeys refuses it. Its methods are safe for concurrent use.
type KeyView struct {
	mu   sync.RWMutex
	view KeySetView
	sum  [sha256.Size]byte
	// now replaces time.Now. Tests set it.
	now func() time.Time
}

func (k *KeyView) set(v KeySetView) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.view = v
	k.sum = sha256.Sum256(v.Recording)
}

// hinted reports whether kid is under a live hint. The caller holds mu.
func (k *KeyView) hinted(kid string, now time.Time) bool {
	at, ok := k.view.Hinted[kid]
	return ok && now.Sub(at) < suspectTTL
}

// Empty reports whether the view holds no session CA key.
func (k *KeyView) Empty() bool {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.view.CA) == 0
}

// CAKeys returns the session CA keys not under a live hint.
func (k *KeyView) CAKeys() []ed25519.PublicKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	now := k.now()
	keys := make([]ed25519.PublicKey, 0, len(k.view.CA))
	for kid, pub := range k.view.CA {
		if !k.hinted(kid, now) {
			keys = append(keys, pub)
		}
	}
	return keys
}

// Lookup returns the session CA key for kid unless kid is under a live hint.
func (k *KeyView) Lookup(kid string) (ed25519.PublicKey, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.hinted(kid, k.now()) {
		return nil, false
	}
	pub, ok := k.view.CA[kid]
	return pub, ok
}

// ReceiptKey returns the receipt public key kid names.
func (k *KeyView) ReceiptKey(kid string) (ed25519.PublicKey, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	pub, ok := k.view.Receipt[kid]
	return pub, ok
}

// RecordingKey returns a copy of the team recording public key and its
// SHA-256; ok is false when none is held.
func (k *KeyView) RecordingKey() (key []byte, sum [sha256.Size]byte, ok bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.view.Recording) == 0 {
		return nil, sum, false
	}
	return slices.Clone(k.view.Recording), k.sum, true
}
