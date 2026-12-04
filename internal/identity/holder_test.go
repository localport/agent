package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// storeHolder is a DeviceHolder and DeviceCustody over a Store for this
// package's tests, which cannot import the launcher: it runs the custody
// steps and signatures the launcher's StoreHolder runs
// (launcher/storeholder.go), through the same Store methods, with each
// device's renewal lock held from BeginRenewal until StoreRenewal or
// AbandonRenewal, as StoreHolder holds it in process.
type storeHolder struct {
	t     testing.TB
	store *Store
	// now replaces time.Now for the renewal proof's minute bucket.
	now func() time.Time
	// client is the control plane RenewPending renews through.
	client *Client

	mu       sync.Mutex
	renewals map[Ref]*testRenewal
	fetches  map[Ref]testFetch
	loaded   map[Ref]string
	// keysErrs collects the key set failures stored renewals reported, which
	// the launcher logs.
	keysErrs []error
}

// testFetch is the last key fetch signed for a device, with the hint mark
// taken when it was signed.
type testFetch struct {
	nonce    []byte
	hintMark uint64
}

type testRenewal struct {
	ref     Ref
	from    string
	key     Key
	csr     []byte
	release func()
	// hintMark is taken when the renewal begins, so a hint that lands while
	// the request is in flight survives the stored key set.
	hintMark uint64
}

func newStoreHolder(t testing.TB, store *Store) *storeHolder {
	h := &storeHolder{t: t, store: store, now: time.Now, renewals: map[Ref]*testRenewal{}, fetches: map[Ref]testFetch{}, loaded: map[Ref]string{}}
	t.Cleanup(h.endRenewal)
	return h
}

// heldDevice is ref's view in a storeHolder over store, as the device
// service sees it.
func heldDevice(t testing.TB, store *Store, ref Ref) *HeldDevice {
	return NewHeldDevice(newStoreHolder(t, store), ref)
}

// custodyDevice is ref's view in a storeHolder over store, as the holder's
// lifecycle sees it.
func custodyDevice(t testing.TB, store *Store, ref Ref) *CustodyDevice {
	return NewCustodyDevice(newStoreHolder(t, store), ref)
}

var (
	_ DeviceHolder  = (*storeHolder)(nil)
	_ DeviceCustody = (*storeHolder)(nil)
)

// renewHeld renews ref's device credential from its current certificate
// through client and a holder over store, as the holder's lifecycle does.
// The result is stored as pending and carries no key.
func renewHeld(t testing.TB, store *Store, ref Ref, client *Client) (*Material, error) {
	t.Helper()
	return (&Renewer{Device: custodyDevice(t, store, ref), Ref: ref, Client: client}).RenewOnce(context.Background())
}

// renewalAnswer posts a renewal of ref's current device credential through
// client and returns the next key and the answer's body, unstored, for a test
// of StoreDeviceRenewal itself.
func renewalAnswer(t testing.TB, store *Store, ref Ref, client *Client) (Key, []byte) {
	t.Helper()
	cur, err := store.Load(ref)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := leafOf(cur.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewCSR(leaf.Subject.CommonName, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := client.RenewDevice(context.Background(), leaf, csr, func() ([]byte, error) {
		return cur.Key.Sign(rand.Reader, RenewalDigest(csr, time.Now().Unix()/60, cur.Meta.Serial), crypto.SHA256)
	})
	if err != nil {
		t.Fatal(err)
	}
	return key, body
}

// endRenewal ends every renewal still held, as a connection close does.
func (h *storeHolder) endRenewal() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ref, r := range h.renewals {
		r.release()
		delete(h.renewals, ref)
	}
}

// renewing reports whether a renewal of ref is held.
func (h *storeHolder) renewing(ref Ref) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.renewals[ref] != nil
}

// key returns the stored key, current or pending, whose certificate is leaf.
func (h *storeHolder) key(leaf *x509.Certificate) (Ref, Key, error) {
	refs, err := h.store.List()
	if err != nil {
		return Ref{}, nil, err
	}
	for _, ref := range refs {
		if ref.Kind != KindDevice {
			continue
		}
		var held []*Material
		if m, err := h.store.Load(ref); err == nil {
			held = append(held, m)
		}
		if p, err := h.store.LoadPending(ref); err == nil {
			held = append(held, p)
		}
		for _, m := range held {
			if l, err := leafOf(m.CertPEM); err == nil && bytes.Equal(l.Raw, leaf.Raw) {
				return ref, m.Key, nil
			}
		}
	}
	return Ref{}, nil, errors.New("test holder: no stored key for the certificate")
}

func (h *storeHolder) sign(leaf *x509.Certificate, digest []byte) ([]byte, error) {
	_, key, err := h.key(leaf)
	if err != nil {
		return nil, err
	}
	return key.Sign(rand.Reader, digest, crypto.SHA256)
}

func (h *storeHolder) Material(ref Ref) (*DeviceMaterial, error) {
	cur, pending, err := h.store.DeviceCerts(ref)
	if err != nil {
		return nil, err
	}
	keys, err := h.store.TicketKeys(ref)
	if err != nil {
		return nil, err
	}
	// Read from its file once per current credential, as the launcher does;
	// afterwards memory is current.
	h.mu.Lock()
	stale := h.loaded[ref] != cur.Meta.Serial
	h.loaded[ref] = cur.Meta.Serial
	h.mu.Unlock()
	if stale {
		if err := keys.Load(); err != nil && !errors.Is(err, ErrRecordingKeyDropped) {
			h.t.Logf("test holder: %s: %v", ref, err)
		}
	}
	return &DeviceMaterial{Current: cur, Pending: pending, Keys: keys.View()}, nil
}

func (h *storeHolder) TLSSigner(leaf *x509.Certificate) crypto.Signer {
	return testTLSSigner{h: h, leaf: leaf}
}

type testTLSSigner struct {
	h    *storeHolder
	leaf *x509.Certificate
}

func (s testTLSSigner) Public() crypto.PublicKey { return s.leaf.PublicKey }

func (s testTLSSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	_, key, err := s.h.key(s.leaf)
	if err != nil {
		return nil, err
	}
	return key.Sign(r, digest, opts)
}

func (h *storeHolder) SignKeyFetch(leaf *x509.Certificate, nonce []byte) ([]byte, error) {
	ref, _, err := h.key(leaf)
	if err != nil {
		return nil, err
	}
	mark := h.hintMark(ref)
	sig, err := h.sign(leaf, DeviceKeysDigest(nonce, leaf.SerialNumber.Text(16)))
	if err == nil {
		h.mu.Lock()
		h.fetches[ref] = testFetch{nonce: bytes.Clone(nonce), hintMark: mark}
		h.mu.Unlock()
	}
	return sig, err
}

func (h *storeHolder) BeginRenewal(leaf *x509.Certificate) ([]byte, error) {
	ref, _, err := h.key(leaf)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if r := h.renewals[ref]; r != nil {
		r.release()
		delete(h.renewals, ref)
	}
	h.mu.Unlock()
	release, held, err := h.store.TryRenewalLock(ref)
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, ErrRenewalInProgress
	}
	key, err := NewDeviceKey()
	if err != nil {
		release()
		return nil, err
	}
	csr, err := NewCSR(leaf.Subject.CommonName, key)
	if err != nil {
		release()
		return nil, err
	}
	mark := h.hintMark(ref)
	h.mu.Lock()
	h.renewals[ref] = &testRenewal{ref: ref, from: leaf.SerialNumber.Text(16), key: key, csr: csr, release: release, hintMark: mark}
	h.mu.Unlock()
	return csr, nil
}

func (h *storeHolder) SignRenewal(leaf *x509.Certificate, csr []byte) ([]byte, error) {
	ref, _, err := h.key(leaf)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	r := h.renewals[ref]
	h.mu.Unlock()
	if r == nil || !bytes.Equal(r.csr, csr) {
		return nil, errors.New("test holder: no renewal begun for this request")
	}
	return h.sign(leaf, RenewalDigest(csr, h.now().Unix()/60, leaf.SerialNumber.Text(16)))
}

func (h *storeHolder) AbandonRenewal(leaf *x509.Certificate, csr []byte) error {
	ref, _, err := h.key(leaf)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.renewals[ref]; r != nil && bytes.Equal(r.csr, csr) {
		r.release()
		delete(h.renewals, ref)
	}
	return nil
}

func (h *storeHolder) StoreRenewal(ref Ref, body []byte) (*DeviceMaterial, error) {
	h.mu.Lock()
	r := h.renewals[ref]
	delete(h.renewals, ref)
	h.mu.Unlock()
	if r == nil {
		return nil, errors.New("test holder: no renewal begun for the device")
	}
	defer r.release()
	if _, keysErr, err := h.store.StoreDeviceRenewal(context.Background(), keysLockWait, ref, r.from, r.key, body, r.hintMark); err != nil {
		return nil, err
	} else if keysErr != nil {
		h.mu.Lock()
		h.keysErrs = append(h.keysErrs, keysErr)
		h.mu.Unlock()
	}
	return h.Material(ref)
}

func (h *storeHolder) StoreKeySet(ref Ref, nonce, body []byte) (*DeviceMaterial, error) {
	h.mu.Lock()
	f := h.fetches[ref]
	h.mu.Unlock()
	if !bytes.Equal(f.nonce, nonce) {
		return nil, errors.New("test holder: not the last nonce signed")
	}
	if err := h.store.StoreDeviceKeySet(context.Background(), keysLockWait, ref, nonce, body, f.hintMark); err != nil {
		return nil, err
	}
	return h.Material(ref)
}

func (h *storeHolder) hintMark(ref Ref) uint64 {
	keys, err := h.store.TicketKeys(ref)
	if err != nil {
		return 0
	}
	return keys.HintMark()
}

func (h *storeHolder) Promote(ref Ref, serial string) (*DeviceMaterial, error) {
	if err := h.store.Promote(ref, serial); err != nil {
		return nil, err
	}
	return h.Material(ref)
}

// RenewPending renews ref from its pending credential with serial through
// h.client before it returns; the launcher runs the same renewal on its own
// goroutine.
func (h *storeHolder) RenewPending(ref Ref, serial string) error {
	_, pending, err := h.store.DeviceSerials(ref)
	switch {
	case err != nil:
		return err
	case pending == "":
		return ErrNoPending
	case pending != serial:
		return ErrPendingChanged
	}
	_, err = (&Renewer{Device: NewCustodyDevice(h, ref), Ref: ref, Client: h.client}).RenewPending(context.Background(), serial)
	return err
}

// RefreshKeys starts no fetch: this package's tests run the KeyRefresher
// themselves.
func (h *storeHolder) RefreshKeys(Ref) (FetchID, error) { return FetchID{}, nil }

func (h *storeHolder) Hint(ref Ref, kids []string) (bool, *DeviceMaterial, error) {
	m, err := h.Material(ref)
	if err != nil {
		return false, nil, err
	}
	keys, err := h.store.TicketKeys(ref)
	if err != nil {
		return false, nil, err
	}
	added, err := keys.Hint(kids)
	if err != nil {
		return false, nil, err
	}
	m.Keys = keys.View()
	return added, m, nil
}

// fetchHolder is a DeviceHolder that names want for every RefreshKeys and
// first hands device the materials of answers that arrive meanwhile.
type fetchHolder struct {
	DeviceHolder
	device *HeldDevice
	want   FetchID
	late   []*DeviceMaterial
}

func (h *fetchHolder) RefreshKeys(Ref) (FetchID, error) {
	for _, m := range h.late {
		h.device.Seen(m)
	}
	return h.want, nil
}

func fetched(instance, number uint64, version uint64) *DeviceMaterial {
	return &DeviceMaterial{Keys: KeySetView{Version: version}, Fetched: &FetchID{Instance: instance, Number: number}}
}

// RefreshKeys waits for the fetch the holder named: an answer read before
// that fetch ended, or one of another holder instance, does not end the
// wait; the fetch's end does; no fetch named returns at once.
func TestRefreshKeysWaitsForTheFetchItAskedFor(t *testing.T) {
	ref := Ref{Team: "01kpq7x2abcd34", Kind: KindDevice, Identity: "tun12345.gw-01"}
	holder := &fetchHolder{want: FetchID{Instance: 7, Number: 3}}
	d := NewHeldDevice(holder, ref)
	holder.device = d
	d.Seen(fetched(7, 1, 1))
	holder.late = []*DeviceMaterial{fetched(7, 2, 2), fetched(9, 8, 2)}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := d.RefreshKeys(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RefreshKeys after a stale answer and another instance's = %v, want it still waiting", err)
	}

	holder.late = nil
	done := make(chan error, 1)
	go func() { done <- d.RefreshKeys(context.Background()) }()
	d.Seen(fetched(7, 3, 3))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RefreshKeys did not return after the fetch it named ended")
	}

	holder.want = FetchID{}
	if err := d.RefreshKeys(ctx); err != nil {
		t.Fatalf("RefreshKeys with no fetch named = %v, want nil at once", err)
	}
}

// Seen keeps the cached material and key set over an answer of the same
// holder instance read before the cached fetch ended.
func TestSeenKeepsTheLaterFetch(t *testing.T) {
	d := NewHeldDevice(nil, Ref{Team: "01kpq7x2abcd34", Kind: KindDevice, Identity: "tun12345.gw-01"})
	d.Seen(fetched(7, 3, 5))
	d.Seen(fetched(7, 2, 4))
	if m := d.Latest(); m.Fetched.Number != 3 || m.Keys.Version != 5 {
		t.Fatalf("cached fetch %d, key set %d; want 3 and 5", m.Fetched.Number, m.Keys.Version)
	}
	d.Seen(fetched(9, 1, 6))
	if m := d.Latest(); m.Fetched.Instance != 9 || m.Keys.Version != 6 {
		t.Fatalf("another instance's material was not cached: %+v", m.Fetched)
	}
}
