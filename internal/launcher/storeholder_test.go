package launcher

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// storeDevice saves a self-signed device credential for prefix under
// fleet tun12345 of the test team and returns its ref.
func storeDevice(t *testing.T, store *identity.Store, prefix string, serial int64) identity.Ref {
	t.Helper()
	key, err := identity.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	spiffe, err := url.Parse("spiffe://01kpq7x2abcd34.mtls.localport.dev/device/tun12345/" + prefix)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(24 * time.Hour), URIs: []*url.URL{spiffe},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := store.Save(context.Background(), identity.Material{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key:     key,
		Meta: identity.Meta{Source: identity.SourceToken, APIURL: "https://api.localport.io",
			Device: &identity.DeviceInfo{Host: "gw-01-factory.eu.localport.dev", Region: "eu"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// newStoreHolder is a StoreHolder over a store holding devices gw-01 and
// gw-02, with their held keys by ref.
func newStoreHolder(t *testing.T) (*StoreHolder, map[identity.Ref]HeldKey) {
	t.Helper()
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	storeDevice(t, store, "gw-01", 0x2a)
	storeDevice(t, store, "gw-02", 0x3a)
	h := NewStoreHolder(store, t.Logf)
	t.Cleanup(h.Close)
	keys := heldKeys(t, h)
	if len(keys) != 2 {
		t.Fatalf("held keys of %d devices, want 2", len(keys))
	}
	return h, keys
}

// heldKeys is every key h holds, by device; a device with a pending renewal
// maps to either of its keys.
func heldKeys(t *testing.T, h *StoreHolder) map[identity.Ref]HeldKey {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.refreshLocked(); err != nil {
		t.Fatal(err)
	}
	byRef := map[identity.Ref]HeldKey{}
	for _, k := range h.index {
		byRef[k.Ref] = k
	}
	return byRef
}

// noPending fails t when ref has a pending renewal stored.
func noPending(t *testing.T, h *StoreHolder, ref identity.Ref) {
	t.Helper()
	_, pending, err := h.store.DeviceSerials(ref)
	if err != nil {
		t.Fatal(err)
	}
	if pending != "" {
		t.Fatalf("%s has pending renewal %s", ref, pending)
	}
}

func anyKey(keys map[identity.Ref]HeldKey) HeldKey {
	for _, k := range keys {
		return k
	}
	return HeldKey{}
}

// Each device has its own renewal: two devices renew at once, a second begin
// of one device is refused while its renewal holds the lock, and abandoning
// one device's renewal frees its lock and leaves the other's.
func TestStoreHolderRenewsDevicesConcurrently(t *testing.T) {
	h, keys := newStoreHolder(t)
	csrs := map[identity.Ref][]byte{}
	for ref, k := range keys {
		csr, err := h.BeginRenewal(k.Leaf)
		if err != nil {
			t.Fatalf("BeginRenewal(%s) = %v", ref, err)
		}
		csrs[ref] = csr
	}
	for ref, k := range keys {
		if _, err := h.BeginRenewal(k.Leaf); !errors.Is(err, identity.ErrRenewalInProgress) {
			t.Fatalf("second BeginRenewal(%s) = %v, want ErrRenewalInProgress", ref, err)
		}
	}
	var ended, other identity.Ref
	for ref := range keys {
		if ended.Identity == "" {
			ended = ref
		} else {
			other = ref
		}
	}
	if err := h.AbandonRenewal(keys[ended].Leaf, csrs[ended]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.BeginRenewal(keys[ended].Leaf); err != nil {
		t.Fatalf("BeginRenewal after abandon = %v: the lock was not released", err)
	}
	if _, err := h.BeginRenewal(keys[other].Leaf); !errors.Is(err, identity.ErrRenewalInProgress) {
		t.Fatalf("BeginRenewal(%s) after abandoning %s = %v, want its renewal still held", other, ended, err)
	}
}

// A renewal step needs the renewal begun and its request: a proof or store
// for a device with none, or a proof over another request, is refused and
// writes nothing; the proof over the begun request signs the renewal digest
// with the current key.
func TestStoreHolderRenewalStepsNeedTheBegunRequest(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	if _, err := h.SignRenewal(k.Leaf, []byte("csr")); !errors.Is(err, errNoRenewal) {
		t.Fatalf("SignRenewal before a renewal = %v, want errNoRenewal", err)
	}
	if _, err := h.StoreRenewal(k.Ref, []byte("{}")); !errors.Is(err, errNoRenewal) {
		t.Fatalf("StoreRenewal before a renewal = %v, want errNoRenewal", err)
	}
	noPending(t, h, k.Ref)
	csrDER, err := h.BeginRenewal(k.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != k.Name {
		t.Fatalf("renewal request = %v, %v; want a self-signed request for %s", csr, err, k.Name)
	}
	if _, err := h.SignRenewal(k.Leaf, append(bytes.Clone(csrDER), 0)); !errors.Is(err, errNoRenewal) {
		t.Fatalf("SignRenewal over another request = %v, want errNoRenewal", err)
	}
	sig, err := h.SignRenewal(k.Leaf, csrDER)
	if err != nil {
		t.Fatal(err)
	}
	digest := identity.RenewalDigest(csrDER, time.Now().Unix()/60, k.Leaf.SerialNumber.Text(16))
	if !ecdsa.VerifyASN1(k.Leaf.PublicKey.(*ecdsa.PublicKey), digest, sig) {
		t.Fatal("the renewal proof does not verify under the current key")
	}
}

// A store attempt ends its renewal and releases the lock whatever its outcome.
func TestStoreHolderStoreEndsTheRenewal(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	if _, err := h.BeginRenewal(k.Leaf); err != nil {
		t.Fatal(err)
	}
	_, err := h.StoreRenewal(k.Ref, []byte("{}"))
	if err == nil || errors.Is(err, errNoRenewal) {
		t.Fatalf("StoreRenewal of an answer without a certificate = %v, want a store failure", err)
	}
	noPending(t, h, k.Ref)
	if _, err := h.BeginRenewal(k.Leaf); err != nil {
		t.Fatalf("BeginRenewal after the store = %v: the lock was not released", err)
	}
}

// Close releases every renewal begun.
func TestStoreHolderCloseReleasesTheRenewals(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	if _, err := h.BeginRenewal(k.Leaf); err != nil {
		t.Fatal(err)
	}
	h.Close()
	release, held, err := h.store.TryRenewalLock(k.Ref)
	if err != nil || !held {
		t.Fatalf("TryRenewalLock after Close = %v, %v; want the lock free", held, err)
	}
	release()
}

// StoreKeySet stores only an answer to the last key fetch nonce signed for
// the device, once: an unsigned, superseded or spent nonce is refused
// CodeBadInput before the answer is read. The proof signs the key fetch
// digest with the current key.
func TestStoreHolderKeySetNeedsTheLastSignedNonce(t *testing.T) {
	h, keys := newStoreHolder(t)
	k := anyKey(keys)
	first, last := bytes.Repeat([]byte{1}, keyFetchNonceLen), bytes.Repeat([]byte{2}, keyFetchNonceLen)
	_, err := h.StoreKeySet(k.Ref, first, []byte("{}"))
	wantRefusal(t, "a nonce never signed", err, CodeBadInput)
	if _, err := h.SignKeyFetch(k.Leaf, make([]byte, keyFetchNonceLen-1)); CodeOf(err) != CodeBadInput {
		t.Fatalf("SignKeyFetch with a short nonce = %v, want CodeBadInput", err)
	}
	if _, err := h.SignKeyFetch(k.Leaf, first); err != nil {
		t.Fatal(err)
	}
	sig, err := h.SignKeyFetch(k.Leaf, last)
	if err != nil {
		t.Fatal(err)
	}
	digest := identity.DeviceKeysDigest(last, k.Leaf.SerialNumber.Text(16))
	if !ecdsa.VerifyASN1(k.Leaf.PublicKey.(*ecdsa.PublicKey), digest, sig) {
		t.Fatal("the key fetch proof does not verify under the current key")
	}
	_, err = h.StoreKeySet(k.Ref, first, []byte("{}"))
	wantRefusal(t, "a superseded nonce", err, CodeBadInput)
	_, err = h.StoreKeySet(k.Ref, last, []byte("{}"))
	if err == nil || errors.Is(err, Refusal(CodeBadInput)) {
		t.Fatalf("StoreKeySet of the last nonce = %v, want the answer's store failure", err)
	}
	_, err = h.StoreKeySet(k.Ref, last, []byte("{}"))
	wantRefusal(t, "a spent nonce", err, CodeBadInput)
}

// Each busy cause answers its own code, and the agent maps the code back to
// that cause's error alone: a renewal holding the lock is never the purge.
func TestStoreRefusalCodesNameOneCause(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code string
		// agent is the error the agent's storeError must match, nil for one
		// it must leave a plain refusal.
		agent error
	}{
		{"purge holds the store", fmt.Errorf("share: %w", identity.ErrStoreBusy), CodeStoreBusy, identity.ErrStoreBusy},
		{"renewal lock busy", identity.ErrRenewalInProgress, CodeRenewalBusy, identity.ErrRenewalInProgress},
		{"nothing pending", identity.ErrNoPending, CodeNoPending, identity.ErrNoPending},
		{"pending changed", identity.ErrPendingChanged, CodePendingChanged, identity.ErrPendingChanged},
	} {
		r, ok := storeRefusal(tc.err)
		if !ok || r.Code != tc.code {
			t.Errorf("%s: storeRefusal = %+v, %v; want %s", tc.name, r, ok, tc.code)
			continue
		}
		got := storeError(clientRefusal(r.Code, nil, ""), r)
		others := []error{identity.ErrStoreBusy, identity.ErrRenewalInProgress, identity.ErrNoPending, identity.ErrPendingChanged, context.DeadlineExceeded, context.Canceled}
		for _, other := range others {
			if want := other == tc.agent; errors.Is(got, other) != want {
				t.Errorf("%s: the agent's error %v matches %v = %v, want %v", tc.name, got, other, !want, want)
			}
		}
		if CodeOf(got) != tc.code {
			t.Errorf("%s: the agent's error carries code %q, want %q", tc.name, CodeOf(got), tc.code)
		}
	}
	for _, err := range []error{context.Canceled, context.DeadlineExceeded} {
		if r, ok := storeRefusal(err); ok {
			t.Errorf("%v = %+v, want no store refusal", err, r)
		}
	}
}
