package launcher

import (
	"bytes"
	"errors"
	"testing"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// storeMonitor serves monitor connections over a StoreHolder whose devices
// are pinned to fixtureRoot, and returns one connection, the holder and one
// device's held key.
func storeMonitor(t *testing.T) (*Monitor, *StoreHolder, HeldKey) {
	t.Helper()
	h, keys := pinnedStoreHolder(t)
	harness := &monitorHarness{svc: &monitorService{keys: h, store: h, clock: newFakeClock(), log: t.Logf}}
	var k HeldKey
	for _, k = range keys {
		if k.Leaf.URIs[0].Path == "/device/tun12345/gw-01" {
			break
		}
	}
	return harness.monitor(t), h, k
}

// storedState is what a refused answer must leave unchanged: the current and
// pending serials and the key set version.
type storedState struct {
	cur, pending string
	version      uint64
}

func stateOf(t *testing.T, h *StoreHolder, ref identity.Ref) storedState {
	t.Helper()
	mat, err := h.Material(ref)
	if err != nil {
		t.Fatal(err)
	}
	s := storedState{cur: mat.Current.Meta.Serial, version: mat.Keys.Version}
	if mat.Pending != nil {
		s.pending = mat.Pending.Meta.Serial
	}
	return s
}

// beginRenewal begins a renewal of k in h and signs its proof, as the
// lifecycle does before posting, and returns the request's next key.
func beginRenewal(t *testing.T, h *StoreHolder, k HeldKey) any {
	t.Helper()
	csr, err := h.BeginRenewal(k.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.SignRenewal(k.Leaf, csr); err != nil {
		t.Fatal(err)
	}
	return csrKey(t, csr)
}

// A verified renewal answer is stored as pending with its key set; the
// agent's promotion over the monitor makes it current, and the holder then
// signs with the promoted key only.
func TestHolderStoresAVerifiedRenewalAndTheAgentPromotesIt(t *testing.T) {
	m, h, k := storeMonitor(t)
	next := beginRenewal(t, h, k)
	mat, err := h.StoreRenewal(k.Ref, renewalAnswer(t, k.Ref, renewal{key: next, prefix: "gw-01", docRoot: fixtureRoot}))
	if err != nil {
		t.Fatalf("StoreRenewal = %v", err)
	}
	if mat.Pending == nil || mat.Current.Meta.Serial != k.Leaf.SerialNumber.Text(16) || mat.Keys.Version != 2 {
		t.Fatalf("after the store: current %s, pending %v, key set version %d; want the old current, a pending renewal, version 2",
			mat.Current.Meta.Serial, mat.Pending, mat.Keys.Version)
	}
	pendingLeaf, err := mat.Pending.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.signature(tlsRequest(pendingLeaf)); err != nil {
		t.Fatalf("a signature with the stored pending key = %v", err)
	}
	serial := mat.Pending.Meta.Serial
	mat, err = m.Promote(k.Ref, serial)
	if err != nil {
		t.Fatalf("Promote = %v", err)
	}
	if mat.Current.Meta.Serial != serial || mat.Pending != nil {
		t.Fatalf("after promotion: current %s, pending %v; want %s and none", mat.Current.Meta.Serial, mat.Pending, serial)
	}
	leaf, err := mat.Current.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.signature(tlsRequest(leaf)); err != nil {
		t.Fatalf("a signature with the promoted key = %v", err)
	}
	_, err = m.signature(tlsRequest(k.Leaf))
	wantRefusal(t, "a signature with the replaced key", err, CodeKeyUnknown)
	if _, err := h.BeginRenewal(leaf); err != nil {
		t.Fatalf("BeginRenewal after the store = %v: the renewal lock was not released", err)
	}
}

// A promotion naming another serial than the pending one is refused with
// its code and changes nothing.
func TestMonitorPromoteOfAnotherSerialIsRefused(t *testing.T) {
	m, h, k := storeMonitor(t)
	before := stateOf(t, h, k.Ref)
	_, err := m.Promote(k.Ref, "ff")
	wantRefusal(t, "promote with nothing pending", err, CodeNoPending)
	if !errors.Is(err, identity.ErrNoPending) {
		t.Fatalf("the agent's error %v, want ErrNoPending", err)
	}
	if after := stateOf(t, h, k.Ref); after != before {
		t.Fatalf("the refused promotion changed the store: %+v, was %+v", after, before)
	}
}

// A key fetch answer to the signed nonce is verified and stored.
func TestHolderStoresAVerifiedKeySet(t *testing.T) {
	_, h, k := storeMonitor(t)
	nonce := bytes.Repeat([]byte{9}, keyFetchNonceLen)
	if _, err := h.SignKeyFetch(k.Leaf, nonce); err != nil {
		t.Fatal(err)
	}
	mat, err := h.StoreKeySet(k.Ref, nonce, keySetAnswer(t, fixtureRoot, k.Ref, nonce, 3))
	if err != nil {
		t.Fatalf("StoreKeySet = %v", err)
	}
	if mat.Keys.Version != 3 {
		t.Fatalf("key set version %d after the store, want 3", mat.Keys.Version)
	}
}

// An answer that does not verify against the pinned root, or certifies
// another key or device, is refused with a coded error and writes nothing.
func TestHolderRefusesAnswersThatDoNotVerify(t *testing.T) {
	otherKey, err := identity.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		// send stores the forged answer in h for k and returns its error.
		send func(t *testing.T, h *StoreHolder, k HeldKey) error
	}{
		{"key set signed by another root", func(t *testing.T, h *StoreHolder, k HeldKey) error {
			nonce := bytes.Repeat([]byte{3}, keyFetchNonceLen)
			if _, err := h.SignKeyFetch(k.Leaf, nonce); err != nil {
				t.Fatal(err)
			}
			_, err := h.StoreKeySet(k.Ref, nonce, keySetAnswer(t, fixtureOtherRoot, k.Ref, nonce, 3))
			return err
		}},
		{"key set for another nonce", func(t *testing.T, h *StoreHolder, k HeldKey) error {
			nonce := bytes.Repeat([]byte{3}, keyFetchNonceLen)
			if _, err := h.SignKeyFetch(k.Leaf, nonce); err != nil {
				t.Fatal(err)
			}
			_, err := h.StoreKeySet(k.Ref, nonce, keySetAnswer(t, fixtureRoot, k.Ref, bytes.Repeat([]byte{4}, keyFetchNonceLen), 3))
			return err
		}},
		{"device certificate signed by another root", func(t *testing.T, h *StoreHolder, k HeldKey) error {
			next := beginRenewal(t, h, k)
			_, err := h.StoreRenewal(k.Ref, renewalAnswer(t, k.Ref, renewal{key: next, prefix: "gw-01", docRoot: fixtureOtherRoot}))
			return err
		}},
		{"device-cert document for another certificate", func(t *testing.T, h *StoreHolder, k HeldKey) error {
			next := beginRenewal(t, h, k)
			_, err := h.StoreRenewal(k.Ref, renewalAnswer(t, k.Ref, renewal{key: next, prefix: "gw-01", docRoot: fixtureRoot, docCert: k.Leaf.Raw}))
			return err
		}},
		{"certificate for another key", func(t *testing.T, h *StoreHolder, k HeldKey) error {
			beginRenewal(t, h, k)
			_, err := h.StoreRenewal(k.Ref, renewalAnswer(t, k.Ref, renewal{key: otherKey.Public(), prefix: "gw-01", docRoot: fixtureRoot}))
			return err
		}},
		{"certificate for another device", func(t *testing.T, h *StoreHolder, k HeldKey) error {
			next := beginRenewal(t, h, k)
			_, err := h.StoreRenewal(k.Ref, renewalAnswer(t, k.Ref, renewal{key: next, prefix: "gw-02", docRoot: fixtureRoot}))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, h, k := storeMonitor(t)
			before := stateOf(t, h, k.Ref)
			err := tc.send(t, h, k)
			if _, coded := errors.AsType[*errcode.Error](err); !coded {
				t.Fatalf("%s: %v, want a coded refusal", tc.name, err)
			}
			if after := stateOf(t, h, k.Ref); after != before {
				t.Fatalf("the refused answer changed the store: %+v, was %+v", after, before)
			}
		})
	}
}
