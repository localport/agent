package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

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
