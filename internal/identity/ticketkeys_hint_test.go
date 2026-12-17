package identity

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hintedKeys is a device's session CA key store holding set, on a settable clock.
func hintedKeys(t *testing.T, set ...TicketKey) (*TicketKeys, *time.Time) {
	t.Helper()
	keys := deviceTicketKeys(t).mustTicketKeys(deviceRef)
	if err := keys.Replace(context.Background(), keys.HintMark(), keySet(set...)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	keys.now = func() time.Time { return now }
	return keys, &now
}

// A hinted kid is refused until a set requested after the hint settles it; a
// set requested before the hint, such as a fetch already in flight, does not.
func TestHintRefusesAHeldKidUntilALaterSetSettlesIt(t *testing.T) {
	keys, _ := hintedKeys(t, tk1, tk2)
	before := keys.HintMark()
	if added, err := keys.Hint([]string{"k1"}); err != nil || !added {
		t.Fatalf("Hint = %v, %v; want added", added, err)
	}
	assertKIDs(t, keys, []string{"k2"}, []string{"k1"})

	if err := keys.Replace(context.Background(), before, keySet(tk1, tk2)); err != nil {
		t.Fatal(err)
	}
	assertKIDs(t, keys, []string{"k2"}, []string{"k1"})

	if err := keys.Replace(context.Background(), keys.HintMark(), keySet(tk1, tk2)); err != nil {
		t.Fatal(err)
	}
	assertKIDs(t, keys, []string{"k1", "k2"}, nil)
}

// A hint lasts suspectTTL from its latest repeat when no set settles it.
func TestHintExpires(t *testing.T) {
	keys, now := hintedKeys(t, tk1)
	if _, err := keys.Hint([]string{"k1"}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(suspectTTL - time.Second)
	if _, err := keys.Hint([]string{"k1"}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(suspectTTL - time.Second)
	assertKIDs(t, keys, nil, []string{"k1"})
	*now = now.Add(time.Second)
	assertKIDs(t, keys, []string{"k1"}, nil)
}

// A kid the device does not hold is not a hint, and a malformed kid refuses
// the whole list.
func TestHintIgnoresAKidNotHeldAndRefusesAMalformedOne(t *testing.T) {
	keys, _ := hintedKeys(t, tk1)
	if added, err := keys.Hint([]string{"k9"}); err != nil || added {
		t.Fatalf("Hint of a kid not held = %v, %v; want not added", added, err)
	}
	if added, err := keys.Hint([]string{"k1", "../k2"}); err == nil || added {
		t.Fatalf("Hint with a malformed kid = %v, %v; want an error", added, err)
	}
	assertKIDs(t, keys, []string{"k1"}, nil)
	keys.mu.RLock()
	defer keys.mu.RUnlock()
	if len(keys.suspects) != 0 {
		t.Fatalf("suspects %v, want none", keys.suspects)
	}
}

// At most maxSuspects hints are held; a new one drops the oldest. Held keys
// are capped at maxCAKeys, but Load publishes a set without pruning hints,
// so hints on kids an earlier set held add to those on the current one.
func TestHintKeepsAtMostMaxSuspects(t *testing.T) {
	var set []TicketKey
	for i := range maxSuspects {
		set = append(set, testTicketKey(fmt.Sprintf("k%d", i), byte(i+1)))
	}
	keys, now := hintedKeys(t, set...)
	keys.mu.Lock()
	for i := range maxSuspects {
		// Hints left from a set Load replaced, oldest first.
		keys.suspects[fmt.Sprintf("old%d", i)] = suspect{at: now.Add(time.Duration(i) * time.Millisecond)}
	}
	keys.mu.Unlock()
	*now = now.Add(time.Second)
	if _, err := keys.Hint([]string{"k1"}); err != nil {
		t.Fatal(err)
	}
	keys.mu.RLock()
	defer keys.mu.RUnlock()
	if n := len(keys.suspects); n != maxSuspects {
		t.Fatalf("held %d hints, want %d", n, maxSuspects)
	}
	if _, kept := keys.suspects["old0"]; kept {
		t.Fatal("the oldest hint was kept")
	}
	if _, kept := keys.suspects["k1"]; !kept {
		t.Fatal("the new hint was dropped")
	}
}

// Hints live in memory only: the file keeps the control plane's set.
func TestHintNeverReachesTheFile(t *testing.T) {
	keys, _ := hintedKeys(t, tk1, tk2)
	if _, err := keys.Hint([]string{"k1"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(keys.dir, ticketKeysFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"k1"`) || !strings.Contains(string(raw), `"revoked_kids": []`) {
		t.Fatalf("ticket_keys.json after a hint: %s", raw)
	}
	other := (&Store{Root: keys.store.Root}).mustTicketKeys(deviceRef)
	if err := other.Load(); err != nil {
		t.Fatal(err)
	}
	assertKIDs(t, other, []string{"k1", "k2"}, nil)
}
