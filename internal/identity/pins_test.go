package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

func pinKey(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// testAgentState is an unprivileged agent's state directory in a temporary home.
func testAgentState(t *testing.T) *AgentState {
	t.Helper()
	home := t.TempDir()
	state, err := NewAgentState(filepath.Join(home, "state"), home, true)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func mustIdentityDir(t *testing.T, state *AgentState) string {
	t.Helper()
	dir, err := state.EnsureIdentityDir(deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// A state directory with no enrolment stamp (a crash between a reset and
// its stamp write, or a directory the set-pins child created) is reset by
// the next claim, which keeps both lock files and writes the stamp last; a
// claim for the stamped enrolment keeps the contents.
func TestClaimResetsAnUnstampedDirectory(t *testing.T) {
	state := testAgentState(t)
	dir := mustIdentityDir(t, state)
	for name, content := range map[string]string{desktopPinsFile: "{}", desktopPinsLockFile: "", ".sessions.lock": ""} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := state.ClaimIdentityDir(context.Background(), deviceRef, testEnrolment, ".sessions.lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, desktopPinsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pins of no enrolment after the claim: %v, want removed", err)
	}
	for _, kept := range []string{desktopPinsLockFile, ".sessions.lock"} {
		if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
			t.Fatalf("%s after the reset: %v, want kept", kept, err)
		}
	}
	mustPin(t, mustDesktopPins(t, state), "127.0.0.1:5900", "a")
	other, err := NewAgentState(state.Root, state.base, state.follow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.ClaimIdentityDir(context.Background(), deviceRef, testEnrolment, ".sessions.lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, desktopPinsFile)); err != nil {
		t.Fatalf("pins of the stamped enrolment after a claim for it: %v, want kept", err)
	}
}

// A pin store of an enrolment that another process (another AgentState, not
// fenced in this one) reset the directory away from refuses a Pin by the
// stamp it reads under .pins.lock, and writes nothing.
func TestPinOfAnotherProcessesEnrolmentIsRefusedByTheStamp(t *testing.T) {
	state := testAgentState(t)
	old := mustDesktopPins(t, state)
	other, err := NewAgentState(state.Root, state.base, state.follow)
	if err != nil {
		t.Fatal(err)
	}
	const next = "BBBBBBBBBBBBBBBBBBBBBA"
	if _, err := other.ClaimIdentityDir(context.Background(), deviceRef, next, ".sessions.lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Pin(context.Background(), "vnc", "127.0.0.1:5900", pinKey("a")); !errors.Is(err, ErrStateOfAnotherEnrolment) {
		t.Fatalf("Pin of the previous enrolment after another process's reset = %v, want ErrStateOfAnotherEnrolment", err)
	}
	if _, err := os.Stat(filepath.Join(state.IdentityDir(deviceRef), desktopPinsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused Pin wrote %s: %v", desktopPinsFile, err)
	}
}

// The next Pin recreates and stamps a directory removed outside localport under
// a live pin store, so the run keeps pinning without a restart.
func TestPinRestampsADirectoryRemovedUnderTheLiveStore(t *testing.T) {
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	dir := state.IdentityDir(deviceRef)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if got := mustPin(t, pins, "127.0.0.1:5900", "a"); got != PinNew {
		t.Fatalf("Pin after the directory was removed = %v, want PinNew", got)
	}
	stamp, err := security.ReadPrivateFile(filepath.Join(dir, enrolmentStampFile))
	if err != nil || string(stamp) != testEnrolment {
		t.Fatalf("stamp after the Pin = %q, %v; want %q", stamp, err, testEnrolment)
	}
	if got := mustPin(t, pins, "127.0.0.1:5900", "a"); got != PinMatch {
		t.Fatalf("second Pin = %v, want PinMatch", got)
	}
}

// A claim reads the stamp every time: a directory removed under a live pin
// store of the same enrolment is stamped again, so the store pins again; an
// enrolment that is not a valid value is refused with its own error.
func TestClaimStampsADirectoryRemovedUnderTheLiveStore(t *testing.T) {
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	if err := os.RemoveAll(state.IdentityDir(deviceRef)); err != nil {
		t.Fatal(err)
	}
	if mustDesktopPins(t, state) != pins {
		t.Fatal("a claim for the same enrolment replaced the live store")
	}
	if got := mustPin(t, pins, "127.0.0.1:5900", "a"); got != PinNew {
		t.Fatalf("Pin after the directory was recreated = %v, want PinNew", got)
	}
	_, err := state.ClaimIdentityDir(context.Background(), deviceRef, "", ".sessions.lock")
	if !errors.Is(err, ErrInvalidEnrolment) || errors.Is(err, errStateUnusable) {
		t.Fatalf("claim for no enrolment = %v, want ErrInvalidEnrolment and not AG171", err)
	}
	// The cause is the credential, so the remedy enrols again; no path fix.
	if text, _ := errcode.Render(err); !strings.Contains(text, "AG187") || !strings.Contains(text, "enrol the device again") || !strings.Contains(text, deviceRef.String()) {
		t.Fatalf("rendered refusal %q, want AG187, the device and the re-enrol remedy", text)
	}
}

// testEnrolment is the enrolment the pin tests claim deviceRef's state for.
const testEnrolment = "AAAAAAAAAAAAAAAAAAAAAA"

// mustDesktopPins claims deviceRef's state directory in state for
// testEnrolment, as a serving device does, and returns its pin store.
func mustDesktopPins(t *testing.T, state *AgentState) *DesktopPins {
	t.Helper()
	if _, err := state.ClaimIdentityDir(context.Background(), deviceRef, testEnrolment, ".sessions.lock"); err != nil {
		t.Fatal(err)
	}
	p, err := state.DesktopPins(deviceRef)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustPin(t *testing.T, p *DesktopPins, target, key string) PinResult {
	t.Helper()
	r, err := p.Pin(context.Background(), "vnc", target, pinKey(key))
	if err != nil {
		t.Fatalf("Pin(%s, %s): %v", target, key, err)
	}
	return r
}

// The first key a target presents is pinned; the same key matches, another
// is refused and leaves the pin; another target starts a new pin; Reset
// removes it so the next key is pinned again. Lookup reports the pin. The
// file lands owner-only in the identity's state directory.
func TestDesktopPins(t *testing.T) {
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	if mustDesktopPins(t, state) != pins {
		t.Fatal("two instances for one identity")
	}
	if _, held, err := pins.Lookup("vnc", "127.0.0.1:5900"); err != nil || held {
		t.Fatalf("Lookup before any pin = %v, %v", held, err)
	}
	for _, step := range []struct {
		target, key string
		want        PinResult
	}{
		{"127.0.0.1:5900", "a", PinNew},
		{"127.0.0.1:5900", "a", PinMatch},
		{"127.0.0.1:5900", "b", PinChanged},
		{"127.0.0.1:5900", "a", PinMatch},
		{"127.0.0.1:5901", "b", PinNew},
		{"127.0.0.1:5901", "a", PinChanged},
	} {
		if got := mustPin(t, pins, step.target, step.key); got != step.want {
			t.Fatalf("Pin(%s, %s) = %v, want %v", step.target, step.key, got, step.want)
		}
	}
	if key, held, err := pins.Lookup("vnc", "127.0.0.1:5901"); err != nil || !held || key != pinKey("b") {
		t.Fatalf("Lookup = %x, %v, %v; want the pinned key", key, held, err)
	}
	if _, held, _ := pins.Lookup("vnc", "127.0.0.1:5900"); held {
		t.Fatal("Lookup of the replaced target reports a pin")
	}
	if r, err := pins.Pin(context.Background(), "rdp", "127.0.0.1:3389", pinKey("c")); err != nil || r != PinNew {
		t.Fatalf("rdp Pin = %v, %v", r, err)
	}
	if r, err := pins.Reset(context.Background(), "vnc"); err != nil || r != ResetForgot {
		t.Fatalf("Reset = %v, %v; want ResetForgot", r, err)
	}
	if r, err := pins.Reset(context.Background(), "vnc"); err != nil || r != ResetNone {
		t.Fatalf("second Reset = %v, %v; want ResetNone", r, err)
	}
	if got := mustPin(t, pins, "127.0.0.1:5901", "a"); got != PinNew {
		t.Fatalf("Pin after Reset = %v, want PinNew", got)
	}
	if r, _ := pins.Pin(context.Background(), "rdp", "127.0.0.1:3389", pinKey("c")); r != PinMatch {
		t.Fatalf("Reset of vnc touched rdp: %v", r)
	}
	pinPath := filepath.Join(state.IdentityDir(deviceRef), desktopPinsFile)
	// Go derives no mode bits from a DACL, so Windows checks the DACL.
	if runtime.GOOS == "windows" {
		if _, err := security.ReadPrivateFile(pinPath); err != nil {
			t.Fatalf("pin file: %v", err)
		}
		return
	}
	info, err := os.Stat(pinPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pin file mode %v, %v; want 0600", info.Mode(), err)
	}
	if info, err := os.Stat(state.IdentityDir(deviceRef)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("identity state directory mode %v, %v; want 0700", info.Mode(), err)
	}
}

// Only a device identity holds desktop pins.
func TestDesktopPinsRefuseARefThatIsNotADevice(t *testing.T) {
	ref := deviceRef
	ref.Kind = KindUser
	if _, err := testAgentState(t).DesktopPins(ref); !errors.Is(err, ErrNotDeviceIdentity) {
		t.Fatalf("DesktopPins(user) = %v, want ErrNotDeviceIdentity", err)
	}
}

// A corrupt or untrusted pin file refuses every lookup and pin; it is never
// an empty set. Reset removes it, after which pins start empty.
func TestDesktopPinsRefuseACorruptFile(t *testing.T) {
	state := testAgentState(t)
	path := filepath.Join(mustIdentityDir(t, state), desktopPinsFile)
	pins := mustDesktopPins(t, state)
	for _, tc := range []struct {
		content string
		mode    os.FileMode
	}{
		{"{", 0o600},
		{`{"vnc":{"target":"127.0.0.1:5900","key_sha256":"zz"}}`, 0o600},
		{`{"vnc":{"target":"","key_sha256":""}}`, 0o600},
		{`{}`, 0o644},
	} {
		if tc.mode != 0o600 && runtime.GOOS == "windows" {
			continue
		}
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pins.Lookup("vnc", "127.0.0.1:5900"); !errors.Is(err, ErrDesktopPinsUnreadable) {
			t.Fatalf("Lookup over %q %v = %v, want ErrDesktopPinsUnreadable", tc.content, tc.mode, err)
		}
		if _, err := pins.Pin(context.Background(), "vnc", "127.0.0.1:5900", pinKey("a")); !errors.Is(err, ErrDesktopPinsUnreadable) {
			t.Fatalf("Pin over %q %v = %v, want ErrDesktopPinsUnreadable", tc.content, tc.mode, err)
		}
		if r, err := pins.Reset(context.Background(), "vnc"); err != nil || r != ResetDiscarded {
			t.Fatalf("Reset over %q %v = %v, %v; want ResetDiscarded", tc.content, tc.mode, r, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Reset over %q %v left the file: %v", tc.content, tc.mode, err)
		}
		if got := mustPin(t, pins, "127.0.0.1:5900", "a"); got != PinNew {
			t.Fatalf("Pin after the discard = %v, want PinNew", got)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

// Reset never removes a pin file in an untrusted directory, and a pin there
// is refused: the write path runs the same walk.
func TestDesktopPinResetKeepsAFileInAnUntrustedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory modes are Unix trust rules")
	}
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	mustPin(t, pins, "127.0.0.1:5900", "a")
	dir := state.IdentityDir(deviceRef)
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := pins.Reset(context.Background(), "vnc"); !errors.Is(err, ErrDesktopPinsUnreadable) {
		t.Fatalf("Reset in an untrusted directory = %v, want ErrDesktopPinsUnreadable", err)
	}
	if _, err := pins.Pin(context.Background(), "vnc", "127.0.0.1:5901", pinKey("b")); !errors.Is(err, ErrDesktopPinsUnreadable) {
		t.Fatalf("Pin in an untrusted directory = %v, want ErrDesktopPinsUnreadable", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, desktopPinsFile)); err != nil {
		t.Fatalf("Reset in an untrusted directory removed the file: %v", err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o770 {
		t.Fatalf("a writer changed the untrusted directory: %v, %v", info.Mode(), err)
	}
}

// The discard decision uses the trust result of the read it follows: a
// directory made private after an untrusted read does not turn the refusal
// into a removal of a valid pin file.
func TestDesktopPinResetDecidesTrustOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory modes are Unix trust rules")
	}
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	mustPin(t, pins, "127.0.0.1:5900", "a")
	dir := state.IdentityDir(deviceRef)
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	pins.afterLock = func() {
		if err := os.Chmod(dir, 0o770); err != nil {
			t.Error(err)
		}
	}
	pins.afterRead = func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Error(err)
		}
	}
	if _, err := pins.Reset(context.Background(), "vnc"); !errors.Is(err, ErrDesktopPinsUnreadable) {
		t.Fatalf("Reset after an untrusted read = %v, want ErrDesktopPinsUnreadable", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, desktopPinsFile)); err != nil {
		t.Fatalf("Reset removed a valid pin file after an untrusted read: %v", err)
	}
}

// Concurrent first-use pins with different keys, from two AgentStates on one
// directory (as two processes would be), pin exactly one key.
func TestConcurrentDesktopPins(t *testing.T) {
	state := testAgentState(t)
	other, err := NewAgentState(state.Root, state.base, state.follow)
	if err != nil {
		t.Fatal(err)
	}
	mustDesktopPins(t, other)
	for round := range 5 {
		if _, err := mustDesktopPins(t, state).Reset(context.Background(), "vnc"); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		results := make([]PinResult, 8)
		for i := range results {
			s := state
			if i%2 == 1 {
				s = other
			}
			wg.Go(func() {
				p, err := s.DesktopPins(deviceRef)
				if err == nil {
					results[i], err = p.Pin(context.Background(), "vnc", "127.0.0.1:5900", pinKey(string(rune('a'+i))))
				}
				if err != nil {
					t.Errorf("round %d pin %d: %v", round, i, err)
				}
			})
		}
		wg.Wait()
		news := 0
		for _, r := range results {
			switch r {
			case PinNew:
				news++
			case PinChanged:
			default:
				t.Fatalf("round %d: result %v, want PinNew or PinChanged", round, r)
			}
		}
		if news != 1 {
			t.Fatalf("round %d: %d pins written, want exactly 1", round, news)
		}
	}
}

// A pin waiting for another process's lock stops when its context ends.
func TestDesktopPinWaitIsCancellable(t *testing.T) {
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	release, held, err := tryLockFile(filepath.Join(mustIdentityDir(t, state), desktopPinsLockFile), false)
	if err != nil || !held {
		t.Fatalf("hold the lock: %v, %v", held, err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pins.Pin(ctx, "vnc", "127.0.0.1:5900", pinKey("a")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Pin with the lock held and ctx cancelled = %v, want context.Canceled", err)
	}
}

// Removing the identity's state removes its pins and the cached instance,
// and leaves other identities' state and the spool.
func TestAgentStateRemoveDeletesTheDesktopPins(t *testing.T) {
	state := testAgentState(t)
	pins := mustDesktopPins(t, state)
	mustPin(t, pins, "127.0.0.1:5900", "a")
	other := deviceRef
	other.Identity = "other." + deviceRef.Identity
	otherDir, err := state.EnsureIdentityDir(other)
	if err != nil {
		t.Fatal(err)
	}
	_, spool, _ := state.Spool()
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := state.Remove(deviceRef); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(state.IdentityDir(deviceRef)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("identity state directory after Remove: %v", err)
	}
	if mustDesktopPins(t, state) == pins {
		t.Fatal("Remove kept the instance")
	}
	for _, kept := range []string{otherDir, spool} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("Remove deleted %s: %v", kept, err)
		}
	}
	if err := state.Remove(deviceRef); err != nil {
		t.Fatalf("Remove of a removed identity = %v, want nil", err)
	}
}

// Purge empties the state directory and keeps it; a missing directory is not an error.
func TestAgentStatePurge(t *testing.T) {
	state := testAgentState(t)
	mustPin(t, mustDesktopPins(t, state), "127.0.0.1:5900", "a")
	_, spool, _ := state.Spool()
	if err := os.MkdirAll(filepath.Join(spool, "entry"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := state.Purge(); err != nil {
		t.Fatal(err)
	}
	left, err := os.ReadDir(state.Root)
	if err != nil || len(left) != 0 {
		t.Fatalf("state directory after Purge: %v, %v; want empty and kept", left, err)
	}
	if err := os.Remove(state.Root); err != nil {
		t.Fatal(err)
	}
	if err := state.Purge(); err != nil {
		t.Fatalf("Purge of a missing directory = %v, want nil", err)
	}
}

// Remove and Purge delete a link planted in the state directory, never what
// it names: root runs them inside a directory the agent account writes.
func TestAgentStateRemoveDoesNotFollowLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege on Windows")
	}
	state := testAgentState(t)
	target := t.TempDir()
	victim := filepath.Join(target, "keep")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, state.IdentityDir(deviceRef)); err != nil {
		t.Fatal(err)
	}
	_, spool, _ := state.Spool()
	if err := os.Symlink(target, spool); err != nil {
		t.Fatal(err)
	}
	if err := state.Remove(deviceRef); err != nil {
		t.Fatal(err)
	}
	if err := state.Purge(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("a link in the state directory was followed: %v", err)
	}
}

// A pin writer in another AgentState waits for .pins.lock: it cannot read
// the file while the first writer holds the lock between its read and its
// write, so only the first writer pins.
func TestDesktopPinWriterInAnotherStateWaitsForTheFileLock(t *testing.T) {
	state := testAgentState(t)
	a := mustDesktopPins(t, state)
	otherState, err := NewAgentState(state.Root, state.base, state.follow)
	if err != nil {
		t.Fatal(err)
	}
	b := mustDesktopPins(t, otherState)
	hold := func(p *DesktopPins) (reached <-chan struct{}, proceed func()) {
		r, c := make(chan struct{}), make(chan struct{})
		var once sync.Once
		p.afterRead = func() {
			once.Do(func() {
				close(r)
				<-c
			})
		}
		return r, func() { close(c) }
	}
	aRead, aProceed := hold(a)
	aDone := make(chan PinResult, 1)
	go func() {
		r, _ := a.Pin(context.Background(), "vnc", "127.0.0.1:5900", pinKey("a"))
		aDone <- r
	}()
	<-aRead
	bRead, bProceed := hold(b)
	bDone := make(chan PinResult, 1)
	go func() {
		r, _ := b.Pin(context.Background(), "vnc", "127.0.0.1:5900", pinKey("b"))
		bDone <- r
	}()
	select {
	case <-bRead:
		t.Fatal("a writer read the pins while another AgentState held .pins.lock")
	case <-time.After(200 * time.Millisecond):
	}
	aProceed()
	bProceed()
	if ra, rb := <-aDone, <-bDone; ra != PinNew || rb != PinChanged {
		t.Fatalf("results %v, %v; want PinNew then PinChanged", ra, rb)
	}
}
