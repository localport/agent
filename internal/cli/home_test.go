package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/session"
)

// custodyHome is home with an in-process custody over its store, as an
// unprivileged run opens it, closed when the test ends.
func custodyHome(t testing.TB, home deviceHome) deviceHome {
	t.Helper()
	home.custody = openDeviceCustody(home, false)
	t.Cleanup(home.custody.close)
	return home
}

// heldTestDevice is ref's view through home's custody, its material read.
func heldTestDevice(t testing.TB, home deviceHome, ref identity.Ref) *identity.HeldDevice {
	t.Helper()
	device := identity.NewHeldDevice(home.custody.link, ref)
	if _, err := device.Material(); err != nil {
		t.Fatal(err)
	}
	return device
}

// testHome is store with an unprivileged agent state directory beside Root,
// checked from Root's parent down.
func testHome(t testing.TB, store *identity.Store) deviceHome {
	t.Helper()
	base := filepath.Dir(store.Root)
	state, err := identity.NewAgentState(filepath.Join(base, "state"), base, true)
	if err != nil {
		t.Fatal(err)
	}
	return deviceHome{store: store, state: state}
}

// systemTestState is the system agent state directory of file, as
// invoker.agentState opens it for a privileged invoker.
func systemTestState(t testing.TB, file config.LocalConfigFile) *identity.AgentState {
	t.Helper()
	dir := systemStateDir(file.Base)
	state, err := identity.NewAgentState(dir, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// stateWithPins gives ref a state directory holding a pin file and returns it.
func stateWithPins(t *testing.T, home deviceHome, ref identity.Ref) string {
	t.Helper()
	dir, err := home.state.EnsureIdentityDir(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "desktop_pins.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func requireGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s: %v, want it removed", path, err)
	}
}

// Removing a device identity deletes its state directory and its
// credential; another device's state stays.
func TestRemoveIdentityDeletesTheDeviceState(t *testing.T) {
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	home := testHome(t, store)
	ref, other := deviceRef("factory.gw-01"), deviceRef("factory.gw-02")
	if err := os.MkdirAll(store.Dir(ref), 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := stateWithPins(t, home, ref)
	otherDir := stateWithPins(t, home, other)
	if err := removeIdentity(context.Background(), home, ref); err != nil {
		t.Fatalf("removeIdentity = %v", err)
	}
	requireGone(t, stateDir)
	requireGone(t, store.Dir(ref))
	if _, err := os.Stat(filepath.Join(otherDir, "desktop_pins.json")); err != nil {
		t.Fatalf("another device's state: %v", err)
	}
}

// A repeat enrolment of a ref replaces the credential with a new enrolment
// value and deletes no state: a server may be serving the device from it.
// The serving process's claim then resets the previous enrolment's pins and
// keeps its sessions lock.
func TestReenrolmentResetsTheStateAtTheNextClaim(t *testing.T) {
	ref := deviceRef("factory.gw-01")
	fakeEnrol(t, ref)
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	home := testHome(t, store)
	// Store.Save draws each enrolment value (identity tests); these stand
	// for two enrolments of ref.
	first, second := testEnrolment, "BBBBBBBBBBBBBBBBBBBBBA"
	dir, err := home.state.ClaimIdentityDir(context.Background(), ref, first, session.SessionsLockFile)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := session.LockSessions(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	pins := filepath.Join(dir, "desktop_pins.json")
	if err := os.WriteFile(pins, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := home.state.DesktopPins(ref)
	if err != nil {
		t.Fatal(err)
	}

	if res, err := enrolInStore(home, enrolRequest{JoinToken: "lpj_x", APIURL: "https://127.0.0.1:1"}); err != nil || res.Ref != ref {
		t.Fatalf("enrolInStore = %+v, %v", res, err)
	}
	if _, err := os.Stat(pins); err != nil {
		t.Fatalf("re-enrolment deleted the served state: %v", err)
	}
	if _, err := home.state.ClaimIdentityDir(context.Background(), ref, second, session.SessionsLockFile); err != nil {
		t.Fatal(err)
	}
	requireGone(t, pins)
	if _, err := os.Stat(filepath.Join(dir, session.SessionsLockFile)); err != nil {
		t.Fatalf("the reset removed the sessions lock: %v", err)
	}
	if _, _, err := old.Lookup("vnc", "127.0.0.1:5900"); !errors.Is(err, identity.ErrStateOfAnotherEnrolment) {
		t.Fatalf("the previous enrolment's pin store after the reset = %v, want ErrStateOfAnotherEnrolment", err)
	}
	if _, err := old.Pin(context.Background(), "vnc", "127.0.0.1:5900", [32]byte{1}); !errors.Is(err, identity.ErrStateOfAnotherEnrolment) {
		t.Fatalf("a Pin through the previous enrolment's store = %v, want ErrStateOfAnotherEnrolment", err)
	}
}
