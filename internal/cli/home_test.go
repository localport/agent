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

// A repeat enrolment of a ref replaces the credential and drops the state
// (pins, locks) of the device it replaced.
func TestEnrolInStoreDropsTheReplacedDeviceState(t *testing.T) {
	ref := deviceRef("factory.gw-01")
	fakeEnrol(t, ref)
	store := &identity.Store{Root: filepath.Join(t.TempDir(), "identity")}
	home := testHome(t, store)
	stateDir := stateWithPins(t, home, ref)
	res, err := enrolInStore(home, enrolRequest{JoinToken: "lpj_x", APIURL: "https://127.0.0.1:1"})
	if err != nil || res.Ref != ref {
		t.Fatalf("enrolInStore = %+v, %v", res, err)
	}
	requireGone(t, stateDir)
}
