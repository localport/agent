package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
)

// A run that serves a config, holding its run.lock, deletes before it serves
// the state directory of each device it does not serve (a removal the
// previous run did not finish, an entry marked removing, or one dropped while
// no run served) and keeps the state of the devices it serves and every
// credential. Shown on the unprivileged run; the privileged run
// (serveHeldDevices) calls the same sweep with its config.
func TestRunStartDeletesAnOrphanStateDirectory(t *testing.T) {
	for name, devices := range map[string][]config.LocalDevice{
		"dropped":         {{Identity: gw02, Paused: true}},
		"marked removing": {{Identity: gw01, Removing: true}, {Identity: gw02, Paused: true}},
	} {
		t.Run(name, func(t *testing.T) { runStartDeletesOrphanState(t, devices) })
	}
}

func runStartDeletesOrphanState(t *testing.T, devices []config.LocalDevice) {
	f := userRemoveFixture(t)
	kept := stateWithPins(t, f.home, gw02)
	// gw01 is not served; gw02 stays, paused, so the run reaches no network.
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: devices}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = runEnrolledDevices(ctx, "test", currentInvoker(false), false, true, false, func() {})
	if _, err := os.Stat(f.state); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the orphan state directory %s survived the run's start: %v", f.state, err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("the listed device's state %s: %v, want it kept", kept, err)
	}
	if _, err := os.Stat(f.home.store.Dir(gw01)); err != nil {
		t.Fatalf("the orphan's credential: %v, want it kept", err)
	}
}
