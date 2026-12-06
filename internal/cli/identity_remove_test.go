package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/status"
)

// removeFixture is a device credential with agent state, listed in file
// beside gw02, for the invoker the test set up.
type removeFixture struct {
	file  config.LocalConfigFile
	home  deviceHome
	state string
}

func newRemoveFixture(t *testing.T, file config.LocalConfigFile) removeFixture {
	t.Helper()
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01}, {Identity: gw02}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	home, err := currentInvoker(false).deviceHome()
	if err != nil {
		t.Fatal(err)
	}
	writeDeviceCredential(t, home.store, gw01, "eu", 0x2a, "meta.json", "")
	return removeFixture{file: file, home: home, state: stateWithPins(t, home, gw01)}
}

func (f removeFixture) entries(t *testing.T) []identity.Ref {
	t.Helper()
	local, err := config.LoadLocal(f.file)
	if err != nil {
		t.Fatal(err)
	}
	var refs []identity.Ref
	for _, d := range local.Devices {
		refs = append(refs, d.Identity)
	}
	return refs
}

// credentialAndStateKept fails unless gw01's credential and state are on disk.
func (f removeFixture) credentialAndStateKept(t *testing.T) {
	t.Helper()
	for _, p := range []string{f.home.store.Dir(gw01), filepath.Join(f.state, "desktop_pins.json")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s: %v, want it kept", p, err)
		}
	}
}

func removeGW01() error { return runIdentity([]string{"remove", gw01.String()}) }

// A root identity remove of a device drops its entry, has the serving run
// apply that, and only then deletes its state and credential.
func TestIdentityRemoveOfADeviceAppliesBeforeItDeletes(t *testing.T) {
	for _, foreground := range []bool{true, false} {
		t.Run("foreground="+strconv.FormatBool(foreground), func(t *testing.T) {
			m := &fakeManager{installed: true, mainPID: 1}
			f := newRemoveFixture(t, asRoot(t, m))
			asked := 0
			requestReload = func(context.Context) error {
				asked++
				if slices.Contains(f.entries(t), gw01) {
					t.Error("reload requested while the entry is still in the config")
				}
				f.credentialAndStateKept(t)
				if foreground {
					return nil
				}
				return launcher.ErrNoForegroundRun
			}
			// The service ends the device two status reads after its reload;
			// nothing is deleted while it still lists the device.
			polls := serviceDropsAfter(t, f, 2)
			if err := removeGW01(); err != nil {
				t.Fatal(err)
			}
			if want := []identity.Ref{gw02}; !slices.Equal(f.entries(t), want) {
				t.Fatalf("entries %v, want %v", f.entries(t), want)
			}
			requireGone(t, f.state)
			requireGone(t, f.home.store.Dir(gw01))
			wantReloads, wantPolls := 1, 3
			if foreground {
				wantReloads, wantPolls = 0, 0
			}
			if asked != 1 || m.reloads != wantReloads || *polls != wantPolls {
				t.Fatalf("asked the foreground run %d times, service reloads %d, status reads %d; want 1, %d, %d", asked, m.reloads, *polls, wantReloads, wantPolls)
			}
		})
	}
}

// serviceDropsAfter makes the device service's status list gw01 for the
// first n reads, each checking that its credential and state are still on
// disk, and not after; it returns the read count.
func serviceDropsAfter(t *testing.T, f removeFixture, n int) *int {
	t.Helper()
	reads := 0
	prev := readDocument
	t.Cleanup(func() { readDocument = prev })
	readDocument = func(context.Context) (*status.Document, error) {
		reads++
		doc := &status.Document{Version: status.Version, Devices: []status.Device{{Identity: gw02.Identity, State: status.StateRunning}}}
		if reads <= n {
			f.credentialAndStateKept(t)
			doc.Devices = append(doc.Devices, status.Device{Identity: gw01.Identity, State: status.StateRunning})
		}
		return doc, nil
	}
	return &reads
}

// When the device service still lists the device after the bound, or its
// status cannot be read, identity remove refuses and deletes nothing.
func TestIdentityRemoveRefusesWhileTheServiceStillServes(t *testing.T) {
	m := &fakeManager{installed: true, mainPID: 1}
	f := newRemoveFixture(t, asRoot(t, m))
	requestReload = func(context.Context) error { return launcher.ErrNoForegroundRun }
	prevWait := deviceDropWait
	deviceDropWait = 300 * time.Millisecond
	t.Cleanup(func() { deviceDropWait = prevWait })
	serviceDropsAfter(t, f, 1<<30)
	err := removeGW01()
	if !errors.Is(err, errcode.New(errcode.SettingsNotApplied)) {
		t.Fatalf("remove while the service serves = %v, want AG116", err)
	}
	f.credentialAndStateKept(t)
}

// A credential no config entry lists is removed with nothing applied.
func TestIdentityRemoveOfAnUnlistedDeviceAppliesNothing(t *testing.T) {
	m := &fakeManager{installed: true, mainPID: 1}
	f := newRemoveFixture(t, asRoot(t, m))
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw02}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	requestReload = func(context.Context) error {
		t.Error("applied a removal that changed no config")
		return nil
	}
	if err := removeGW01(); err != nil {
		t.Fatal(err)
	}
	requireGone(t, f.home.store.Dir(gw01))
	if m.reloads != 0 {
		t.Fatalf("service reloads %d, want 0", m.reloads)
	}
}

// A config write that fails changes nothing and applies nothing.
func TestIdentityRemoveWriteFailureKeepsEverything(t *testing.T) {
	f := newRemoveFixture(t, asRoot(t, &fakeManager{installed: true, mainPID: 1}))
	prev := writeLocalConfig
	t.Cleanup(func() { writeLocalConfig = prev })
	writeLocalConfig = func(config.LocalConfigFile, *config.LocalConfig, identity.Ref) error {
		return errors.New("disk full")
	}
	requestReload = func(context.Context) error {
		t.Error("applied a removal whose config write failed")
		return nil
	}
	if err := removeGW01(); err == nil {
		t.Fatal("identity remove succeeded although the config write failed")
	}
	if !slices.Contains(f.entries(t), gw01) {
		t.Fatal("the entry is gone after a failed write")
	}
	f.credentialAndStateKept(t)
}

// A removal that fails after the config write leaves the entry gone and the
// credential in place, and names the command that finishes it.
func TestIdentityRemoveFailureAfterTheWriteNamesTheRemedy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory modes do not stop removals on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root deletes from a read-only directory")
	}
	f := newRemoveFixture(t, asRoot(t, &fakeManager{installed: true, mainPID: 1}))
	parent := filepath.Dir(f.state)
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	serviceDropsAfter(t, f, 0)
	err := removeGW01()
	if err == nil || !strings.Contains(err.Error(), "identity remove "+gw01.String()) || errors.Is(err, errcode.New(errcode.SettingsNotApplied)) {
		t.Fatalf("identity remove = %v, want the remedy naming identity remove %s", err, gw01)
	}
	if slices.Contains(f.entries(t), gw01) {
		t.Fatal("the entry is still in the config")
	}
	if _, err := os.Stat(f.home.store.Dir(gw01)); err != nil {
		t.Fatalf("credential: %v, want it kept", err)
	}
}

// userRemoveFixture is removeFixture for an unprivileged invoker under a
// temporary LOCALPORT_HOME, whose run.lock refusals find no device service.
func userRemoveFixture(t *testing.T) removeFixture {
	t.Helper()
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	prev := newServiceManager
	t.Cleanup(func() { newServiceManager = prev })
	newServiceManager = func() (service.Manager, error) { return &fakeManager{}, nil }
	prevReload := requestReload
	t.Cleanup(func() { requestReload = prevReload })
	requestReload = func(context.Context) error {
		t.Error("an unprivileged identity remove asked a run to reload")
		return nil
	}
	file, err := config.UserLocalConfig()
	if err != nil {
		t.Fatal(err)
	}
	return newRemoveFixture(t, file)
}

// holdUserRunLock holds file's run.lock, as a running unprivileged run does.
func holdUserRunLock(t *testing.T, file config.LocalConfigFile) {
	t.Helper()
	_, release, err := config.LockRunFile(context.Background(), file, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
}

// An unprivileged identity remove of a device in the user config removes its
// entry, state and credential with nothing to apply.
func TestIdentityRemoveOfAUserDevice(t *testing.T) {
	f := userRemoveFixture(t)
	if err := removeGW01(); err != nil {
		t.Fatal(err)
	}
	if want := []identity.Ref{gw02}; !slices.Equal(f.entries(t), want) {
		t.Fatalf("entries %v, want %v", f.entries(t), want)
	}
	requireGone(t, f.state)
	requireGone(t, f.home.store.Dir(gw01))
}

// While a run serves the user config, identity remove changes nothing and
// names the run.
func TestIdentityRemoveRefusesWhileAUserRunServes(t *testing.T) {
	f := userRemoveFixture(t)
	holdUserRunLock(t, f.file)
	err := removeGW01()
	if !errors.Is(err, config.ErrRunLocked) || !strings.Contains(err.Error(), "pid "+strconv.Itoa(os.Getpid())) {
		t.Fatalf("identity remove = %v, want ErrRunLocked naming pid %d", err, os.Getpid())
	}
	if !slices.Contains(f.entries(t), gw01) {
		t.Fatal("the entry was removed while a run served the config")
	}
	f.credentialAndStateKept(t)
}

// One process serves a user config: an unprivileged run and an unprivileged
// up beside a running one are refused, up before it spends its join token.
func TestSecondUserServerIsRefused(t *testing.T) {
	f := userRemoveFixture(t)
	// Paused devices: a run that got past the lock would start none and
	// reach no network.
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01, Paused: true}, {Identity: gw02, Paused: true}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	holdUserRunLock(t, f.file)
	if err := runEnrolledDevices(context.Background(), "test", currentInvoker(false), false, true, false, func() {}); !errors.Is(err, config.ErrRunLocked) {
		t.Fatalf("second run = %v, want ErrRunLocked", err)
	}
	enrols := fakeEnrol(t, deviceRef("factory.gw-03"))
	if err := runUp("test", slices.Clone(upArgs)); !errors.Is(err, config.ErrRunLocked) {
		t.Fatalf("up beside a run = %v, want ErrRunLocked", err)
	}
	if *enrols != 0 {
		t.Fatalf("up spent its join token %d times beside a run", *enrols)
	}
	if _, err := os.Stat(f.file.RunLockPath()); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("run.lock is missing")
	}
}
