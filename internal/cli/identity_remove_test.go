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
	writeCredential(t, home.store, gw01, "eu", 0x2a, "meta.json", "")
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

// marked fails unless gw01's entry is in the config, marked removing.
func (f removeFixture) marked(t *testing.T) {
	t.Helper()
	local, err := config.LoadLocal(f.file)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(local.Devices, func(d config.LocalDevice) bool { return d.Identity == gw01 })
	if i < 0 || !local.Devices[i].Removing {
		t.Fatalf("entries %+v, want gw01 marked removing", local.Devices)
	}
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

// A root identity remove of a device a run serves (the service or a
// foreground run, holding run.lock) marks its entry removing and has the run
// apply it. Once the run's status stops listing the device (its state
// directory deleted), it deletes the credential and drops the entry.
func TestIdentityRemoveOfADeviceAppliesBeforeItDeletes(t *testing.T) {
	for _, foreground := range []bool{true, false} {
		t.Run("foreground="+strconv.FormatBool(foreground), func(t *testing.T) {
			m := &fakeManager{installed: true, mainPID: 1}
			f := newRemoveFixture(t, asRoot(t, m))
			holdServingRunLock(t, f.file)
			asked := 0
			requestReload = func(context.Context) error {
				asked++
				f.marked(t)
				f.credentialAndStateKept(t)
				if foreground {
					return nil
				}
				return launcher.ErrNoForegroundRun
			}
			// The run ends the device two status reads after its reload;
			// nothing is deleted while it still lists the device.
			polls := runDropsAfter(t, f, 2)
			if err := removeGW01(); err != nil {
				t.Fatal(err)
			}
			if want := []identity.Ref{gw02}; !slices.Equal(f.entries(t), want) {
				t.Fatalf("entries %v, want %v", f.entries(t), want)
			}
			requireGone(t, f.state)
			requireGone(t, f.home.store.Dir(gw01))
			// With run.lock held and no foreground endpoint, applyConfig asks
			// again (askStartingRun) until it decides the holder is the service.
			wantReloads, askedOK := 1, asked >= 1
			if foreground {
				wantReloads, askedOK = 0, asked == 1
			}
			if !askedOK || m.reloads != wantReloads || *polls != 3 {
				t.Fatalf("asked the foreground run %d times, service reloads %d, status reads %d; want %d reloads, 3 reads", asked, m.reloads, *polls, wantReloads)
			}
		})
	}
}

// runDropsAfter makes the serving run's status list gw01, removing, for the
// first n reads, each checking that its credential and state are still on
// disk; then the run deletes gw01's state directory, as its reload does, and
// the status does not list it. It returns the read count.
func runDropsAfter(t *testing.T, f removeFixture, n int) *int {
	t.Helper()
	reads := 0
	prev := readDocument
	t.Cleanup(func() { readDocument = prev })
	readDocument = func(context.Context) (*status.Document, error) {
		reads++
		doc := &status.Document{Version: status.Version, Devices: []status.Device{{Identity: gw02.Identity, State: status.StateRunning}}}
		switch {
		case reads <= n:
			f.credentialAndStateKept(t)
			doc.Devices = append(doc.Devices, status.Device{Identity: gw01.Identity, State: status.StateRemoving})
		case reads == n+1:
			if err := f.home.state.Remove(gw01); err != nil {
				t.Error(err)
			}
		}
		return doc, nil
	}
	return &reads
}

// While the serving run still lists the device after the bound, identity
// remove refuses DeviceRemovalPending, deletes nothing and keeps the entry
// marked, on the first attempt and on a retry; a retry after the run dropped
// the device finishes. An unreadable status refuses SettingsNotApplied. Both
// for the device service and a foreground run.
func TestIdentityRemoveRefusesWhileTheRunStillServes(t *testing.T) {
	for _, foreground := range []bool{false, true} {
		t.Run("foreground="+strconv.FormatBool(foreground), func(t *testing.T) {
			m := &fakeManager{installed: true, mainPID: 1}
			f := newRemoveFixture(t, asRoot(t, m))
			holdServingRunLock(t, f.file)
			requestReload = func(context.Context) error {
				if foreground {
					return nil
				}
				return launcher.ErrNoForegroundRun
			}
			prevWait := deviceDropWait
			deviceDropWait = 300 * time.Millisecond
			t.Cleanup(func() { deviceDropWait = prevWait })
			runDropsAfter(t, f, 1<<30)
			if foreground {
				requestStatus = func(context.Context) error { return nil }
			}
			// What the user is told to type: restart what serves the
			// devices, then the same command again.
			restart, remove := "sudo systemctl restart localport-device.service", "sudo localport identity remove "
			if runtime.GOOS == "windows" {
				restart, remove = "systemctl restart localport-device.service (from an elevated prompt)", "localport identity remove "
			}
			if foreground {
				restart = "Stop the localport run that serves your devices"
			}
			for _, attempt := range []string{"first", "retry"} {
				err := removeGW01()
				if !errors.Is(err, errcode.New(errcode.DeviceRemovalPending)) {
					t.Fatalf("%s remove while the run serves = %v, want AG196", attempt, err)
				}
				text, _ := errcode.Render(err)
				for _, want := range []string{"still has an open session", restart, "2. Run this command again:", remove + gw01.String()} {
					if !strings.Contains(text, want) {
						t.Errorf("%s remove says:\n%s\nwant it to contain %q", attempt, text, want)
					}
				}
				f.credentialAndStateKept(t)
				f.marked(t)
			}
			readDocument = func(context.Context) (*status.Document, error) { return nil, launcher.ErrUnavailable }
			if err := removeGW01(); !errors.Is(err, errcode.New(errcode.SettingsNotApplied)) {
				t.Fatalf("remove with no readable status = %v, want AG116", err)
			}
			f.credentialAndStateKept(t)
			runDropsAfter(t, f, 1)
			if err := removeGW01(); err != nil {
				t.Fatalf("retry after the run dropped the device: %v", err)
			}
			requireGone(t, f.state)
			requireGone(t, f.home.store.Dir(gw01))
			if want := []identity.Ref{gw02}; !slices.Equal(f.entries(t), want) {
				t.Fatalf("entries %v, want %v", f.entries(t), want)
			}
		})
	}
}

// With no published status (no launcher, or a launcher without a publisher),
// identity remove decides by run.lock: once the run ends during the wait it
// deletes the device's state under the lock and finishes. With no launcher a
// foreground run holding the lock (another main process, no service
// installed or no service manager) refuses at once, unless it dies during
// that check; with a launcher it waits to the bound, as for a holder it
// cannot place (the service, the service with no main process while it
// starts or stops, a failed check). Any other status error refuses at once.
func TestIdentityRemoveWithoutARunStatus(t *testing.T) {
	const bound = 1500 * time.Millisecond
	setup := func(t *testing.T, m *fakeManager, noStatus error) removeFixture {
		f := newRemoveFixture(t, asRoot(t, m))
		requestReload = func(context.Context) error { return launcher.ErrNoForegroundRun }
		prevWait := deviceDropWait
		deviceDropWait = bound
		t.Cleanup(func() { deviceDropWait = prevWait })
		prevRead := readDocument
		t.Cleanup(func() { readDocument = prevRead })
		readDocument = func(context.Context) (*status.Document, error) { return nil, noStatus }
		return f
	}
	holdLock := func(t *testing.T, f removeFixture) func() error {
		t.Helper()
		_, release, err := config.LockRunFile(context.Background(), f.file, 0)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	// finished needs no time check: a wait that reached the bound is an error.
	finished := func(t *testing.T, f removeFixture, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("remove after the run ended = %v, want it finished", err)
		}
		requireGone(t, f.state)
		requireGone(t, f.home.store.Dir(gw01))
	}
	refused := func(t *testing.T, f removeFixture, err error, took time.Duration, reads int, waits bool) {
		t.Helper()
		if waits && took < bound {
			t.Fatalf("remove gave up after %v, want it to wait the %v bound", took, bound)
		}
		if !waits && reads != 1 {
			t.Fatalf("remove read the status %d times, want it to refuse after the first read", reads)
		}
		if !errors.Is(err, errcode.New(errcode.SettingsNotApplied)) {
			t.Fatalf("remove = %v, want AG116", err)
		}
		f.credentialAndStateKept(t)
		f.marked(t)
	}
	// inWait installs manager as newServiceManager at the wait's first status
	// read, so the steps before the wait use the fixture's manager.
	inWait := func(noStatus error, manager func() (service.Manager, error)) {
		readDocument = func(context.Context) (*status.Document, error) {
			newServiceManager = manager
			return nil, noStatus
		}
	}
	// timed returns the removal's duration, status read count and error.
	timed := func() (time.Duration, int, error) {
		reads := 0
		read := readDocument
		readDocument = func(ctx context.Context) (*status.Document, error) {
			reads++
			return read(ctx)
		}
		start := time.Now()
		err := removeGW01()
		return time.Since(start), reads, err
	}
	installedService := func(mainPID int) *fakeManager { return &fakeManager{installed: true, mainPID: mainPID} }

	for _, noStatus := range []error{launcher.ErrUnavailable, status.ErrNoDocument} {
		t.Run(noStatus.Error(), func(t *testing.T) {
			t.Run("run ends during the wait", func(t *testing.T) {
				f := setup(t, installedService(os.Getpid()), noStatus)
				release := holdLock(t, f)
				reads := 0
				readDocument = func(context.Context) (*status.Document, error) {
					if reads++; reads == 2 {
						if err := release(); err != nil {
							t.Error(err)
						}
					}
					return nil, noStatus
				}
				_, _, err := timed()
				finished(t, f, err)
			})
			// A launcher without a publisher may yet get one from a
			// foreground run, so only no launcher refuses it at once.
			foregroundWaits := !errors.Is(noStatus, launcher.ErrUnavailable)
			t.Run("foreground run holds the lock", func(t *testing.T) {
				f := setup(t, installedService(1), noStatus)
				holdServingRunLock(t, f.file)
				took, reads, err := timed()
				refused(t, f, err, took, reads, foregroundWaits)
			})
			t.Run("no device service installed", func(t *testing.T) {
				f := setup(t, &fakeManager{}, noStatus)
				holdServingRunLock(t, f.file)
				took, reads, err := timed()
				refused(t, f, err, took, reads, foregroundWaits)
			})
			t.Run("no service manager", func(t *testing.T) {
				f := setup(t, installedService(1), noStatus)
				holdServingRunLock(t, f.file)
				inWait(noStatus, func() (service.Manager, error) { return nil, service.ErrUnsupported })
				took, reads, err := timed()
				refused(t, f, err, took, reads, foregroundWaits)
			})
			t.Run("foreground run dies during the check", func(t *testing.T) {
				if foregroundWaits {
					t.Skip("the holder check runs only with no launcher")
				}
				f := setup(t, installedService(1), noStatus)
				release := holdLock(t, f)
				m := installedService(1)
				inWait(noStatus, func() (service.Manager, error) {
					if err := release(); err != nil {
						t.Error(err)
					}
					// A holder that dies leaves its PID in run.lock.
					if err := os.WriteFile(f.file.RunLockPath(), []byte("\n424242\n"), 0o600); err != nil {
						t.Error(err)
					}
					return m, nil
				})
				_, _, err := timed()
				finished(t, f, err)
			})
			t.Run("device service holds the lock", func(t *testing.T) {
				f := setup(t, installedService(os.Getpid()), noStatus)
				holdServingRunLock(t, f.file)
				took, reads, err := timed()
				refused(t, f, err, took, reads, true)
			})
			t.Run("device service starting or stopping", func(t *testing.T) {
				f := setup(t, installedService(0), noStatus)
				holdServingRunLock(t, f.file)
				took, reads, err := timed()
				refused(t, f, err, took, reads, true)
			})
			t.Run("holder check fails", func(t *testing.T) {
				f := setup(t, installedService(1), noStatus)
				holdServingRunLock(t, f.file)
				inWait(noStatus, func() (service.Manager, error) {
					return nil, errcode.New(errcode.AccountNotChanged).With(nil, "service manager unreachable")
				})
				took, reads, err := timed()
				refused(t, f, err, took, reads, true)
			})
		})
	}
	t.Run("other status error", func(t *testing.T) {
		f := setup(t, installedService(os.Getpid()), launcher.ErrStatusFrame)
		holdServingRunLock(t, f.file)
		took, reads, err := timed()
		refused(t, f, err, took, reads, false)
	})
}

// A credential no config entry lists, removed while a run serves the config:
// when up enrols the same device again during the wait (it writes the entry
// and a new credential under the config lock), the removal keeps the new
// credential and refuses DeviceEnrolledAgain.
func TestIdentityRemoveKeepsACredentialEnrolledAgain(t *testing.T) {
	m := &fakeManager{installed: true, mainPID: 1}
	f := newRemoveFixture(t, asRoot(t, m))
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw02}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	holdServingRunLock(t, f.file)
	requestReload = func(context.Context) error { return nil }
	prev := readDocument
	t.Cleanup(func() { readDocument = prev })
	readDocument = func(context.Context) (*status.Document, error) {
		// up enrols gw01 again: its entry is back, unmarked.
		if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01}, {Identity: gw02}}}, identity.Ref{}); err != nil {
			t.Error(err)
		}
		return &status.Document{Version: status.Version}, nil
	}
	err := removeGW01()
	if !errors.Is(err, errcode.New(errcode.DeviceEnrolledAgain)) {
		t.Fatalf("remove during a new enrolment = %v, want AG197", err)
	}
	if _, err := os.Stat(f.home.store.Dir(gw01)); err != nil {
		t.Fatalf("the new credential: %v, want it kept", err)
	}
}

// When up enrols the device again while identity remove waits, the run keeps
// listing it: the wait ends with DeviceEnrolledAgain at the first poll that
// sees it, not a stuck session at the bound, and deletes nothing.
func TestIdentityRemoveWaitEndsOnANewEnrolment(t *testing.T) {
	f := newRemoveFixture(t, asRoot(t, &fakeManager{installed: true, mainPID: 1}))
	holdServingRunLock(t, f.file)
	requestReload = func(context.Context) error { return nil }
	prevWait := deviceDropWait
	deviceDropWait = 5 * time.Second
	t.Cleanup(func() { deviceDropWait = prevWait })
	prev := readDocument
	t.Cleanup(func() { readDocument = prev })
	polls := 0
	t.Cleanup(func() {
		if polls != 1 {
			t.Errorf("status read %d times, want the wait to end at the first poll", polls)
		}
	})
	readDocument = func(context.Context) (*status.Document, error) {
		polls++
		if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01}, {Identity: gw02}}}, identity.Ref{}); err != nil {
			t.Error(err)
		}
		return &status.Document{Version: status.Version, Devices: []status.Device{{Identity: gw01.Identity, State: status.StateRunning}}}, nil
	}
	if err := removeGW01(); !errors.Is(err, errcode.New(errcode.DeviceEnrolledAgain)) {
		t.Fatalf("remove overtaken by a new enrolment = %v, want AG197", err)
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
	prev := writeLocal
	t.Cleanup(func() { writeLocal = prev })
	writeLocal = func(config.LocalConfigFile, *config.LocalConfig, identity.Ref) error {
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

// A removal that fails after the config write leaves the entry marked
// removing and the credential in place, and names the command that finishes
// it; that command, run again once the cause is gone, finishes from the mark.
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
	err := removeGW01()
	if err == nil || !strings.Contains(errcode.Verbose(err), "identity remove "+gw01.String()) || errors.Is(err, errcode.New(errcode.SettingsNotApplied)) {
		t.Fatalf("identity remove = %v, want the remedy naming identity remove %s", err, gw01)
	}
	f.marked(t)
	if _, err := os.Stat(f.home.store.Dir(gw01)); err != nil {
		t.Fatalf("credential: %v, want it kept", err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeGW01(); err != nil {
		t.Fatalf("identity remove resumed from the mark: %v", err)
	}
	requireGone(t, f.state)
	requireGone(t, f.home.store.Dir(gw01))
	if want := []identity.Ref{gw02}; !slices.Equal(f.entries(t), want) {
		t.Fatalf("entries %v, want %v", f.entries(t), want)
	}
}

// up <device>, down and set refuse a device marked removing, naming identity
// remove; down --all pauses every other device.
func TestCommandsRefuseADeviceBeingRemoved(t *testing.T) {
	f := newRemoveFixture(t, asRoot(t, &fakeManager{installed: true, mainPID: 1}))
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01, Removing: true}, {Identity: gw02}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	requestReload = func(context.Context) error { return nil }
	for name, run := range map[string]func() error{
		"up <device>": func() error { return runUp("test", []string{gw01.String()}) },
		"down":        func() error { return runDown([]string{gw01.String()}) },
		"set":         func() error { return runSet([]string{gw01.String(), "--logins", "ops"}) },
	} {
		err := run()
		if !errors.Is(err, errcode.New(errcode.DeviceRemovalPending)) || !strings.Contains(errcode.Verbose(err), "identity remove "+gw01.String()) {
			t.Errorf("%s = %v, want AG196 naming identity remove", name, err)
		}
	}
	f.marked(t)
	if err := runDown([]string{"--all"}); err != nil {
		t.Fatalf("down --all: %v", err)
	}
	local, err := config.LoadLocal(f.file)
	if err != nil {
		t.Fatal(err)
	}
	if local.Devices[0].Paused || !local.Devices[1].Paused {
		t.Fatalf("entries after down --all %+v, want only gw02 paused", local.Devices)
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

// holdServingRunLock holds file's run.lock, as a run serving its devices does.
func holdServingRunLock(t *testing.T, file config.LocalConfigFile) {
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

// Removing the only device of a user config deletes the config, since a user
// config lists at least one device; nothing of the device is left.
func TestIdentityRemoveOfTheLastUserDevice(t *testing.T) {
	f := userRemoveFixture(t)
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	if err := removeGW01(); err != nil {
		t.Fatal(err)
	}
	requireGone(t, f.file.Path)
	requireGone(t, f.state)
	requireGone(t, f.home.store.Dir(gw01))
}

// While a run serves the user config, identity remove changes nothing and
// names the run.
func TestIdentityRemoveRefusesWhileAUserRunServes(t *testing.T) {
	f := userRemoveFixture(t)
	holdServingRunLock(t, f.file)
	err := removeGW01()
	if !errors.Is(err, config.ErrRunLocked) || !strings.Contains(errcode.Verbose(err), "pid "+strconv.Itoa(os.Getpid())) {
		t.Fatalf("identity remove = %v, want ErrRunLocked naming pid %d", err, os.Getpid())
	}
	if !slices.Contains(f.entries(t), gw01) {
		t.Fatal("the entry was removed while a run served the config")
	}
	f.credentialAndStateKept(t)
}

// An unprivileged command on a device of the user config being removed tells
// the user, without sudo, how to finish the removal or keep the device.
func TestUserCommandOnADeviceBeingRemovedNamesNoSudo(t *testing.T) {
	f := userRemoveFixture(t)
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01, Removing: true}, {Identity: gw02}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	err := runSet([]string{gw01.String(), "--allow-ports", "22"})
	if !errors.Is(err, errcode.New(errcode.DeviceRemovalPending)) {
		t.Fatalf("set during a removal = %v, want AG196", err)
	}
	text, _ := errcode.Render(err)
	if strings.Contains(text, "sudo") || !strings.Contains(text, "\n         localport identity remove "+gw01.String()) ||
		!strings.Contains(text, "\n         localport up <join-token>") {
		t.Fatalf("set says:\n%s\nwant the unprivileged identity remove and up commands", text)
	}
}

// An up <join-token> that enrols a device being removed wins: the entry is
// replaced by a fresh one without the mark (the old settings go with the
// old enrolment), and the removal in progress then stops with
// DeviceEnrolledAgain, keeping the new credential and the entry.
func TestUpEnrolsADeviceBeingRemovedAgain(t *testing.T) {
	f := newRemoveFixture(t, asRoot(t, &fakeManager{installed: true, mainPID: 1}))
	if err := config.WriteLocal(f.file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: gw01, Removing: true, Host: "10.0.0.9"}, {Identity: gw02}}}, identity.Ref{}); err != nil {
		t.Fatal(err)
	}
	requestReload = func(context.Context) error { return nil }
	enrols := fakeEnrol(t, gw01)
	if err := runUp("test", slices.Clone(upArgs)); err != nil {
		t.Fatalf("up <token> during a removal: %v", err)
	}
	if *enrols != 1 {
		t.Fatalf("up spent its join token %d times, want 1", *enrols)
	}
	local, err := config.LoadLocal(f.file)
	if err != nil {
		t.Fatal(err)
	}
	if d := local.Devices[0]; d.Identity != gw01 || d.Removing || d.Host != "" {
		t.Fatalf("entry after the new enrolment %+v, want gw01 fresh and unmarked", d)
	}
	_, err = finishRemoval(context.Background(), f.home, f.file, gw01)
	if !errors.Is(err, errcode.New(errcode.DeviceEnrolledAgain)) {
		t.Fatalf("the removal after the new enrolment = %v, want AG197", err)
	}
	if _, err := os.Stat(f.home.store.Dir(gw01)); err != nil {
		t.Fatalf("the new credential: %v, want it kept", err)
	}
	if !slices.Contains(f.entries(t), gw01) {
		t.Fatal("the new entry was dropped")
	}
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
	holdServingRunLock(t, f.file)
	if err := runEnrolledDevices(context.Background(), "test", currentInvoker(false), false, true, false, func() {}); !errors.Is(err, config.ErrRunLocked) {
		t.Fatalf("second run = %v, want ErrRunLocked", err)
	}
	enrols := fakeEnrol(t, deviceRef("factory.gw-03"))
	if err := runUp("test", slices.Clone(userUpArgs)); !errors.Is(err, config.ErrRunLocked) {
		t.Fatalf("up beside a run = %v, want ErrRunLocked", err)
	}
	if *enrols != 0 {
		t.Fatalf("up spent its join token %d times beside a run", *enrols)
	}
	if _, err := os.Stat(f.file.RunLockPath()); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("run.lock is missing")
	}
}
