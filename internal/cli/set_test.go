package cli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/agent"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/session"
	"github.com/localport/agent/internal/status"
)

// set as root reloads the running device service; it never restarts it, and
// leaves a stopped one to apply the settings when it starts.
func TestSetReloadsTheDeviceService(t *testing.T) {
	stopped := &fakeManager{installed: true}
	file := asRoot(t, stopped)
	writeDevices(t, file)
	if err := runSet([]string{"factory.gw-01", "--allow-ports", "80"}); err != nil || stopped.reloads != 0 || stopped.restarts != 0 {
		t.Fatalf("set with the service stopped = %v, reloads %d, restarts %d; want nil and none", err, stopped.reloads, stopped.restarts)
	}
	m := &fakeManager{installed: true, mainPID: 1}
	writeDevices(t, asRoot(t, m))
	if err := runSet([]string{"factory.gw-01", "--allow-ports", "81"}); err != nil {
		t.Fatalf("set = %v", err)
	}
	if m.reloads != 1 {
		t.Fatalf("reloads = %d, want 1", m.reloads)
	}
}

// A reload stops the tunnels of a changed and of a removed device and leaves
// the unchanged device's tunnel running. The changed device has no stored
// credential here, so its rebuild is skipped.
func TestReloadAppliesOnlyChangedDevices(t *testing.T) {
	unchanged, changed, removed := deviceRef("factory.keep"), deviceRef("factory.edit"), deviceRef("factory.gone")
	spec := func(ref identity.Ref) config.DeviceSpec {
		return config.DeviceSpec{Name: ref.Identity, Identity: ref.Identity, Edge: "127.0.0.1:1", Host: "127.0.0.1"}
	}
	a := agent.New(&config.Config{Devices: []config.DeviceSpec{spec(unchanged), spec(changed), spec(removed)}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := make(chan error, 1)
	go func() { ran <- a.Run(ctx, nil) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(a.Tunnels()) < 3 {
		if time.Now().After(deadline) {
			t.Fatal("the devices did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	keep := deviceTunnel(a.Tunnels(), unchanged.Identity)

	store := &identity.Store{Root: t.TempDir()}
	var events []string
	r := &deviceRunner{parent: ctx, home: custodyHome(t, testHome(t, store)), logEvent: func(s string) { events = append(events, s) }, probed: true, noMux: true, served: map[identity.Ref]*servedDevice{}}
	for _, ref := range []identity.Ref{unchanged, changed, removed} {
		r.served[ref] = &servedDevice{local: config.LocalDevice{Identity: ref}}
	}
	edited := config.LocalDevice{Identity: changed}
	edited.Host = "10.0.0.2"
	r.reload(ctx, a, []config.LocalDevice{{Identity: unchanged}, edited})

	got := a.Tunnels()
	if len(got) != 1 || got[0] != keep {
		t.Fatalf("tunnels after reload = %d, want only the unchanged device's", len(got))
	}
	if _, ok := r.served[unchanged]; !ok || len(r.served) != 1 {
		t.Fatalf("served after reload = %v, want only the unchanged device", r.served)
	}
	if !r.isConfigured(changed.Identity) || r.isConfigured(removed.Identity) {
		t.Fatal("the uploader's device list was not replaced")
	}
	// The edited device has no credential in this store, so it is not
	// started, as a paused one is not: the event counts only started ones.
	if last := events[len(events)-1]; !strings.HasSuffix(last, ", started 0") {
		t.Fatalf("reload event %q, want started 0: no device could start", last)
	}
	cancel()
	<-ran
}

// A reload probes the launcher again for the devices it starts; with noMux
// nothing is probed.
func TestReloadProbesTheLauncherAgain(t *testing.T) {
	for _, noMux := range []bool{false, true} {
		store := &identity.Store{Root: t.TempDir()}
		r := &deviceRunner{logEvent: func(string) {}, probed: true, noMux: noMux, served: map[identity.Ref]*servedDevice{},
			home: custodyHome(t, testHome(t, store))}
		r.reload(context.Background(), nil, nil)
		if r.probed != noMux {
			t.Errorf("noMux %v: probed = %v after reload, want %v", noMux, r.probed, noMux)
		}
	}
}

// desktopPinTargets are the targets the reset tests pin, by kind.
var desktopPinTargets = map[string]string{"rdp": "127.0.0.1:3389", "vnc": "127.0.0.1:5900"}

// claimedPins claims ref's state directory in state for testEnrolment, as the
// run serving the device does, and returns its pin store.
func claimedPins(state *identity.AgentState, ref identity.Ref) (*identity.DesktopPins, error) {
	if _, err := state.ClaimIdentityDir(context.Background(), ref, testEnrolment, session.SessionsLockFile); err != nil {
		return nil, err
	}
	return state.DesktopPins(ref)
}

// The set-pins child forgets the named kind's key in the system store and
// keeps the other kind's; a bad ref or kind is refused.
func TestSetPinsChildResetsThePin(t *testing.T) {
	file := asRoot(t, &fakeManager{installed: true})
	writeDevices(t, file)
	ref := deviceRef("factory.gw-01")
	pins, err := claimedPins(systemTestState(t, file), ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"rdp", "vnc"} {
		if _, err := pins.Pin(context.Background(), kind, desktopPinTargets[kind], [32]byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := runSetPinsChild([]string{ref.String(), "rdp"}); err != nil {
		t.Fatalf("set-pins = %v", err)
	}
	_, rdp, err := pins.Lookup("rdp", desktopPinTargets["rdp"])
	if err != nil {
		t.Fatal(err)
	}
	_, vnc, err := pins.Lookup("vnc", desktopPinTargets["vnc"])
	if err != nil {
		t.Fatal(err)
	}
	if rdp || !vnc {
		t.Fatalf("after set-pins rdp held %v, vnc held %v; want only rdp forgotten", rdp, vnc)
	}
	for _, args := range [][]string{{ref.String()}, {"factory.gw-01", "rdp"}, {ref.String(), "ssh"}} {
		if err := runSetPinsChild(args); !errors.Is(err, errcode.New(errcode.AgentChildOnly)) {
			t.Errorf("set-pins %q = %v, want AgentChildOnly", args, err)
		}
	}
}

// Root on the system layout never opens the store: a pin reset runs in the
// set-pins agent child. A reset after a setting takes the same resetPins
// path; writing the system config here would need the agent group.
func TestSetRootResetsPinsInTheAgentChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the agent child runs under Unix root only (agentChildRoot)")
	}
	file := asRoot(t, &fakeManager{installed: true})
	writeDevices(t, file)
	file.System = true
	t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
	restoreRoot, restoreRun := agentChildRoot, runPinsChild
	t.Cleanup(func() { agentChildRoot, runPinsChild = restoreRoot, restoreRun })
	systemLocalConfig = func() (config.LocalConfigFile, error) { return file, nil }
	agentChildRoot = func() bool { return true }
	var calls [][]string
	runPinsChild = func(args []string, _ io.Reader, _ io.Writer) error {
		calls = append(calls, args)
		return nil
	}
	ref := deviceRef("factory.gw-01").String()
	for _, args := range [][]string{
		{"factory.gw-01", "--rdp-reset-pin", "--vnc-reset-pin"},
		{"factory.gw-01", "--vnc-reset-pin"},
	} {
		if err := runSet(args); err != nil {
			t.Fatalf("set %q = %v", args, err)
		}
	}
	want := [][]string{{"set-pins", ref, "rdp", "vnc"}, {"set-pins", ref, "vnc"}}
	if !slices.EqualFunc(calls, want, slices.Equal) {
		t.Fatalf("children = %q, want %q", calls, want)
	}
}

// --rdp-reset-pin and --vnc-reset-pin alone forget the device's key of their
// kind, and only that kind's, without writing the config or reloading; with
// another flag they do both; a second reset finds none.
func TestSetResetsTheDesktopKeyPin(t *testing.T) {
	for kind, other := range map[string]string{"rdp": "vnc", "vnc": "rdp"} {
		t.Run(kind, func(t *testing.T) {
			flag := "--" + kind + "-reset-pin"
			m := &fakeManager{installed: true, mainPID: 1}
			file := asRoot(t, m)
			writeDevices(t, file)
			ref := deviceRef("factory.gw-01")
			pins, err := claimedPins(systemTestState(t, file), ref)
			if err != nil {
				t.Fatal(err)
			}
			pin := func(kind string) {
				t.Helper()
				if _, err := pins.Pin(context.Background(), kind, desktopPinTargets[kind], [32]byte{1}); err != nil {
					t.Fatal(err)
				}
			}
			held := func(kind string) bool {
				t.Helper()
				_, ok, err := pins.Lookup(kind, desktopPinTargets[kind])
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			pin(kind)
			pin(other)
			before, err := os.ReadFile(file.Path)
			if err != nil {
				t.Fatal(err)
			}
			if err := runSet([]string{"factory.gw-01", flag}); err != nil {
				t.Fatalf("set %s = %v", flag, err)
			}
			if held(kind) || !held(other) {
				t.Fatalf("after the reset %s held %v, %s held %v; want only %s forgotten", kind, held(kind), other, held(other), kind)
			}
			if after, _ := os.ReadFile(file.Path); string(after) != string(before) || m.reloads != 0 {
				t.Fatalf("a reset alone wrote the config (%v) or reloaded (%d)", string(after) != string(before), m.reloads)
			}
			if err := runSet([]string{"factory.gw-01", flag}); err != nil {
				t.Fatalf("second reset = %v", err)
			}
			pin(kind)
			if err := runSet([]string{"factory.gw-01", "--allow-ports", "80", flag}); err != nil {
				t.Fatalf("set with a setting and the reset = %v", err)
			}
			if held(kind) || m.reloads != 1 {
				t.Fatalf("pin held %v, reloads %d; want reset and one reload", held(kind), m.reloads)
			}
			pin(kind)
			if err := runSet([]string{"factory.gw-01", "--rdp-reset-pin", "--vnc-reset-pin"}); err != nil {
				t.Fatalf("both resets = %v", err)
			}
			if held("rdp") || held("vnc") || m.reloads != 1 {
				t.Fatalf("both resets: rdp held %v, vnc held %v, reloads %d", held("rdp"), held("vnc"), m.reloads)
			}
			if runtime.GOOS == "windows" {
				return
			}
			// A reset that fails still leaves the saved setting applied.
			dir := systemTestState(t, file).IdentityDir(ref)
			if err := os.Chmod(dir, 0o770); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			err = runSet([]string{"factory.gw-01", "--allow-ports", "81", flag})
			if !errors.Is(err, identity.ErrDesktopPinsUnreadable) || m.reloads != 2 {
				t.Fatalf("set with a failing reset = %v, reloads %d; want the pin error and a second reload", err, m.reloads)
			}
		})
	}
}

// A reload ends the sessions of every changed device at once under one
// reloadSessionWait bound, so a reload of many devices waits one bound at
// most: each fake end returns only once every device's end has started.
func TestReloadEndsSessionsConcurrently(t *testing.T) {
	refs := []identity.Ref{deviceRef("factory.a"), deviceRef("factory.b"), deviceRef("factory.c")}
	prev := endSessionsForReload
	t.Cleanup(func() { endSessionsForReload = prev })
	var started atomic.Int32
	all := make(chan struct{})
	var timedOut atomic.Int32
	endSessionsForReload = func(_ *session.Server, ctx context.Context) error {
		if started.Add(1) == int32(len(refs)) {
			close(all)
		}
		select {
		case <-all:
			return nil
		case <-ctx.Done():
			timedOut.Add(1)
			return ctx.Err()
		}
	}
	store := &identity.Store{Root: t.TempDir()}
	r := &deviceRunner{home: custodyHome(t, testHome(t, store)), logEvent: func(string) {}, probed: true, noMux: true,
		served: map[identity.Ref]*servedDevice{}}
	for _, ref := range refs {
		r.served[ref] = &servedDevice{local: config.LocalDevice{Identity: ref}, sessions: &session.Server{}}
	}
	r.reload(context.Background(), agent.New(&config.Config{}), nil)
	if timedOut.Load() != 0 || started.Load() != int32(len(refs)) {
		t.Fatalf("%d of %d session ends started, %d waited out the bound; want all together and none", started.Load(), len(refs), timedOut.Load())
	}
}

// A removed device keeps its status row until it has ended: `identity remove`
// against the service deletes the device's files once the row is gone, so
// the row must outlive its sessions' drain and the device's end.
func TestReloadRemovesTheRowOfAnEndedDeviceOnly(t *testing.T) {
	ref := deviceRef("factory.gone")
	listed := func(b *status.Board) bool {
		doc, err := status.Decode(b.Latest())
		if err != nil {
			t.Fatalf("decode the status document: %v", err)
		}
		return slices.ContainsFunc(doc.Devices, func(d status.Device) bool { return d.Identity == ref.Identity })
	}
	board := status.NewBoard(os.Getpid())
	board.Set(status.Device{Identity: ref.Identity, State: status.StateRunning})
	prev := endSessionsForReload
	t.Cleanup(func() { endSessionsForReload = prev })
	var rowWhileDraining atomic.Bool
	endSessionsForReload = func(*session.Server, context.Context) error {
		rowWhileDraining.Store(listed(board))
		return nil
	}
	lockDir := t.TempDir()
	lock, err := session.LockSessions(lockDir)
	if err != nil {
		t.Fatal(err)
	}
	store := &identity.Store{Root: t.TempDir()}
	r := &deviceRunner{home: custodyHome(t, testHome(t, store)), logEvent: func(string) {}, probed: true, noMux: true,
		board: board, served: map[identity.Ref]*servedDevice{
			ref: {local: config.LocalDevice{Identity: ref}, sessions: &session.Server{}, lock: lock},
		}}
	a := agent.New(&config.Config{})
	a.KeepIdle = true // as the device service: Apply needs a running agent
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan error, 1)
	go func() { ran <- a.Run(ctx, nil) }()
	t.Cleanup(func() { cancel(); <-ran })
	select {
	case <-a.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("the agent did not start")
	}

	r.reload(ctx, a, nil)
	if !rowWhileDraining.Load() {
		t.Fatal("the removed device's row was gone while its sessions drained")
	}
	if listed(board) {
		t.Fatal("the removed device's row is still listed after reload")
	}
	// The device ended: its sessions lock is free for the next holder.
	again, err := session.LockSessions(lockDir)
	if err != nil {
		t.Fatalf("the removed device still holds its sessions lock: %v", err)
	}
	_ = again.Close()
}

// A run that ends during a reload's drain forces nothing: its own shutdown
// ends the sessions with CloseShutdown, and the drain reports them undrained.
func TestDrainForcesNothingWhenTheRunEnds(t *testing.T) {
	prevEnd, prevForce := endSessionsForReload, forceCloseSessions
	t.Cleanup(func() { endSessionsForReload, forceCloseSessions = prevEnd, prevForce })
	endSessionsForReload = func(_ *session.Server, ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	forced := false
	forceCloseSessions = func(*session.Server) { forced = true }
	r := &deviceRunner{logEvent: func(string) {}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r.drainSessions(ctx, deviceRef("factory.ending"), &session.Server{}, ctx) {
		t.Fatal("a drain the run's end cut short reported every session ended")
	}
	if forced {
		t.Fatal("the drain force-closed connections while the run was ending")
	}
}

// A gone device whose sessions outlive the reload's wait is force-closed; the
// run deletes its state directory, then its row, only once the sessions ended.
// Sessions that outlive the force close keep both, the row in state removing.
func TestReloadDeletesAGoneDevicesStateAfterItsSessionsEnded(t *testing.T) {
	for _, c := range []struct {
		name    string
		drained bool
	}{{"drained after the force close", true}, {"still running after the force close", false}} {
		t.Run(c.name, func(t *testing.T) {
			ref := deviceRef("factory.gone")
			board := status.NewBoard(os.Getpid())
			board.Set(status.Device{Identity: ref.Identity, State: status.StateRunning})
			store := &identity.Store{Root: t.TempDir()}
			home := custodyHome(t, testHome(t, store))
			dir, err := home.state.EnsureIdentityDir(ref)
			if err != nil {
				t.Fatal(err)
			}
			prevEnd, prevForce := endSessionsForReload, forceCloseSessions
			t.Cleanup(func() { endSessionsForReload, forceCloseSessions = prevEnd, prevForce })
			var forced atomic.Bool
			var stateWhileForcing, removingWhileForcing atomic.Bool
			forceCloseSessions = func(*session.Server) {
				forced.Store(true)
				_, err := os.Stat(dir)
				stateWhileForcing.Store(err == nil)
				removingWhileForcing.Store(rowState(t, board, ref) == status.StateRemoving)
			}
			endSessionsForReload = func(*session.Server, context.Context) error {
				if forced.Load() && c.drained {
					return nil
				}
				return context.DeadlineExceeded
			}
			lock, err := session.LockSessions(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			r := &deviceRunner{home: home, logEvent: func(string) {}, probed: true, noMux: true, board: board,
				served: map[identity.Ref]*servedDevice{ref: {local: config.LocalDevice{Identity: ref}, sessions: &session.Server{}, lock: lock}}}
			a := agent.New(&config.Config{})
			a.KeepIdle = true
			ctx, cancel := context.WithCancel(context.Background())
			ran := make(chan error, 1)
			go func() { ran <- a.Run(ctx, nil) }()
			t.Cleanup(func() { cancel(); <-ran })
			<-a.Started()

			r.reload(ctx, a, nil)
			if !forced.Load() || !stateWhileForcing.Load() || !removingWhileForcing.Load() {
				t.Fatalf("force close ran %t, with the state directory %t and the row removing %t; want all", forced.Load(), stateWhileForcing.Load(), removingWhileForcing.Load())
			}
			_, statErr := os.Stat(dir)
			state := rowState(t, board, ref)
			switch {
			case c.drained && (!errors.Is(statErr, fs.ErrNotExist) || state != ""):
				t.Fatalf("after the drain: state directory %v, row %q; want both gone", statErr, state)
			case !c.drained && (statErr != nil || state != status.StateRemoving):
				t.Fatalf("with sessions left: state directory %v, row %q; want both kept, removing", statErr, state)
			}
		})
	}
}

// rowState is ref's state on board, "" without a row.
func rowState(t *testing.T, board *status.Board, ref identity.Ref) string {
	t.Helper()
	doc, err := status.Decode(board.Latest())
	if err != nil {
		t.Fatalf("decode the status document: %v", err)
	}
	if row := rowOf(doc, ref); row != nil {
		return row.State
	}
	return ""
}
