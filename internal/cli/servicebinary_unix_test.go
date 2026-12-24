//go:build !windows

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// enrolled writes a config with one device, which the service commands need.
func enrolled(t *testing.T, file config.LocalConfigFile) {
	t.Helper()
	ref := deviceRef("factory.gw-01")
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: ref}}}, ref); err != nil {
		t.Fatal(err)
	}
}

// service upgrade leaves the restart to the install step when it handled the
// copy, and leaves a package's binary to the package manager. Only a copy has a
// foreground run asked to restart.
func TestServiceUpgradeByPlacement(t *testing.T) {
	const exe, packaged = "/usr/local/bin/localport", "/usr/bin/localport"
	for _, c := range []struct {
		name     string
		p        selfinstall.Placement
		upgrades int
		asked    string
		text     string
	}{
		{"replaced copy", selfinstall.Placement{Exe: exe, Version: "v1.1.0", Replaced: true}, 0, exe, "upgraded localport-device.service to release v1.1.0"},
		{"same copy", selfinstall.Placement{Exe: exe, Version: "v1.1.0"}, 0, exe, "already runs release v1.1.0"},
		{"older package", selfinstall.Placement{Exe: packaged, Version: "v1.0.0", Package: true}, 0, "", "upgrade the localport package with"},
		{"same package", selfinstall.Placement{Exe: packaged, Version: "v1.1.0", Package: true}, 0, "", "nothing to upgrade"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &fakeManager{installed: true}
			enrolled(t, asRoot(t, m))
			placeAs(c.p, nil)
			asked := ""
			requestUpgrade = func(_ context.Context, installed string) error { asked = installed; return launcher.ErrNoForegroundRun }
			var err error
			out := captureStderr(t, func() { err = runService("v1.1.0", []string{"upgrade"}) })
			if err != nil || len(m.upgrades) != c.upgrades || asked != c.asked || !strings.Contains(out, c.text) {
				t.Fatalf("upgrade = %v, manager upgrades %v, foreground asked %q, printed %q", err, m.upgrades, asked, out)
			}
		})
	}
}

// service upgrade copies nothing without a service or a recorded install. The
// package hook never copies.
func TestServiceUpgradeCopiesOnlyForAService(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	calls := placeAs(selfinstall.Placement{}, nil)
	if err := runService("test", []string{"upgrade"}); err != nil || *calls != 0 {
		t.Fatalf("upgrade without a service = %v, %d install steps", err, *calls)
	}
	m = &fakeManager{installed: true}
	enrolled(t, asRoot(t, m))
	calls = placeAs(selfinstall.Placement{}, nil)
	if err := upgradeService(currentInvoker(false), "test", true); err != nil || *calls != 0 || len(m.upgrades) != 1 {
		t.Fatalf("package hook = %v, %d install steps, upgrades %v", err, *calls, m.upgrades)
	}
}

// A failed install step stops up before it spends the token, and service install
// and upgrade before they change a service.
func TestInstallStepFailureChangesNothing(t *testing.T) {
	refused := errors.New("installed copy is newer")
	for _, run := range []func() error{
		func() error { return runUp("test", upArgs) },
		func() error { return runService("test", []string{"install"}) },
		func() error { return runService("test", []string{"upgrade"}) },
	} {
		m := &fakeManager{installed: true}
		enrolled(t, asRoot(t, m))
		placeAs(selfinstall.Placement{}, refused)
		calls := fakeEnrol(t, gw01)
		if err := run(); !errors.Is(err, refused) || *calls != 0 || m.installs+len(m.upgrades) != 0 {
			t.Fatalf("command = %v, enrolments %d, installs %d, upgrades %v", err, *calls, m.installs, m.upgrades)
		}
	}
}

// up beside a root foreground run enrols into it and copies nothing.
func TestUpBesideAForegroundRunCopiesNothing(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	holdRun(t, file)
	requestStatus = func(context.Context) error { return nil }
	requestReload = func(context.Context) error { return nil }
	calls := placeAs(selfinstall.Placement{}, nil)
	spent := fakeEnrol(t, gw01)
	if err := runUp("test", upArgs); err != nil || *spent != 1 || *calls != 0 {
		t.Fatalf("up = %v, enrolments %d, install steps %d", err, *spent, *calls)
	}
}

// Every command holds the service-definition lock for the whole install step.
func TestInstallStepHoldsTheServiceDefinitionLock(t *testing.T) {
	prevWait := serviceConfigLockWait
	t.Cleanup(func() { serviceConfigLockWait = prevWait })
	for name, run := range map[string]func() error{
		"up":              func() error { return runUp("test", upArgs) },
		"service install": func() error { return runService("test", []string{"install"}) },
		"service upgrade": func() error { return runService("test", []string{"upgrade"}) },
	} {
		t.Run(name, func(t *testing.T) {
			enrolled(t, asRoot(t, &fakeManager{installed: true}))
			fakeEnrol(t, gw01)
			place, calls := placeServiceBinary, 0
			placeServiceBinary = func(ctx context.Context, version string, m service.Manager, allowMasked bool) (selfinstall.Placement, error) {
				calls++
				serviceConfigLockWait = 0
				defer func() { serviceConfigLockWait = prevWait }()
				if unlock, err := lockServiceDefinitions(ctx); err == nil {
					unlock()
					t.Error("another command took the lock during the install step")
				} else if !errors.Is(err, errServiceConfigBusy) {
					t.Errorf("lock during the install step = %v, want AG091", err)
				}
				return place(ctx, version, m, allowMasked)
			}
			if err := run(); err != nil || calls != 1 {
				t.Fatalf("%s = %v, %d install steps", name, err, calls)
			}
		})
	}
}

// up releases the lock while it enrols, so the copy is checked again before a
// service definition names it.
func TestInstallChecksTheBinaryAgain(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	checkServiceBinary = func(string) error { return security.ErrUnsafeExecutable }
	s := &deviceService{manager: m, exe: "/usr/local/bin/localport"}
	if err := s.installLocked(); !errors.Is(err, security.ErrUnsafeExecutable) || m.installs != 0 {
		t.Fatalf("installLocked = %v, installs %d", err, m.installs)
	}
}

// up and service install refuse a masked unit before the copy, so no file is
// placed and no running unit restarts.
func TestServiceInstallsRefuseAMaskedUnitBeforeTheCopy(t *testing.T) {
	for name, run := range map[string]func() error{
		"up":              func() error { return runUp("test", upArgs) },
		"service install": func() error { return runService("test", []string{"install"}) },
	} {
		t.Run(name, func(t *testing.T) {
			m := &fakeManager{installed: true, checkErr: service.ErrForeignUnit.With(service.ErrMaskedUnit, "masked")}
			enrolled(t, asRoot(t, m))
			fakeEnrol(t, gw01)
			placed := 0
			placeServiceBinary = func(_ context.Context, version string, _ service.Manager, allowMasked bool) (selfinstall.Placement, error) {
				if !allowMasked {
					return selfinstall.Placement{}, service.ErrForeignUnit.With(service.ErrMaskedUnit, "masked")
				}
				placed++
				return selfinstall.Placement{Exe: "/usr/local/bin/localport", Version: version, Replaced: true}, nil
			}
			if err := run(); !errors.Is(err, service.ErrMaskedUnit) || placed != 0 || m.installs != 0 {
				t.Fatalf("%s = %v, %d placements, %d installs; want the masked unit refused before the copy", name, err, placed, m.installs)
			}
		})
	}
}

// The check before a copy is made for the path the services will run. A masked
// unit passes for an upgrade only.
func TestBinaryServicesCheck(t *testing.T) {
	m := &fakeManager{checkErr: service.ErrForeignUnit.With(service.ErrMaskedUnit, "masked")}
	if err := binaryServices(m, true, true).Check("/opt/bin/localport"); err != nil || !slices.Equal(m.checked, []string{"/opt/bin/localport"}) {
		t.Fatalf("Check for upgrade = %v, checked %q", err, m.checked)
	}
	if err := binaryServices(m, true, false).Check("/opt/bin/localport"); !errors.Is(err, service.ErrMaskedUnit) {
		t.Fatalf("Check for install = %v, want ErrMaskedUnit", err)
	}
	m.checkErr = service.ErrForeignUnit
	if err := binaryServices(m, true, true).Check("/opt/bin/localport"); !errors.Is(err, service.ErrForeignUnit) {
		t.Fatalf("Check with a foreign unit = %v", err)
	}
	app := &appCheckingManager{fakeManager: &fakeManager{}, appErr: errors.New("unsigned")}
	if err := binaryServices(app, true, true).Check("/opt/bin/localport"); !errors.Is(err, app.appErr) {
		t.Fatalf("Check with an unsigned app = %v", err)
	}
}

// pidManager is a fakeManager reporting pids in turn, then the last one again.
type pidManager struct {
	fakeManager
	pids []int
}

func (p *pidManager) MainPID(context.Context) (int, error) {
	pid := p.pids[0]
	if len(p.pids) > 1 {
		p.pids = p.pids[1:]
	}
	return pid, nil
}

// An upgrade succeeds once the agent keeps one PID. It fails when the agent
// keeps exiting or never starts, and does not wait for a stopped agent.
func TestUpgradeWaitsForASteadyAgent(t *testing.T) {
	prevStart, prevSteady, prevPoll := agentStartWait, agentSteadyFor, agentPoll
	t.Cleanup(func() { agentStartWait, agentSteadyFor, agentPoll = prevStart, prevSteady, prevPoll })
	agentStartWait, agentPoll = 400*time.Millisecond, 5*time.Millisecond
	const steady = 50 * time.Millisecond
	crashing := make([]int, 1000)
	for i := range crashing {
		crashing[i] = 100 + i
	}
	agent := []string{(&fakeManager{}).Name()}
	for _, c := range []struct {
		name    string
		pids    []int
		running []string
		steady  time.Duration
		want    error
	}{
		{"steady", []int{7}, agent, steady, nil},
		{"steady after a restart", []int{0, 7, 0, 8}, agent, steady, nil},
		{"not steady for long enough", []int{7}, agent, time.Hour, errAgentNotUp},
		{"keeps exiting", crashing, agent, steady, errAgentNotUp},
		{"never starts", []int{0}, agent, steady, errAgentNotUp},
		{"did not run before", []int{0}, []string{"localport-session.service"}, steady, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			agentSteadyFor = c.steady
			m := &pidManager{pids: c.pids}
			if err := binaryServices(m, true, false).Upgrade(context.Background(), "/usr/local/bin/localport", c.running); !errors.Is(err, c.want) {
				t.Fatalf("Upgrade = %v, want %v", err, c.want)
			}
		})
	}
}

// copyRecorder is a binaryCopy counting its removals.
type copyRecorder struct {
	removals  int
	intent    bool
	intentErr error
}

func (*copyRecorder) Recover() error            { return nil }
func (c *copyRecorder) Intended() (bool, error) { return c.intent, c.intentErr }
func (c *copyRecorder) RecordIntent() error     { c.intent = true; return nil }
func (c *copyRecorder) RemoveIntent() error     { c.intent = false; return nil }
func (c *copyRecorder) Remove() (removed, kept string, err error) {
	c.removals++
	return "", "", nil
}

// service uninstall keeps the copy and the SELinux policy when it leaves another
// install's service, which may need both.
func TestUninstallKeepsTheCopyOfAServiceItLeaves(t *testing.T) {
	prevCopy, prevPolicy, remove := installedCopy, removeSELinuxPolicy, removeDeviceService
	t.Cleanup(func() { installedCopy, removeSELinuxPolicy = prevCopy, prevPolicy })
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"uninstalled", nil, 1},
		{"nothing installed", service.ErrNotInstalled, 1},
		{"another install's service stays", service.ErrNotInstalled.With(service.ErrOtherInstall, "left"), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			asRoot(t, &fakeManager{uninstallErr: c.err})
			removeDeviceService = remove
			rec, policies := &copyRecorder{}, 0
			installedCopy = func() binaryCopy { return rec }
			removeSELinuxPolicy = func(context.Context) error { policies++; return nil }
			if err := runService("test", []string{"uninstall"}); err != nil || rec.removals != c.want || policies != c.want {
				t.Fatalf("uninstall = %v, copy removals %d, policy removals %d; want %d each", err, rec.removals, policies, c.want)
			}
		})
	}
}

// An uninstall failing halfway leaves no intent, so the next upgrade does not
// undo it. The intent stays when the uninstall leaves another install's service.
func TestUninstallRemovesTheIntentFirst(t *testing.T) {
	prevCopy := installedCopy
	t.Cleanup(func() { installedCopy = prevCopy })
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"stopped halfway":             {errors.New("the manager failed"), false},
		"unreadable intent":           {nil, false},
		"another install's stays":     {service.ErrNotInstalled.With(service.ErrOtherInstall, "left"), true},
		"no intent before, one stays": {service.ErrNotInstalled.With(service.ErrOtherInstall, "left"), false},
		"uninstalled":                 {nil, false},
	} {
		rec := &copyRecorder{intent: name != "no intent before, one stays"}
		installedCopy = func() binaryCopy { return rec }
		if name == "unreadable intent" {
			rec.intentErr = errors.New("not JSON")
		}
		m := &fakeManager{uninstallErr: c.err}
		if err := removeDeviceService(context.Background(), m); !errors.Is(err, c.err) || m.uninstalls != 1 {
			t.Errorf("%s: %v, %d uninstalls", name, err, m.uninstalls)
		}
		if rec.intent != c.want {
			t.Errorf("%s: intent %v after the uninstall, want %v", name, rec.intent, c.want)
		}
	}
}

// binaryBesidePackage is a systemd manager on a host with both installs.
type binaryBesidePackage struct {
	fakeManager
	binaryUninstalls int
}

func (b *binaryBesidePackage) UninstallBinary(context.Context) error {
	b.binaryUninstalls++
	return nil
}

// On a host with both installs, the package's binary leaves the binary install's
// service alone. Any other binary removes that service and its copy.
func TestUninstallBesideThePackageDependsOnTheBinary(t *testing.T) {
	prevCopy, prevExe, remove := installedCopy, runningExecutable, removeDeviceService
	t.Cleanup(func() { installedCopy, runningExecutable = prevCopy, prevExe })
	for self, want := range map[string]int{service.PackageExecutable: 0, "/usr/local/bin/localport": 1} {
		m := &binaryBesidePackage{uninstallErr: service.ErrNotInstalled.With(service.ErrOtherInstall, "left")}
		rec := &copyRecorder{}
		installedCopy = func() binaryCopy { return rec }
		runningExecutable = func() (string, error) { return self, nil }
		err := remove(context.Background(), m)
		if errors.Is(err, service.ErrOtherInstall) != (want == 0) || m.binaryUninstalls != want || rec.removals != want {
			t.Errorf("from %s: %v, %d service and %d copy removals, want %d each", self, err, m.binaryUninstalls, rec.removals, want)
		}
	}
}

// Beside a binary install's service, the package's upgrade hook succeeds and
// changes no service, while service upgrade and uninstall --purge refuse: the
// service runs the devices a purge would delete.
func TestPackageHookLeavesABinaryInstallsService(t *testing.T) {
	m := &fakeManager{installed: true, checkErr: service.ErrOtherInstall}
	asRoot(t, m)
	self, err := runningExecutable()
	if err != nil {
		t.Fatal(err)
	}
	asked := ""
	requestUpgrade = func(_ context.Context, exe string) error { asked = exe; return nil }
	if err := upgradeService(currentInvoker(true), "test", true); err != nil || len(m.upgrades) != 0 || asked != self {
		t.Fatalf("the hook = %v, upgrades %q, asked a foreground run of %q to restart", err, m.upgrades, asked)
	}
	if err := upgradeService(currentInvoker(true), "test", false); !errors.Is(err, service.ErrOtherInstall) {
		t.Fatalf("service upgrade = %v, want AG181", err)
	}
	m.uninstallErr = service.ErrNotInstalled.With(service.ErrOtherInstall, "left")
	if err := runService("test", []string{"uninstall", "--purge"}); !errors.Is(err, service.ErrOtherInstall) {
		t.Fatalf("uninstall --purge = %v, want AG181", err)
	}
}

func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/local/bin/localport":       "/usr/local/bin/localport",
		"/Users/x/My Files/localport":    "'/Users/x/My Files/localport'",
		"/tmp/it's $HOME/localport":      `'/tmp/it'\''s $HOME/localport'`,
		"/home/josé/bin/localport-v1.0+": "/home/josé/bin/localport-v1.0+",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("shellWord(%q) = %s, want %s", in, got, want)
		}
	}
}

// Undoing an upgrade runs the restored binary's own hook with the jobs to
// restart and reports its failure.
func TestRestoreRunsTheRestoredBinary(t *testing.T) {
	dir := t.TempDir()
	exe, args := filepath.Join(dir, "localport"), filepath.Join(dir, "args")
	script := "#!/bin/sh\necho \"$@\" > " + args + "\n"
	if err := os.WriteFile(exe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	restore := binaryServices(&fakeManager{}, true, false).Restore
	if err := restore(context.Background(), exe, []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(args); err != nil || string(got) != "__package-hook restore a b\n" {
		t.Fatalf("the restored binary ran with %q, %v", got, err)
	}
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restore(context.Background(), exe, nil); err == nil {
		t.Fatal("a failed hook was not reported")
	}
}

// A command run from a newer release than the installed copy suggests service
// upgrade on stderr. Commands that install the copy, hidden modes, the service
// and commands run by ssh print nothing.
func TestNewerCopyLine(t *testing.T) {
	asRoot(t, &fakeManager{})
	prev := installedVersion
	t.Cleanup(func() { installedVersion = prev })
	for _, c := range []struct {
		installed string
		root      bool
		args      []string
		want      bool
	}{
		{"v1.0.0", false, []string{"status"}, true},
		{"v1.0.0", true, []string{"status"}, true},
		{"v1.0.0", false, []string{"up", "lpj_x"}, true},
		{"v1.0.0", true, []string{"up", "lpj_x"}, false},
		{"v1.0.0", false, []string{"service", "upgrade"}, false},
		{"v1.0.0", false, []string{"run", "--service"}, false},
		{"v1.0.0", false, []string{"__launcher"}, false},
		{"v1.0.0", false, []string{"ssh", "user@host"}, true},
		{"v1.0.0", false, []string{"ssh-proxy", "user@host"}, false},
		{"v1.0.0", false, []string{"ssh-cert", "user@host"}, false},
		{"v1.1.0", false, []string{"status"}, false},
		{"v1.2.0", false, []string{"status"}, false},
		{"", false, []string{"status"}, false},
	} {
		privilegedProcess = func() bool { return c.root }
		installedVersion = func() string { return c.installed }
		var out bytes.Buffer
		if c.want {
			// The parent of an elevated child has printed the line already.
			setElevation(t, &fakeElevated{channel: true})
			(&App{version: "v1.1.0", stderr: &out}).warnNewerCopy(c.args)
			if out.Len() != 0 {
				t.Errorf("%q in an elevated child printed %q", c.args, out.String())
			}
			elevation = nil
		}
		(&App{version: "v1.1.0", stderr: &out}).warnNewerCopy(c.args)
		if got := strings.Contains(out.String(), "service upgrade"); got != c.want {
			t.Errorf("installed %q, root %v, %q: printed %q, want the line %v", c.installed, c.root, c.args, out.String(), c.want)
		}
	}
}

func TestUnsafeBinaryRemedyNamesThisSystemsDirectories(t *testing.T) {
	want, other := "/opt/bin", "/Library/Application Support/Localport/bin"
	if runtime.GOOS == "darwin" {
		want, other = other, want
	}
	got := unsafeBinaryRemedy()
	if !strings.Contains(got, "/usr/local/bin") || !strings.Contains(got, want) || strings.Contains(got, other) || strings.Contains(got, "ProgramFiles") {
		t.Errorf("remedy %q: want /usr/local/bin and %s only", got, want)
	}
}

// An intent someone other than root could have written counts as none, with one
// warning. Any other read error fails the command.
func TestUntrustedIntentIsNone(t *testing.T) {
	untrustedIntentWarned.Store(false)
	t.Cleanup(func() { untrustedIntentWarned.Store(false) })
	untrusted := security.ErrUntrustedPath.With(nil, "/var/lib/localport-install/intent.json can be changed by someone other than root")
	var got, again bool
	var err, errAgain error
	out := captureStderr(t, func() {
		got, err = trustedIntent(true, untrusted)
		again, errAgain = trustedIntent(true, untrusted)
	})
	if got || err != nil || again || errAgain != nil || strings.Count(out, "warning: service intent ignored") != 1 || !strings.Contains(out, "intent.json") {
		t.Errorf("untrusted intent twice = %v, %v and %v, %v, printed %q; want false, nil and one warning naming the file", got, err, again, errAgain, out)
	}
	readErr := errors.New("read failed")
	if got, err := trustedIntent(false, readErr); got || !errors.Is(err, readErr) {
		t.Errorf("unreadable intent = %v, %v; want the error", got, err)
	}
	if got, err := trustedIntent(true, nil); !got || err != nil {
		t.Errorf("intent = %v, %v; want true", got, err)
	}
}

// service upgrade reads the intent under the service lock, so it cannot undo an
// uninstall that finished while it waited.
func TestServiceUpgradeReadsTheIntentUnderTheLock(t *testing.T) {
	useTestServiceLock(t)
	serviceConfigLockWait = 0
	asRoot(t, &fakeManager{})
	reads, heldAtRead := 0, true
	serviceIntended = func() (bool, error) {
		reads++
		if unlock, err := lockServiceDefinitions(context.Background()); err == nil {
			heldAtRead = false
			unlock()
		}
		return false, nil
	}
	if err := runService("test", []string{"upgrade"}); err != nil || reads != 1 || !heldAtRead {
		t.Fatalf("service upgrade = %v, %d reads, lock held at the read %v; want one read under the lock", err, reads, heldAtRead)
	}
}

// Beside a recorded copy without a service, service upgrade places the copy
// alone and allows masked units. With an intent and a device it installs the
// service. The package hook places nothing.
func TestRecordedCopySiblings(t *testing.T) {
	m := &fakeManager{}
	file := asRoot(t, m)
	installedVersion = func() string { return "v1.2.0" }
	var masked []bool
	placeServiceBinary = func(_ context.Context, version string, _ service.Manager, allowMasked bool) (selfinstall.Placement, error) {
		masked = append(masked, allowMasked)
		return selfinstall.Placement{Exe: "/usr/local/bin/localport", Version: version}, nil
	}
	var err error
	out := captureStderr(t, func() { err = runService("v1.2.0", []string{"upgrade"}) })
	if err != nil || !slices.Equal(masked, []bool{true}) || !strings.Contains(out, "v1.2.0 at /usr/local/bin/localport is current") {
		t.Fatalf("copy alone = %v, allowMasked %v, printed %q; want masked units allowed and the current line", err, masked, out)
	}
	masked = nil
	serviceIntended = func() (bool, error) { return true, nil }
	enrolled(t, file)
	out = captureStderr(t, func() { err = runService("v1.2.0", []string{"upgrade"}) })
	if err != nil || m.installs != 1 || strings.Count(out, "v1.2.0 at /usr/local/bin/localport is current") != 1 {
		t.Fatalf("intent beside a recorded copy = %v, %d installs, printed %q; want the service converged and one current line", err, m.installs, out)
	}
	masked = nil
	serviceIntended = func() (bool, error) { return false, nil }
	if err := upgradeService(currentInvoker(true), "v1.2.0", true); err != nil || len(masked) != 0 {
		t.Fatalf("package hook = %v, %d placements; want none", err, len(masked))
	}
}

// Without a device only the copy is placed, which a masked unit does not stop.
func TestIntendedCopyWithoutDevicesBesideAMaskedUnit(t *testing.T) {
	asRoot(t, &fakeManager{})
	serviceIntended = func() (bool, error) { return true, nil }
	placements := 0
	placeServiceBinary = func(_ context.Context, version string, _ service.Manager, allowMasked bool) (selfinstall.Placement, error) {
		if !allowMasked {
			return selfinstall.Placement{}, service.ErrMaskedUnit
		}
		placements++
		return selfinstall.Placement{Exe: "/usr/local/bin/localport", Version: version, Replaced: true}, nil
	}
	var err error
	out := captureStderr(t, func() { err = runService("v1.2.0", []string{"upgrade"}) })
	if err != nil || placements != 1 || !strings.Contains(out, "installed v1.2.0 at /usr/local/bin/localport") {
		t.Fatalf("service upgrade = %v, %d placements, printed %q; want the copy placed", err, placements, out)
	}
}
