//go:build !windows

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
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

// placeAs makes the install step return p, err and counts its calls.
func placeAs(p selfinstall.Placement, err error) *int {
	calls := 0
	placeServiceBinary = func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error) {
		calls++
		return p, err
	}
	return &calls
}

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

// The checks before a copy judge the binary the services will run; masked
// units pass for upgrade only.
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

// copyRecorder is an installedCopy that counts its removals.
type copyRecorder struct{ removals int }

func (*copyRecorder) Recover() error { return nil }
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
			installedCopy = func() binaryCopy {
				return rec
			}
			removeSELinuxPolicy = func(context.Context) error { policies++; return nil }
			if err := runService("test", []string{"uninstall"}); err != nil || rec.removals != c.want || policies != c.want {
				t.Fatalf("uninstall = %v, copy removals %d, policy removals %d; want %d each", err, rec.removals, policies, c.want)
			}
		})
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
		installedCopy = func() binaryCopy {
			return rec
		}
		runningExecutable = func() (string, error) { return self, nil }
		err := remove(context.Background(), m)
		if errors.Is(err, service.ErrOtherInstall) != (want == 0) || m.binaryUninstalls != want || rec.removals != want {
			t.Errorf("from %s: %v, %d service and %d copy removals, want %d each", self, err, m.binaryUninstalls, rec.removals, want)
		}
	}
}

// A deleted device directory is created again, with no account, before the
// service-definition lock is taken, so two commands never change the installed
// copy at once; without any service nothing is created.
func TestInstalledServiceIsLockedWithoutItsDirectory(t *testing.T) {
	prevDir, prevEnsure, prevWait := serviceLockDir, ensureServiceLockDir, serviceConfigLockWait
	t.Cleanup(func() { serviceLockDir, ensureServiceLockDir, serviceConfigLockWait = prevDir, prevEnsure, prevWait })
	ensureServiceLockDir = func(dir string) error { return os.Mkdir(dir, 0o750) }
	serviceConfigLockWait = 0
	for _, c := range []struct {
		name string
		m    *fakeManager
		want bool
	}{
		{"installed", &fakeManager{installed: true}, true},
		{"only the launcher left", &fakeManager{statusOwned: true}, true},
		{"another install's", &fakeManager{installedErr: service.ErrOtherInstall}, true},
		{"nothing installed", &fakeManager{}, false},
		{"a foreign launcher script", &fakeManager{statusOwned: true, statusErr: service.ErrForeignUnit}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "device")
			serviceLockDir = func() (string, error) { return dir, nil }
			unlock, err := lockInstalledService(context.Background(), c.m)
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			second, err := lockServiceDefinitions(context.Background())
			if err == nil {
				second()
			}
			if _, statErr := os.Lstat(dir); errors.Is(err, errServiceConfigBusy) != c.want || (statErr == nil) != c.want {
				t.Fatalf("second lock = %v, directory %v; want locked %v", err, statErr, c.want)
			}
		})
	}
}

// service upgrade and service uninstall take the lock.
func TestServiceCommandsRecreateTheLockDirectory(t *testing.T) {
	prevDir, prevEnsure := serviceLockDir, ensureServiceLockDir
	t.Cleanup(func() { serviceLockDir, ensureServiceLockDir = prevDir, prevEnsure })
	ensureServiceLockDir = func(dir string) error { return os.Mkdir(dir, 0o750) }
	for _, sub := range []string{"upgrade", "uninstall"} {
		asRoot(t, &fakeManager{installed: true})
		dir := filepath.Join(t.TempDir(), "device")
		serviceLockDir = func() (string, error) { return dir, nil }
		if err := runService("test", []string{sub}); err != nil {
			t.Fatalf("service %s = %v", sub, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, serviceLockName)); err != nil {
			t.Errorf("service %s took no lock: %v", sub, err)
		}
	}
}

// Beside a binary install's service, the package's upgrade hook succeeds and
// changes nothing, while service upgrade and uninstall --purge refuse: the
// service runs the devices a purge would delete.
func TestPackageHookLeavesABinaryInstallsService(t *testing.T) {
	m := &fakeManager{installed: true, checkErr: service.ErrOtherInstall}
	asRoot(t, m)
	if err := upgradeService(currentInvoker(true), "test", true); err != nil || len(m.upgrades) != 0 {
		t.Fatalf("the hook = %v, upgrades %q", err, m.upgrades)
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
		{"v1.1.0", false, []string{"status"}, false},
		{"v1.2.0", false, []string{"status"}, false},
		{"", false, []string{"status"}, false},
	} {
		privilegedProcess = func() bool { return c.root }
		installedVersion = func() string { return c.installed }
		var out bytes.Buffer
		(&App{version: "v1.1.0", stderr: &out}).warnNewerCopy(c.args)
		if got := strings.Contains(out.String(), "service upgrade"); got != c.want {
			t.Errorf("installed %q, root %v, %q: printed %q, want the line %v", c.installed, c.root, c.args, out.String(), c.want)
		}
	}
}
