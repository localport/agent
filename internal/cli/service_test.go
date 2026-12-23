package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/selfinstall"
	"github.com/localport/agent/internal/service"
)

// fakeManager is a service.Manager that records what it was asked.
type fakeManager struct {
	checkErr, installErr, uninstallErr error
	installedErr, upgradeErr           error
	statusErr                          error
	installed, statusOwned             bool
	mainPID                            int
	installs, uninstalls, reloads      int
	restarts                           int
	installedCalls, mainPIDCalls       int
	upgrades, checked                  []string // the executable of each Upgrade and Check
	running                            []string // returned by Running
	onInstalled                        func()
}

func (f *fakeManager) Name() string           { return "localport-device.service" }
func (f *fakeManager) StopCommand() string    { return "systemctl stop localport-device.service" }
func (f *fakeManager) RestartCommand() string { return "systemctl restart localport-device.service" }
func (f *fakeManager) Check(exe string) ([]string, error) {
	f.checked = append(f.checked, exe)
	return nil, f.checkErr
}
func (f *fakeManager) Running(context.Context) ([]string, error) { return f.running, nil }
func (f *fakeManager) Installed() (bool, error) {
	f.installedCalls++
	if f.onInstalled != nil {
		f.onInstalled()
	}
	return f.installed, f.installedErr
}
func (f *fakeManager) StatusPathOwned() (bool, error) { return f.statusOwned, f.statusErr }
func (f *fakeManager) Restart(context.Context) error  { f.restarts++; return nil }
func (f *fakeManager) Reload(context.Context) error   { f.reloads++; return nil }
func (f *fakeManager) MainPID(context.Context) (int, error) {
	f.mainPIDCalls++
	return f.mainPID, nil
}
func (f *fakeManager) Install(context.Context, string) error {
	f.installs++
	return f.installErr
}
func (f *fakeManager) Upgrade(_ context.Context, exe string, _ []string) error {
	f.upgrades = append(f.upgrades, exe)
	return f.upgradeErr
}
func (f *fakeManager) Uninstall(context.Context) error {
	f.uninstalls++
	return f.uninstallErr
}

// asRoot runs the test's commands as a privileged process with m as the service
// manager and the running binary as the one the services use. It returns the
// machine-wide config file, in a temp directory not created yet.
func asRoot(t *testing.T, m *fakeManager) config.LocalConfigFile {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, security.DeviceDirName)
	file := config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir}
	restore := []func(){
		func(p func() bool) func() { return func() { privilegedProcess = p } }(privilegedProcess),
		func(p func() (config.LocalConfigFile, error)) func() { return func() { systemLocalConfig = p } }(systemLocalConfig),
		func(p func() (service.Manager, error)) func() { return func() { newServiceManager = p } }(newServiceManager),
		func(p func(string) error) func() { return func() { checkServiceBinary = p } }(checkServiceBinary),
		func(p func()) func() { return func() { ignoreHangup = p } }(ignoreHangup),
		func(p func(bool, string)) func() { return func() { systemLog = p } }(systemLog),
		func(p func(context.Context) error) func() { return func() { requestReload = p } }(requestReload),
		func(p func(context.Context) error) func() { return func() { requestStatus = p } }(requestStatus),
		func(p func(context.Context, string) error) func() { return func() { requestUpgrade = p } }(requestUpgrade),
		func(p func(string) string) func() { return func() { systemStateDir = p } }(systemStateDir),
		func(p func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error)) func() {
			return func() { placeServiceBinary = p }
		}(placeServiceBinary),
		func(p func(context.Context, service.Manager) error) func() { return func() { removeDeviceService = p } }(removeDeviceService),
		func(p func() string) func() { return func() { installedVersion = p } }(installedVersion),
		func(p func() (bool, error)) func() { return func() { serviceIntended = p } }(serviceIntended),
		func(p func() error) func() { return func() { recordServiceIntent = p } }(recordServiceIntent),
		func(d time.Duration) func() { return func() { startingRunWait = d } }(startingRunWait),
		func(d time.Duration) func() { return func() { runLockProbeWait = d } }(runLockProbeWait),
	}
	t.Cleanup(func() {
		for _, r := range restore {
			r()
		}
	})
	privilegedProcess = func() bool { return true }
	systemLocalConfig = func() (config.LocalConfigFile, error) { return file, nil }
	newServiceManager = func() (service.Manager, error) { return m, nil }
	checkServiceBinary = func(string) error { return nil }
	// No test installs or removes a binary on the machine running it.
	placeServiceBinary = func(_ context.Context, version string, _ service.Manager, _ bool) (selfinstall.Placement, error) {
		exe, err := runningExecutable()
		return selfinstall.Placement{Exe: exe, Version: version, Running: true}, err
	}
	removeDeviceService = func(ctx context.Context, m service.Manager) error { return m.Uninstall(ctx) }
	installedVersion = func() string { return "" }
	intended := false
	serviceIntended = func() (bool, error) { return intended, nil }
	recordServiceIntent = func() error { intended = true; return nil }
	ignoreHangup = func() {}
	systemLog = func(bool, string) {}
	// A holder that never answers is waited for this long, not seconds.
	startingRunWait = 150 * time.Millisecond
	runLockProbeWait = 0
	// No foreground run serves the devices unless a test says so; the real
	// endpoint of the machine running the tests is never reached.
	requestReload = func(context.Context) error { return launcher.ErrNoForegroundRun }
	requestStatus = func(context.Context) error { return launcher.ErrNoForegroundRun }
	requestUpgrade = func(context.Context, string) error { return launcher.ErrNoForegroundRun }
	// The machine's own state directory (/var/lib/localport) is never used.
	systemStateDir = func(deviceDir string) string { return filepath.Join(deviceDir, "state") }
	return file
}

// fakeEnrol replaces enrolment and the credential save, counting enrolment requests.
func fakeEnrol(t *testing.T, ref identity.Ref) *int {
	t.Helper()
	calls := 0
	prevEnrol, prevSave := enrolDevice, saveIssued
	t.Cleanup(func() { enrolDevice, saveIssued = prevEnrol, prevSave })
	enrolDevice = func(*identity.Client, context.Context, string, time.Duration, identity.RetryNotice) (*identity.Material, error) {
		calls++
		return &identity.Material{}, nil
	}
	saveIssued = func(*identity.Store, context.Context, identity.Material) (identity.Ref, error) { return ref, nil }
	return &calls
}

var upArgs = []string{"lpj_x", "--api", "https://127.0.0.1:1", "--wait", "0"}

// userUpArgs is upArgs for a non-root up, which elevates without --foreground.
var userUpArgs = append(slices.Clone(upArgs), "--foreground")

// holdRun holds file's run.lock until the test ends, as another localport run would.
func holdRun(t *testing.T, file config.LocalConfigFile) (release func()) {
	t.Helper()
	unlock, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() { _ = unlock() })
	t.Cleanup(release)
	return release
}

// The service usage and AG043 name the five managers service.Default picks
// from (internal/service default_linux.go, default_darwin.go, windows.go).
func TestServiceTextsNameEveryManager(t *testing.T) {
	unsupported := errcode.New(errcode.Unsupported).Error()
	for _, manager := range []string{"systemd", "OpenRC", "procd", "launchd", "Windows service"} {
		if !strings.Contains(serviceUsage, manager) {
			t.Errorf("service usage does not name %s", manager)
		}
		if !strings.Contains(unsupported, manager) {
			t.Errorf("AG043 does not name %s", manager)
		}
	}
}

// A privileged up refuses, before any enrolment request, a foreign service
// definition, a binary someone other than root could replace, a manual run
// holding run.lock with no device service installed, and --foreground while
// another process holds run.lock.
func TestPrivilegedUpRefusesBeforeTheSpend(t *testing.T) {
	for _, c := range []struct {
		name    string
		m       fakeManager
		bin     error
		holdRun bool
		extra   []string
		want    error
	}{
		{name: "foreign definition", m: fakeManager{checkErr: service.ErrForeignUnit}, want: service.ErrForeignUnit},
		{name: "masked unit", m: fakeManager{checkErr: service.ErrForeignUnit.With(service.ErrMaskedUnit, "masked")}, want: service.ErrForeignUnit},
		{name: "unsafe binary", bin: security.ErrUnsafeExecutable, want: security.ErrUnsafeExecutable},
		{name: "manual run holds run.lock", holdRun: true, want: config.ErrRunLocked},
		{name: "run.lock held beside a service with another main process", m: fakeManager{installed: true, mainPID: os.Getpid() + 1}, holdRun: true, want: config.ErrRunLocked},
		{name: "run.lock held while the service is in a transient state", m: fakeManager{installed: true}, holdRun: true, want: config.ErrRunLocked},
		{name: "foreground beside the running service", m: fakeManager{installed: true}, holdRun: true, extra: []string{"--foreground"}, want: config.ErrRunLocked},
		{name: "foreground beside a manual run", holdRun: true, extra: []string{"--foreground"}, want: config.ErrRunLocked},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := c.m
			file := asRoot(t, &m)
			if c.bin != nil {
				checkServiceBinary = func(string) error { return c.bin }
			}
			if c.holdRun {
				holdRun(t, file)
			}
			calls := fakeEnrol(t, deviceRef("factory.gw-01"))
			err := runUp("test", append(slices.Clone(upArgs), c.extra...))
			if !errors.Is(err, c.want) {
				t.Fatalf("up = %v, want %v", err, c.want)
			}
			if c.holdRun && !slices.Contains(c.extra, "--foreground") && !strings.Contains(errcode.Verbose(err), fmt.Sprintf("process %d", os.Getpid())) {
				t.Fatalf("up = %v, want the refusal to name the holder PID %d", err, os.Getpid())
			}
			if *calls != 0 || m.installs != 0 {
				t.Fatalf("up sent %d enrolment requests and %d installs after the refusal", *calls, m.installs)
			}
		})
	}
}

// --no-mux is refused before the spend when up installs the service, which
// would serve the device with the mux.
func TestPrivilegedUpRefusesNoMuxForTheService(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	calls := fakeEnrol(t, deviceRef("factory.gw-01"))
	err := runUp("test", append(slices.Clone(upArgs), "--no-mux"))
	if err == nil || !strings.Contains(err.Error(), "--no-mux applies only to a device run in this terminal") {
		t.Fatalf("up --no-mux as root = %v, want a refusal", err)
	}
	if *calls != 0 || m.installs != 0 {
		t.Fatalf("up sent %d enrolment requests and %d installs after the refusal", *calls, m.installs)
	}
}

// With the device service installed, the run.lock holder is that service:
// up enrols and reinstalls (restarts) it.
func TestUpBesideTheRunningServiceInstalls(t *testing.T) {
	// The test process holds run.lock, standing in for the service's main process.
	m := &fakeManager{installed: true, mainPID: os.Getpid()}
	file := asRoot(t, m)
	holdRun(t, file)
	calls := fakeEnrol(t, deviceRef("factory.gw-01"))
	if err := runUp("test", upArgs); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || m.installs != 1 {
		t.Fatalf("enrolments %d, installs %d, want 1 and 1", *calls, m.installs)
	}
}

// Beside a root foreground run whose control endpoint answers, up enrols into
// that run: it spends the token, records the device, reloads the run and
// installs no service. A refused token sends no reload. A run that ends before
// the reload leaves the device recorded for its next start; an untrusted,
// refusing or failing control endpoint refuses before the spend.
func TestUpBesideAForegroundRunEnrolsIntoIt(t *testing.T) {
	refusedToken := errors.New("join token refused")
	for _, c := range []struct {
		name                  string
		status, reload, enrol error
		wantErr               error
		wantCalls, wantReload int
		wantRecorded          bool
	}{
		{name: "run answers", wantCalls: 1, wantReload: 1, wantRecorded: true},
		{name: "run still starting", status: launcher.ErrRunStarting, reload: launcher.ErrRunStarting, wantCalls: 1, wantReload: 1, wantRecorded: true},
		{name: "run gone before the reload", reload: launcher.ErrNoForegroundRun, wantCalls: 1, wantReload: 1, wantRecorded: true},
		{name: "token refused", enrol: refusedToken, wantErr: refusedToken, wantCalls: 1},
		{name: "untrusted control endpoint", status: launcher.ErrControlUntrusted, wantErr: errcode.New(errcode.ControlEndpointFailed)},
		{name: "run refuses the request", status: launcher.ErrControlRefused, wantErr: errcode.New(errcode.ControlEndpointFailed)},
		{name: "control endpoint fails", status: io.ErrUnexpectedEOF, wantErr: errcode.New(errcode.ControlEndpointFailed)},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &fakeManager{}
			file := asRoot(t, m)
			endRun := holdRun(t, file)
			statuses, reloads := 0, 0
			requestStatus = func(context.Context) error { statuses++; return c.status }
			requestReload = func(context.Context) error {
				reloads++
				if c.reload == launcher.ErrNoForegroundRun {
					// A run that is gone has released run.lock.
					endRun()
				}
				return c.reload
			}
			calls := fakeEnrol(t, deviceRef("factory.gw-01"))
			if c.enrol != nil {
				enrolDevice = func(*identity.Client, context.Context, string, time.Duration, identity.RetryNotice) (*identity.Material, error) {
					*calls++
					return nil, c.enrol
				}
			}
			err := runUp("test", upArgs)
			if c.wantErr == nil && err != nil || c.wantErr != nil && !errors.Is(err, c.wantErr) {
				t.Fatalf("up = %v, want %v", err, c.wantErr)
			}
			if *calls != c.wantCalls || m.installs != 0 || statuses != 1 || reloads != c.wantReload {
				t.Fatalf("enrolments %d, installs %d, status requests %d, reload requests %d; want %d, 0, 1, %d", *calls, m.installs, statuses, reloads, c.wantCalls, c.wantReload)
			}
			cfg, loadErr := loadLocalOrEmpty(file)
			if loadErr != nil || (len(cfg.Devices) == 1) != c.wantRecorded {
				t.Fatalf("config after up = %v, %v; want recorded %v", cfg, loadErr, c.wantRecorded)
			}
		})
	}
}

// A root foreground run holds run.lock a moment before its control endpoint
// answers. up arriving in that moment, with run.lock's holder not the
// device service, asks again and enrols into the run once it answers.
func TestUpBesideAStartingForegroundRunJoinsIt(t *testing.T) {
	m := &fakeManager{}
	file := asRoot(t, m)
	holdRun(t, file)
	statuses, reloads := 0, 0
	requestStatus = func(context.Context) error {
		statuses++
		if statuses == 1 {
			return launcher.ErrNoForegroundRun
		}
		return nil
	}
	requestReload = func(context.Context) error { reloads++; return nil }
	calls := fakeEnrol(t, deviceRef("factory.gw-01"))
	if err := runUp("test", upArgs); err != nil {
		t.Fatalf("up = %v, want enrolment into the starting run", err)
	}
	if *calls != 1 || m.installs != 0 || statuses != 2 || reloads != 1 {
		t.Fatalf("enrolments %d, installs %d, status requests %d, reload requests %d; want 1, 0, 2, 1", *calls, m.installs, statuses, reloads)
	}
}

// The starting-run wait asks again only while run.lock's holder is not the
// running device service, until startingRunWait. A failed holder check is
// errStartingRunCheck (AG186), never no foreground run: up and applyConfig
// return it without the foreground run's remedy, and upgrade only warns.
func TestStartingRunWait(t *testing.T) {
	t.Run("upgrade beside a starting run", func(t *testing.T) {
		holdRun(t, asRoot(t, &fakeManager{}))
		upgrades := 0
		requestUpgrade = func(context.Context, string) error {
			upgrades++
			if upgrades == 1 {
				return launcher.ErrNoForegroundRun
			}
			return nil
		}
		if err := upgradeForegroundRun("/usr/local/bin/localport"); err != nil || upgrades != 2 {
			t.Fatalf("upgradeForegroundRun = %v after %d requests, want the run asked again and restarted", err, upgrades)
		}
	})
	t.Run("holder check fails", func(t *testing.T) {
		file := asRoot(t, &fakeManager{})
		holdRun(t, file)
		// Coded, as the service manager's errors are: Render hides untyped text.
		checkFailed := errcode.New(errcode.AccountNotChanged).With(nil, "service manager unreachable")
		newServiceManager = func() (service.Manager, error) { return nil, checkFailed }
		err := askStartingRun(context.Background(), requestStatus, nil)
		if !errors.Is(err, checkFailed) || !errors.Is(err, errStartingRunCheck) || errors.Is(err, launcher.ErrNoForegroundRun) {
			t.Fatalf("askStartingRun with a failed holder check = %v, want errStartingRunCheck with the check's error", err)
		}
		runRemedy := errcode.New(errcode.ControlEndpointFailed)
		unknown := errcode.New(errcode.StartingRunUnknown)
		_, servesErr := foregroundRunServes(file)
		if !errors.Is(servesErr, checkFailed) || !errors.Is(servesErr, errStartingRunCheck) || !errors.Is(servesErr, unknown) || errors.Is(servesErr, runRemedy) {
			t.Fatalf("foregroundRunServes = %v, want AG186 with the check's error and without AG160", servesErr)
		}
		_, applyErr := applyConfig(false)
		if !errors.Is(applyErr, checkFailed) || !errors.Is(applyErr, errStartingRunCheck) || !errors.Is(applyErr, unknown) || errors.Is(applyErr, errcode.New(errcode.SettingsNotApplied)) {
			t.Fatalf("applyConfig = %v, want AG186 with the check's error and without AG116", applyErr)
		}
		for err, outcome := range map[error]string{servesErr: startingRunNothingChanged, applyErr: startingRunNotApplied} {
			if text := userText(err); !strings.Contains(text, "AG186") || !strings.Contains(text, "service manager unreachable") || !strings.Contains(text, outcome) {
				t.Fatalf("the user sees %q, want AG186, the cause %q and %q", text, checkFailed, outcome)
			}
		}
		var upgradeErr error
		warning := captureStderr(t, func() { upgradeErr = upgradeForegroundRun("/usr/local/bin/localport") })
		if upgradeErr != nil {
			t.Fatalf("upgradeForegroundRun = %v, want a warning and no failure", upgradeErr)
		}
		if !strings.Contains(warning, "warning: ") || !strings.Contains(warning, "AG186") ||
			strings.Contains(warning, startingRunNothingChanged) || strings.Contains(warning, startingRunNotApplied) {
			t.Fatalf("upgrade printed %q, want the AG186 warning without an apply outcome", warning)
		}
	})
	t.Run("upgrade on a host that never enrolled creates nothing", func(t *testing.T) {
		file := asRoot(t, &fakeManager{})
		requestUpgrade = func(context.Context, string) error { return launcher.ErrNoForegroundRun }
		if err := upgradeForegroundRun("/usr/local/bin/localport"); err != nil {
			t.Fatalf("upgradeForegroundRun = %v, want no run and no failure", err)
		}
		if _, err := os.Lstat(file.Base); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the starting-run check left %s (%v), want nothing created", file.Base, err)
		}
	})
	t.Run("never answers", func(t *testing.T) {
		m := &fakeManager{}
		file := asRoot(t, m)
		holdRun(t, file)
		statuses := 0
		requestStatus = func(context.Context) error { statuses++; return launcher.ErrNoForegroundRun }
		calls := fakeEnrol(t, deviceRef("factory.gw-01"))
		if err := runUp("test", upArgs); !errors.Is(err, config.ErrRunLocked) {
			t.Fatalf("up = %v, want ErrRunLocked after the wait", err)
		}
		if statuses < 2 || *calls != 0 {
			t.Fatalf("status requests %d, enrolments %d; want a repeated request and no spend", statuses, *calls)
		}
	})
	t.Run("held by the service", func(t *testing.T) {
		m := &fakeManager{installed: true, mainPID: os.Getpid()}
		holdRun(t, asRoot(t, m))
		statuses := 0
		requestStatus = func(context.Context) error { statuses++; return launcher.ErrNoForegroundRun }
		if err := askStartingRun(context.Background(), requestStatus, nil); !errors.Is(err, launcher.ErrNoForegroundRun) || statuses != 1 {
			t.Fatalf("askStartingRun beside the service = %v after %d requests, want one ErrNoForegroundRun", err, statuses)
		}
	})
	t.Run("applyConfig asks the service manager once", func(t *testing.T) {
		// The test process holds run.lock as the running service's main process.
		m := &fakeManager{installed: true, mainPID: os.Getpid()}
		holdRun(t, asRoot(t, m))
		requestReload = func(context.Context) error { return launcher.ErrNoForegroundRun }
		target, err := applyConfig(false)
		if err != nil || target != appliedByService || m.reloads != 1 {
			t.Fatalf("applyConfig = %v, %v with %d reloads; want the service reloaded", target, err, m.reloads)
		}
		if m.installedCalls != 1 || m.mainPIDCalls != 1 {
			t.Fatalf("Installed ran %d times, MainPID %d; want each once", m.installedCalls, m.mainPIDCalls)
		}
	})
	t.Run("applyConfig beside a starting run", func(t *testing.T) {
		m := &fakeManager{installed: true}
		file := asRoot(t, m)
		holdRun(t, file)
		reloads := 0
		requestReload = func(context.Context) error {
			reloads++
			if reloads == 1 {
				return launcher.ErrNoForegroundRun
			}
			return nil
		}
		target, err := applyConfig(true)
		if err != nil || target != appliedByForegroundRun || reloads != 2 || m.restarts != 0 {
			t.Fatalf("applyConfig = %v, %v after %d reloads, %d restarts; want the run reloaded and no service start", target, err, reloads, m.restarts)
		}
	})
}

// The state directory of a device a foreground run serves is the run's while
// it serves: up re-enrolling that device into the run leaves it in place.
func TestUpReenrolIntoAForegroundRunKeepsTheServedState(t *testing.T) {
	m := &fakeManager{}
	file := asRoot(t, m)
	holdRun(t, file)
	requestStatus = func(context.Context) error { return nil }
	requestReload = func(context.Context) error { return nil }
	ref := deviceRef("factory.gw-01")
	fakeEnrol(t, ref)
	dir := systemStateDir(file.Base)
	state, err := identity.NewAgentState(dir, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	served, err := state.EnsureIdentityDir(ref)
	if err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(served, "desktop_pins.json")
	if err := os.WriteFile(pins, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runUp("test", upArgs); err != nil {
		t.Fatalf("up = %v", err)
	}
	if _, err := os.Stat(pins); err != nil {
		t.Fatalf("the served device's state after up into the run: %v, want it in place", err)
	}
}

// testRecordingKey is a team recording key the key store accepts.
func testRecordingKey(t *testing.T) string {
	t.Helper()
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// up writes the enrolled session CA keys after the credential is saved. A key
// store failure only warns: the credential stays saved and enrolment
// completes. Only a ticket_keys.json it cannot read gets the file remedy.
func TestUpWritesTheEnrolledTicketKeysAndWarnsWhenItCannot(t *testing.T) {
	usable := identity.DeviceKeys{
		SigningRoot:  "1N81LwA_YLKU5bnQ6BkB4tG7InMEtw3c1PTMXFBCZmw",
		TicketKeys:   []identity.TicketKey{{KID: "k1", PublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))}},
		RecordingKey: testRecordingKey(t),
	}
	unusable := identity.DeviceKeys{TicketKeys: []identity.TicketKey{{KID: "K!"}}}
	const remedy = "Make it owner-only and the next key fetch or renewal writes it; if it is malformed, owned by another user or not a regular file, remove it, " + errcode.NewJoinCommand + " and enrol the device again"
	for _, c := range []struct {
		name     string
		set      identity.DeviceKeys
		existing string
		warns    bool
		remedy   bool
	}{
		{name: "absent file", set: usable},
		{name: "unreadable file", set: usable, existing: `{"keys":[{"kid":"K!","public_key":""}]}`, warns: true, remedy: true},
		{name: "unusable API set", set: unusable, warns: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := &fakeManager{installed: true, mainPID: os.Getpid()}
			holdRun(t, asRoot(t, m))
			ref := deviceRef("factory.gw-01")
			fakeEnrol(t, ref)
			enrolDevice = func(*identity.Client, context.Context, string, time.Duration, identity.RetryNotice) (*identity.Material, error) {
				return &identity.Material{DeviceKeys: &c.set}, nil
			}
			saves := 0
			var store *identity.Store
			saveIssued = func(s *identity.Store, _ context.Context, _ identity.Material) (identity.Ref, error) {
				saves++
				store = s
				if err := os.MkdirAll(s.Dir(ref), 0o700); err != nil {
					return identity.Ref{}, err
				}
				if c.existing != "" {
					return ref, security.WritePrivateFileAtomic(filepath.Join(s.Dir(ref), "ticket_keys.json"), []byte(c.existing))
				}
				return ref, nil
			}

			var err error
			stderr := captureStderr(t, func() { err = runUp("test", upArgs) })
			if err != nil {
				t.Fatalf("up: %v", err)
			}
			if saves != 1 {
				t.Fatalf("credential saves = %d, want 1", saves)
			}
			warned := strings.Contains(stderr, "session keys were not saved to "+filepath.Join(store.Dir(ref), "ticket_keys.json"))
			if gaveRemedy := strings.Contains(stderr, remedy); warned != c.warns || gaveRemedy != c.remedy {
				t.Fatalf("warned = %v, remedy = %v, want %v and %v; stderr:\n%s", warned, gaveRemedy, c.warns, c.remedy, stderr)
			}
			if c.warns {
				return
			}
			keys, err := (&identity.Store{Root: store.Root}).TicketKeys(ref)
			if err != nil {
				t.Fatal(err)
			}
			if err := keys.Load(); err != nil {
				t.Fatal(err)
			}
			if _, ok := keys.Lookup("k1"); !ok {
				t.Fatal("the enrolled session CA key was not stored")
			}
		})
	}
}

// An install failure after the spend keeps the credential and the config
// and names the token-free remedy.
func TestInstallFailureAfterTheSpendNamesServiceInstall(t *testing.T) {
	m := &fakeManager{installErr: errors.New("systemctl restart failed")}
	file := asRoot(t, m)
	ref := deviceRef("factory.gw-01")
	calls := fakeEnrol(t, ref)
	err := runUp("test", upArgs)
	if err == nil || !strings.Contains(errcode.Verbose(err), serviceInstallCommand) || strings.Contains(errcode.Verbose(err), joinTokenSpent) {
		t.Fatalf("up = %v, want the service install remedy and no spent-token remedy", err)
	}
	if *calls != 1 || m.installs != 1 {
		t.Fatalf("enrolments %d, installs %d, want 1 and 1", *calls, m.installs)
	}
	if devices := reload(t, file); len(devices) != 1 || devices[0].Identity != ref {
		t.Fatalf("config = %+v, want the enrolled device", devices)
	}
}

func TestServiceCommandsElevate(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	privilegedProcess = func() bool { return false }
	reqs := stubElevation(t, nil)
	for _, args := range [][]string{{"install"}, {"upgrade"}, {"uninstall", "--purge"}} {
		*reqs = nil
		if err := runService("test", args); err != nil {
			t.Fatalf("non-root service %v = %v", args, err)
		}
		want := "service " + strings.Join(args, " ")
		if len(*reqs) != 1 || strings.Join((*reqs)[0].Command, " ") != want || (*reqs)[0].Token != "" {
			t.Fatalf("non-root service %v elevated %+v; want %q", args, *reqs, want)
		}
	}
	if m.installs+m.uninstalls+len(m.upgrades) != 0 {
		t.Fatal("a non-root service command reached the service manager")
	}
	*reqs = nil
	if err := runService("test", []string{"install", "--bogus"}); err == nil || len(*reqs) != 0 {
		t.Fatalf("service install --bogus = %v, elevated %d times; want a usage error first", err, len(*reqs))
	}
	setElevation(t, &fakeElevated{})
	if err := runService("test", []string{"install"}); !errors.Is(err, config.ErrSystemNotRoot) {
		t.Fatalf("service install in a non-root elevated child = %v, want ErrSystemNotRoot", err)
	}
}

// service upgrade brings back a missing service that up or service install asked
// for. Without a device it places the copy alone. It does nothing when no
// service was asked for, and the package hook never does.
func TestServiceUpgradeConvergesARecordedInstall(t *testing.T) {
	m := &fakeManager{}
	file := asRoot(t, m)
	placed := 0
	placeServiceBinary = func(_ context.Context, version string, _ service.Manager, _ bool) (selfinstall.Placement, error) {
		placed++
		exe, err := runningExecutable()
		return selfinstall.Placement{Exe: exe, Version: version, Replaced: true}, err
	}
	if err := runService("test", []string{"upgrade"}); err != nil || placed != 0 || m.installs != 0 {
		t.Fatalf("no service asked for: %v, %d placements, %d installs; want nothing done", err, placed, m.installs)
	}
	serviceIntended = func() (bool, error) { return true, nil }
	if err := runService("test", []string{"upgrade"}); err != nil || placed != 1 || m.installs != 0 {
		t.Fatalf("service asked for, no device: %v, %d placements, %d installs; want the copy placed and no service", err, placed, m.installs)
	}
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	placed = 0
	if err := runService("test", []string{"upgrade"}); err != nil || placed != 1 || m.installs != 1 {
		t.Fatalf("service asked for and a device: %v, %d placements, %d installs; want one of each", err, placed, m.installs)
	}
	placed, m.installs = 0, 0
	if err := upgradeService(currentInvoker(true), "test", true); err != nil || placed != 0 || m.installs != 0 {
		t.Fatalf("package hook: %v, %d placements, %d installs; want nothing done", err, placed, m.installs)
	}
}

func TestServiceInstall(t *testing.T) {
	m := &fakeManager{}
	file := asRoot(t, m)
	if err := runService("test", []string{"install"}); !errors.Is(err, errNoDevice) || m.installs != 0 {
		t.Fatalf("install with no device = %v (installs %d), want errNoDevice", err, m.installs)
	}
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: deviceRef("factory.gw-01")}}}, deviceRef("factory.gw-01")); err != nil {
		t.Fatal(err)
	}
	checkServiceBinary = func(string) error { return security.ErrUnsafeExecutable }
	if err := runService("test", []string{"install"}); !errors.Is(err, security.ErrUnsafeExecutable) || m.installs != 0 {
		t.Fatalf("install with an unsafe binary = %v (installs %d)", err, m.installs)
	}
	checkServiceBinary = func(string) error { return nil }
	release, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := runService("test", []string{"install"}); !errors.Is(err, config.ErrRunLocked) || m.installs != 0 {
		t.Fatalf("install while a manual run holds run.lock = %v (installs %d), want ErrRunLocked", err, m.installs)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err := runService("test", []string{"install"}); err != nil || m.installs != 1 {
		t.Fatalf("install = %v (installs %d), want one install", err, m.installs)
	}
}

func TestServiceUninstallWithNothingToRemoveExitsZero(t *testing.T) {
	asRoot(t, &fakeManager{uninstallErr: service.ErrNotInstalled})
	if err := runService("test", []string{"uninstall"}); err != nil {
		t.Fatalf("uninstall with no service = %v, want nil", err)
	}
	asRoot(t, nil)
	newServiceManager = func() (service.Manager, error) { return nil, service.ErrUnsupported }
	if err := runService("test", []string{"uninstall"}); err != nil {
		t.Fatalf("uninstall with no service manager = %v, want nil", err)
	}
}

// keptManager is a fakeManager whose uninstall leaves administrator files.
type keptManager struct {
	*fakeManager
	kept    []string
	keptErr error
}

func (k keptManager) KeptOverrides() ([]string, error) { return k.kept, k.keptErr }

// Uninstall lists the administrator files systemd still loads and does not
// claim the service is gone; failing to list them, it changes nothing.
func TestServiceUninstallListsKeptAdministratorFiles(t *testing.T) {
	copyPath := "/etc/systemd/system/localport-device.service"
	m := &fakeManager{}
	asRoot(t, m)
	newServiceManager = func() (service.Manager, error) { return keptManager{fakeManager: m, kept: []string{copyPath}}, nil }
	var err error
	out := captureStderr(t, func() { err = runService("test", []string{"uninstall"}) })
	if err != nil || m.uninstalls != 1 {
		t.Fatalf("uninstall = %v (uninstalls %d)", err, m.uninstalls)
	}
	if !strings.Contains(out, copyPath) || !strings.Contains(out, "systemctl daemon-reload") || strings.Contains(out, "stopped and uninstalled") {
		t.Fatalf("uninstall output = %q, want the kept file and its remedy without a removal claim", out)
	}

	failing := &fakeManager{}
	asRoot(t, failing)
	readErr := errors.New("read failed")
	newServiceManager = func() (service.Manager, error) { return keptManager{fakeManager: failing, keptErr: readErr}, nil }
	if err := runService("test", []string{"uninstall"}); !errors.Is(err, readErr) || failing.uninstalls != 0 {
		t.Fatalf("uninstall with an unreadable /etc = %v (uninstalls %d), want the error before Uninstall", err, failing.uninstalls)
	}
}

// writeDevices fills the config directory with a config, a credential and
// the lock file.
func writeDevices(t *testing.T, file config.LocalConfigFile) {
	t.Helper()
	ref := deviceRef("factory.gw-01")
	if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{{Identity: ref}}}, ref); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(file.Base, "identity", ref.Team, "device-factory.gw-01")
	if err := os.MkdirAll(cred, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cred, "key.pem"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeStopsAtAForeignDefinition(t *testing.T) {
	file := asRoot(t, &fakeManager{uninstallErr: service.ErrForeignUnit})
	writeDevices(t, file)
	if err := runService("test", []string{"uninstall", "--purge"}); !errors.Is(err, service.ErrForeignUnit) {
		t.Fatalf("uninstall --purge = %v, want ErrForeignUnit", err)
	}
	if _, err := os.Stat(file.Path); err != nil {
		t.Fatalf("the config was deleted despite the refusal: %v", err)
	}
}

// writeSpool puts a recording entry in the system agent state directory's
// spool and returns the spool directory path.
func writeSpool(t *testing.T) string {
	t.Helper()
	state, err := currentInvoker(true).agentState()
	if err != nil {
		t.Fatal(err)
	}
	_, spool, _ := state.Spool()
	entry := filepath.Join(spool, "11111111-1111-4111-8111-111111111111")
	if err := os.MkdirAll(entry, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entry, "meta.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return spool
}

func TestUninstallKeepsTheDevicesAndRecordingSpool(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	writeDevices(t, file)
	spool := writeSpool(t)
	if err := runService("test", []string{"uninstall"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file.Path, filepath.Join(file.Base, "identity"), filepath.Join(spool, "11111111-1111-4111-8111-111111111111", "meta.json")} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("uninstall without --purge deleted %s: %v", p, err)
		}
	}
}

func TestPurgeDeletesTheConfigDeviceCredentialsAndRecordingSpoolOnly(t *testing.T) {
	file := asRoot(t, &fakeManager{uninstallErr: service.ErrNotInstalled})
	writeDevices(t, file)
	writeSpool(t)
	other := filepath.Join(file.Base, "notes.txt")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A machine credential from setup shares the system store.
	machine := filepath.Join(file.Base, "identity", deviceRef("factory.gw-01").Team, "client-ci-runner")
	if err := os.MkdirAll(machine, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(machine, "key.pem"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runService("test", []string{"uninstall", "--purge"}); err != nil {
		t.Fatal(err)
	}
	// The lock files and the directory stay, so a concurrent command never
	// locks an unlinked file; anything else in the directory stays too.
	entries, err := os.ReadDir(file.Base)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{filepath.Base(file.LockPath()), "identity", "notes.txt", "run.lock", "state"}; err != nil || !slices.Equal(names, want) {
		t.Fatalf("directory after purge = %q, %v, want %q", names, err, want)
	}
	if state, err := os.ReadDir(systemStateDir(file.Base)); err != nil || len(state) != 0 {
		t.Fatalf("agent state directory after purge = %v, %v, want it empty", state, err)
	}
	if _, err := os.Stat(filepath.Join(machine, "key.pem")); err != nil {
		t.Fatalf("purge deleted the machine credential: %v", err)
	}
	devices, err := filepath.Glob(filepath.Join(file.Base, "identity", "*", "device-*"))
	if err != nil || len(devices) != 0 {
		t.Fatalf("device credentials after purge = %q, %v, want none", devices, err)
	}

	// A missing directory is not created.
	if err := os.RemoveAll(file.Base); err != nil {
		t.Fatal(err)
	}
	if err := runService("test", []string{"uninstall", "--purge"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file.Base); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("purge created %s: %v", file.Base, err)
	}
}

// --purge keeps the devices and refuses while our device service is installed
// or marked for deletion, our launcher definition is left, or run.lock is held.
func TestPurgeRefusals(t *testing.T) {
	for _, c := range []struct {
		name    string
		m       fakeManager
		holdRun bool
		want    error
	}{
		{name: "service still installed", m: fakeManager{installed: true}, want: errServiceInstalled},
		{name: "service marked for deletion", m: fakeManager{installed: true, installedErr: service.ErrMarkedForDelete}, want: service.ErrMarkedForDelete},
		{name: "launcher definition left", m: fakeManager{statusOwned: true, uninstallErr: service.ErrNotInstalled}, want: errServiceInstalled},
		{name: "run.lock held", m: fakeManager{uninstallErr: service.ErrNotInstalled}, holdRun: true, want: config.ErrRunLocked},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := c.m
			file := asRoot(t, &m)
			writeDevices(t, file)
			if c.holdRun {
				holdRun(t, file)
			}
			if err := runService("test", []string{"uninstall", "--purge"}); !errors.Is(err, c.want) {
				t.Fatalf("uninstall --purge = %v, want %v", err, c.want)
			}
			if _, err := os.Stat(file.Path); err != nil {
				t.Fatalf("the config was deleted despite the refusal: %v", err)
			}
		})
	}
}

// A user-launched privileged run is refused at once while run.lock is held,
// naming the device service when it is installed; run --service waits, past
// the restart wait too (standby), and starts once the holder releases it;
// every privileged run re-checks the binary.
func TestPrivilegedRunHoldsRunLock(t *testing.T) {
	// run.lock records this process, here the service's main process, as holder.
	m := &fakeManager{installed: true, mainPID: os.Getpid()}
	file := asRoot(t, m)
	release, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	notRunning := func() { t.Error("a run refused by the binary check reported running") }
	err = runEnrolledDevices(context.Background(), "test", currentInvoker(false), false, true, false, func() {})
	if !errors.Is(err, config.ErrRunLocked) || !strings.Contains(errcode.Verbose(err), m.Name()) {
		t.Fatalf("run beside the holder = %v, want ErrRunLocked naming %s", err, m.Name())
	}
	var remedy *errcode.Remedy
	if !errors.As(err, &remedy) || !strings.Contains(remedy.Text, elevatedStop(m)) {
		t.Fatalf("run beside the holder = %v, want a remedy giving the stop command %q", err, elevatedStop(m))
	}
	// A service standing by beside a foreground run is not blamed.
	m.mainPID = os.Getpid() + 1
	err = runEnrolledDevices(context.Background(), "test", currentInvoker(false), false, true, false, func() {})
	if !errors.As(err, &remedy) || remedy.Text != runLockedRemedy {
		t.Fatalf("run beside a foreground holder with the service standing by = %v, want the remedy %q", err, runLockedRemedy)
	}
	m.mainPID = os.Getpid()

	time.AfterFunc(300*time.Millisecond, func() { _ = release() })
	started := false
	err = runEnrolledDevices(context.Background(), "test", currentInvoker(true), true, true, false, func() { started = true })
	if errors.Is(err, config.ErrRunLocked) || !started {
		t.Fatalf("run --service after the holder released = %v (started %v), want it past the lock", err, started)
	}

	// A stop request cancels the context, which ends the wait; running was
	// reported before it, so the Windows service accepts that Stop.
	held, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	started = false
	err = runEnrolledDevices(ctx, "test", currentInvoker(true), true, true, false, func() { started = true })
	if !errors.Is(err, context.Canceled) || !started {
		t.Fatalf("run --service stopped during the wait = %v (started %v), want context.Canceled after running", err, started)
	}

	// A holder past the restart wait is a foreground run: the service stands
	// by and takes the devices over when that run releases the lock.
	serviceRunLockWait = 100 * time.Millisecond
	t.Cleanup(func() { serviceRunLockWait = 30 * time.Second })
	time.AfterFunc(700*time.Millisecond, func() { _ = held() })
	start := time.Now()
	err = runEnrolledDevices(context.Background(), "test", currentInvoker(true), true, true, false, func() {})
	if errors.Is(err, config.ErrRunLocked) || time.Since(start) < 700*time.Millisecond {
		t.Fatalf("run --service beside a foreground run = %v after %v, want it past the lock once the run released it", err, time.Since(start))
	}

	checkServiceBinary = func(string) error { return security.ErrUnsafeExecutable }
	for _, asService := range []bool{false, true} {
		if err := runEnrolledDevices(context.Background(), "test", currentInvoker(false), asService, true, false, notRunning); !errors.Is(err, security.ErrUnsafeExecutable) {
			t.Fatalf("run (service %v) with an unsafe binary = %v, want ErrUnsafeExecutable", asService, err)
		}
	}
}

// A privileged foreground run binds its control endpoint only while it holds
// run.lock: a run refused the lock never binds it, and a run past the lock
// binds it with the lock held.
func TestForegroundRunListensOnlyWithTheRunLock(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	prev := listenControl
	t.Cleanup(func() { listenControl = prev })
	listened, heldWhileListening := 0, false
	refused := errors.New("stop after the bind")
	listenControl = func() (*launcher.ControlListener, error) {
		listened++
		_, err := config.LockRun(file, 0)
		heldWhileListening = errors.Is(err, config.ErrRunLocked)
		return nil, refused
	}

	release, err := config.LockRun(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := runEnrolledDevices(context.Background(), "test", currentInvoker(false), false, true, false, func() {}); !errors.Is(err, config.ErrRunLocked) || listened != 0 {
		t.Fatalf("run refused run.lock = %v, binds %d; want ErrRunLocked and no bind", err, listened)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err := runEnrolledDevices(context.Background(), "test", currentInvoker(false), false, true, false, func() {}); !errors.Is(err, refused) || listened != 1 || !heldWhileListening {
		t.Fatalf("run past run.lock = %v, binds %d, lock held while binding %v; want the bind with the lock held", err, listened, heldWhileListening)
	}
}

func TestPurgeFailureIsStoreNotPurged(t *testing.T) {
	m := fakeManager{uninstallErr: service.ErrNotInstalled}
	file := asRoot(t, &m)
	writeDevices(t, file)
	// A non-empty directory in place of the config cannot be removed.
	if err := os.Remove(file.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(file.Path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := runService("test", []string{"uninstall", "--purge"})
	if !errors.Is(err, errcode.New(errcode.StoreNotPurged)) {
		t.Fatalf("uninstall --purge = %v, want AG045", err)
	}
}

// placeAs makes the install step return p and err, and counts its calls.
func placeAs(p selfinstall.Placement, err error) *int {
	calls := 0
	placeServiceBinary = func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error) {
		calls++
		return p, err
	}
	return &calls
}

// up can leave a copy without a service or an intent when it is refused after
// the install step. service upgrade then replaces only the copy.
func TestServiceUpgradeReplacesARecordedCopyAlone(t *testing.T) {
	m := &fakeManager{}
	asRoot(t, m)
	serviceIntended = func() (bool, error) { return false, nil }
	prevVersion := installedVersion
	t.Cleanup(func() { installedVersion = prevVersion })
	installedVersion = func() string { return "v1.0.0" }
	recorded := 0
	recordServiceIntent = func() error { recorded++; return nil }
	placed := placeAs(selfinstall.Placement{Exe: "/usr/local/bin/localport", Version: "v1.2.0", Replaced: true}, nil)
	if err := runService("test", []string{"upgrade"}); err != nil || *placed != 1 || m.installs != 0 || recorded != 0 {
		t.Fatalf("service upgrade = %v, %d placements, %d installs, intent recorded %d times; want the copy alone", err, *placed, m.installs, recorded)
	}
	installedVersion = func() string { return "" }
	if err := runService("test", []string{"upgrade"}); err != nil || *placed != 1 {
		t.Fatalf("service upgrade with nothing recorded = %v, %d placements; want none", err, *placed)
	}
}

// service upgrade on a system without a supported service manager says so
// with its code, not that no service is installed, and changes nothing.
func TestServiceUpgradeNamesAnUnsupportedServiceManager(t *testing.T) {
	prev := newServiceManager
	t.Cleanup(func() { newServiceManager = prev })
	newServiceManager = func() (service.Manager, error) { return nil, service.ErrUnsupported }
	var err error
	out := captureStderr(t, func() { _, err = upgradeDeviceService(currentInvoker(true), "test", false) })
	if err != nil || !strings.Contains(out, "[AG043]") || strings.Contains(out, "no device service is installed") {
		t.Fatalf("upgrade = %v, printed %q; want the AG043 text", err, out)
	}
}

// up enrols without the service lock. It then installs the service only if the
// device, the binary and the intent are unchanged and no package was installed.
func TestServiceInstallAfterTheEnrolmentChecksAgain(t *testing.T) {
	ref := deviceRef("factory.gw-01")
	gone := errcode.New(errcode.DeviceNotFound)
	for name, c := range map[string]struct {
		device config.LocalDevice
		change func(exe string) error
		want   error
	}{
		"unchanged":       {config.LocalDevice{Identity: ref}, func(string) error { return nil }, nil},
		"device removed":  {config.LocalDevice{Identity: deviceRef("factory.gw-02")}, func(string) error { return nil }, gone},
		"being removed":   {config.LocalDevice{Identity: ref, Removing: true}, func(string) error { return nil }, gone},
		"binary replaced": {config.LocalDevice{Identity: ref}, func(exe string) error { return os.WriteFile(exe, []byte("v2"), 0o755) }, errInstallChanged},
		"binary removed":  {config.LocalDevice{Identity: ref}, os.Remove, errInstallChanged},
		"uninstalled": {config.LocalDevice{Identity: ref}, func(string) error {
			serviceIntended = func() (bool, error) { return false, nil }
			return nil
		}, errInstallChanged},
		"package installed": {config.LocalDevice{Identity: ref}, func(string) error {
			newServiceManager = func() (service.Manager, error) { return &fakeManager{checkErr: service.ErrOtherInstall}, nil }
			return nil
		}, service.ErrOtherInstall},
		"service manager gone": {config.LocalDevice{Identity: ref}, func(string) error {
			newServiceManager = func() (service.Manager, error) { return nil, service.ErrUnsupported }
			return nil
		}, service.ErrUnsupported},
	} {
		m := &fakeManager{}
		file := asRoot(t, m)
		exe := filepath.Join(t.TempDir(), "localport")
		if err := os.WriteFile(exe, []byte("v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		placeServiceBinary = func(context.Context, string, service.Manager, bool) (selfinstall.Placement, error) {
			return selfinstall.Placement{Exe: exe, Version: "v1.0.0"}, nil
		}
		if err := config.WriteLocal(file, &config.LocalConfig{Devices: []config.LocalDevice{c.device}}, c.device.Identity); err != nil {
			t.Fatal(err)
		}
		s, err := prepareService(file, "v1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		if err := c.change(exe); err != nil {
			t.Fatal(err)
		}
		want := 0
		if c.want == nil {
			want = 1
		}
		if err := s.install(ref); !errors.Is(err, c.want) || m.installs != want {
			t.Errorf("%s: install = %v, %d installs; want %v and %d", name, err, m.installs, c.want, want)
		}
		if s.manager == nil {
			t.Errorf("%s: no manager left for the error text of up", name)
		}
	}
}
