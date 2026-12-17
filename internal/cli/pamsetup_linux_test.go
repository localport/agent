package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/pamservice"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/testroot"
)

// pamHost points pamRoot at a host with /etc/pam.d and returns the system
// config file of a device directory beside it.
func pamHost(t *testing.T) config.LocalConfigFile {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/pam.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := pamRoot
	pamRoot = root
	t.Cleanup(func() { pamRoot = prev })
	dir := t.TempDir()
	return config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir, System: true}
}

// The PAM step runs under the service-definition lock: while another setup
// step holds it, nothing is written and the step refuses with AG091 past its
// wait; once released it writes the file and its record. A caller already
// holding the lock writes without taking it again.
func TestSetupStepPAMWriteHoldsTheServiceLock(t *testing.T) {
	file := pamHost(t)
	path := filepath.Join(pamRoot, pamservice.ServiceFile)
	record := filepath.Join(filepath.Dir(file.Path), pamservice.RecordName)
	unlock, err := lockServiceDefinitions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	prevWait := serviceConfigLockWait
	t.Cleanup(func() { serviceConfigLockWait = prevWait })
	serviceConfigLockWait = 0
	if err := readySessionPAMLocked(context.Background(), file, false); !errors.Is(err, errServiceConfigBusy) {
		t.Fatalf("PAM step beside a lock holder = %v, want AG091", err)
	}
	for _, p := range []string{path, record} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s written beside a lock holder: %v", p, err)
		}
	}
	// The holder itself writes.
	if err := readySessionPAMLocked(context.Background(), file, true); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := readySessionPAMLocked(context.Background(), file, false); err != nil {
		t.Fatalf("PAM step after the release = %v", err)
	}
	for _, p := range []string{path, record} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("%s not written after the release: %v", p, err)
		}
	}
}

// A failed PAM step is a warning naming the file, the error and AG185, with
// the file's content; the setup step succeeds and records nothing. A
// directory in the file's place fails it for root too.
func TestFailedPAMWriteWarnsAndContinues(t *testing.T) {
	file := pamHost(t)
	if err := os.Mkdir(filepath.Join(pamRoot, pamservice.ServiceFile), 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStderr(t, func() { err = readySessionPAM(file) })
	if err != nil {
		t.Fatalf("readySessionPAM = %v, want a warning only", err)
	}
	for _, want := range []string{"warning:", filepath.Join(pamRoot, pamservice.ServiceFile), "is a directory", string(errcode.PAMServiceMissing), "pam_unix.so"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning %q lacks %q", out, want)
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(file.Path), pamservice.RecordName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record written after a failed write: %v", err)
	}
}

// A failure that leaves the service file in place (here the .new beside an
// edited file) warns with that failure and no AG185: the service is defined.
func TestFailedStepWithTheServiceInPlaceWarnsWithoutTheMissingCode(t *testing.T) {
	file := pamHost(t)
	path := filepath.Join(pamRoot, pamservice.ServiceFile)
	if err := os.WriteFile(path, []byte("#%PAM-1.0\n# edited on this host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(file.Path), pamservice.RecordName), []byte("0000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".new", 0o755); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStderr(t, func() { err = readySessionPAM(file) })
	if err != nil {
		t.Fatalf("readySessionPAM = %v, want a warning only", err)
	}
	if !strings.Contains(out, "warning: "+path) || strings.Contains(out, string(errcode.PAMServiceMissing)) || strings.Contains(out, "was not written") {
		t.Fatalf("warning %q: want the failure on %s without AG185", out, path)
	}
}

// A symlinked service file is defined as sessions resolve it: a failed step
// beside it warns without AG185.
func TestFailedStepWithASymlinkedServiceWarnsWithoutTheMissingCode(t *testing.T) {
	file := pamHost(t)
	path := filepath.Join(pamRoot, pamservice.ServiceFile)
	target := filepath.Join(pamRoot, "usr/share/localport-pam")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("#%PAM-1.0\n# kept elsewhere on this host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Relative, so it resolves under the test root as on a host.
	if err := os.Symlink("../../usr/share/localport-pam", path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(file.Path), pamservice.RecordName), []byte("0000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".new", 0o755); err != nil {
		t.Fatal(err)
	}
	out := captureStderr(t, func() { _ = readySessionPAM(file) })
	if !strings.Contains(out, "warning: "+path) || strings.Contains(out, string(errcode.PAMServiceMissing)) {
		t.Fatalf("warning %q: want the failure on %s without AG185", out, path)
	}
}

// An edited file is kept with a warning naming it and its .new.
func TestEditedPAMFileWarns(t *testing.T) {
	file := pamHost(t)
	if err := readySessionPAM(file); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(pamRoot, pamservice.ServiceFile)
	if err := os.WriteFile(path, []byte("edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := captureStderr(t, func() {
		if err := readySessionPAM(file); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "warning:") || !strings.Contains(out, path+".new") {
		t.Fatalf("warning %q does not name %s.new", out, path)
	}
}

// The agent-host image writes no service file: it opens the host's own.
func TestHostModeWritesNoPAMFile(t *testing.T) {
	file := pamHost(t)
	t.Setenv(hostmode.EnvVar, "1")
	if err := readySessionPAM(file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(pamRoot, pamservice.ServiceFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host mode wrote the service file: %v", err)
	}
}

// uninstall --purge removes both setup records and keeps the PAM file.
func TestPurgeRemovesTheSetupRecords(t *testing.T) {
	file := pamHost(t)
	if err := readySessionPAM(file); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(file.Path)
	if err := os.WriteFile(filepath.Join(dir, service.SocketDigestName), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeSetupRecords(file); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{service.SocketDigestName, pamservice.RecordName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s kept: %v", name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(pamRoot, pamservice.ServiceFile)); err != nil {
		t.Fatalf("the PAM file was removed: %v", err)
	}
	if err := removeSetupRecords(file); err != nil {
		t.Fatalf("second purge = %v, want missing records accepted", err)
	}
}

// On a host with no localport PAM service, as a binary install leaves it,
// the root setup step writes /etc/pam.d/localport from the template it
// chooses for the host, root-owned 0644, and records its SHA-256. The file
// stays for the root session tests that run next (make test-root-pam, CI
// test-root), which open PAM sessions through it.
func TestRootSystemLayoutWritesThePAMService(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root")
	}
	if os.Getenv(systemLayoutEnv) != "1" {
		t.Skip("set " + systemLayoutEnv + "=1 on a throwaway host: it creates the localport accounts and writes /etc/pam.d/localport")
	}
	if hasDir, err := hostmode.HasPAMDir("/"); err != nil {
		t.Fatal(err)
	} else if hostmode.Enabled() || !hasDir {
		testroot.Require(t, "a host with a PAM service directory, outside host mode")
	}
	if _, err := os.Lstat(pamservice.ServiceFile); !errors.Is(err, os.ErrNotExist) {
		testroot.Require(t, "a host without "+pamservice.ServiceFile)
	}
	dir := filepath.Join(t.TempDir(), security.DeviceDirName)
	file := config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir, System: true}
	prev := systemStateDir
	stateDir := filepath.Join(t.TempDir(), "localport")
	systemStateDir = func(string) string { return stateDir }
	t.Cleanup(func() { systemStateDir = prev })
	if err := prepareSystemLayout(context.Background(), file, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(pamservice.ServiceFile)
	if err != nil {
		t.Fatalf("the setup step wrote no service file: %v", err)
	}
	if want := pamservice.Choose("/"); !bytes.Equal(got, want) {
		t.Fatalf("%s =\n%s\nwant the template for this host:\n%s", pamservice.ServiceFile, got, want)
	}
	fi, err := os.Lstat(pamservice.ServiceFile)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); fi.Mode() != 0o644 || st.Uid != 0 || st.Gid != 0 {
		t.Fatalf("%s: mode %v owner %d:%d, want 0644 root:root", pamservice.ServiceFile, fi.Mode(), st.Uid, st.Gid)
	}
	record, err := security.ReadPrivateFile(filepath.Join(dir, pamservice.RecordName))
	if err != nil {
		t.Fatalf("no record of the written file: %v", err)
	}
	if sum := sha256.Sum256(got); strings.TrimSpace(string(record)) != hex.EncodeToString(sum[:]) {
		t.Fatalf("record %q, want the SHA-256 of the written file", record)
	}
}

// A root `run` from the command line writes a missing /etc/pam.d/localport
// and its record before it serves, the remedy AG185 names. The agent child is
// a stand-in that ends at once.
func TestRootRunWritesTheMissingPAMService(t *testing.T) {
	requirePAMServiceAbsent(t, "LOCALPORT_TEST_PAM_RUN")
	dir := filepath.Join(t.TempDir(), security.DeviceDirName)
	file := config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir, System: true}
	prevConfig, prevState, prevRoot := systemLocalConfig, systemStateDir, agentChildRoot
	stateDir := filepath.Join(t.TempDir(), "localport")
	t.Cleanup(func() { systemLocalConfig, systemStateDir, agentChildRoot = prevConfig, prevState, prevRoot })
	systemLocalConfig = func() (config.LocalConfigFile, error) { return file, nil }
	systemStateDir = func(string) string { return stateDir }
	agentChildRoot = func() bool { return true }
	setupStep := prepareSystemLayout
	relayedRunSeams(t, file, func([]*os.File) error { return nil })
	prepareSystemLayout = setupStep
	if err := New("test", "", "").Run([]string{"run"}); err != nil {
		t.Fatalf("root run = %v", err)
	}
	got, err := os.ReadFile(pamservice.ServiceFile)
	if err != nil {
		t.Fatalf("the root run wrote no service file: %v", err)
	}
	record, err := security.ReadPrivateFile(filepath.Join(dir, pamservice.RecordName))
	if err != nil {
		t.Fatalf("no record of the written file: %v", err)
	}
	if sum := sha256.Sum256(got); strings.TrimSpace(string(record)) != hex.EncodeToString(sum[:]) {
		t.Fatalf("record %q, want the SHA-256 of the written file", record)
	}
}

// requirePAMServiceAbsent gates the root tests that need a host with a PAM
// service directory and no localport service: env opts the host in, as the
// tests change /etc.
func requirePAMServiceAbsent(t *testing.T, env string) {
	t.Helper()
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root")
	}
	if os.Getenv(env) != "1" {
		t.Skip("set " + env + "=1 on a throwaway host without " + pamservice.ServiceFile)
	}
	if hasDir, err := hostmode.HasPAMDir("/"); err != nil {
		t.Fatal(err)
	} else if hostmode.Enabled() || !hasDir {
		testroot.Require(t, "a host with a PAM service directory, outside host mode")
	}
	if _, err := os.Lstat(pamservice.ServiceFile); !errors.Is(err, os.ErrNotExist) {
		testroot.Require(t, "a host without "+pamservice.ServiceFile)
	}
}

// With libpam loaded and no localport PAM service, the real session
// launcher (cmd/localport-session built with the pam tag) reports the
// pam_service_missing refusal in its status facts, and `localport status`
// prints it with AG185. The launcher refuses each session start through
// the same check (cmd/localport-session main.go pamServiceCheck).
func TestRootLauncherReportsAMissingPAMService(t *testing.T) {
	requirePAMServiceAbsent(t, "LOCALPORT_TEST_PAM_MISSING")
	if _, err := security.StatusGroupID(); err != nil {
		testroot.Require(t, "needs the status group "+security.StatusGroup+" (packaging/nfpm/postinstall.sh creates it): "+err.Error())
	}
	if _, err := os.Stat(launcher.StatusSocketPath); !errors.Is(err, os.ErrNotExist) {
		testroot.Require(t, "a host without a status endpoint at "+launcher.StatusSocketPath)
	}
	if err := os.MkdirAll(filepath.Dir(launcher.StatusSocketPath), 0o755); err != nil {
		t.Fatal(err)
	}
	reply := runLauncherStatus(t, "-tags", "pam")
	if !reply.Facts.Probe.PAM {
		t.Fatal("the pam build did not load libpam; the host needs libpam.so.0")
	}
	if !slices.ContainsFunc(reply.Facts.Probe.Refusals, func(r launcher.ProbeRefusal) bool { return r.Code == launcher.CodePAMServiceMissing }) {
		t.Fatalf("probe refusals %+v, want %s", reply.Facts.Probe.Refusals, launcher.CodePAMServiceMissing)
	}
	var out bytes.Buffer
	printLauncherFacts(&out, reply.Facts, nil, time.Now())
	if !strings.Contains(out.String(), "launcher   all sessions refused "+launcher.CodePAMServiceMissing+": ") || !strings.Contains(out.String(), string(errcode.PAMServiceMissing)) {
		t.Fatalf("status prints %q, want the %s refusal with %s", out.String(), launcher.CodePAMServiceMissing, errcode.PAMServiceMissing)
	}
}

// Where /etc/pam.d is read-only (an image's /etc), the root setup step
// warns with AG185 and the file it would write, records nothing, and the
// command goes on.
func TestRootSetupStepWarnsOnAReadOnlyPAMDirectory(t *testing.T) {
	requirePAMServiceAbsent(t, "LOCALPORT_TEST_PAM_READONLY")
	if f, err := os.CreateTemp(filepath.Dir(pamservice.ServiceFile), ".probe-"); err == nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		testroot.Require(t, "a read-only "+filepath.Dir(pamservice.ServiceFile))
	} else if !errors.Is(err, syscall.EROFS) {
		testroot.Require(t, "a read-only "+filepath.Dir(pamservice.ServiceFile)+": "+err.Error())
	}
	dir := filepath.Join(t.TempDir(), security.DeviceDirName)
	file := config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir, System: true}
	prev := systemStateDir
	stateDir := filepath.Join(t.TempDir(), "localport")
	systemStateDir = func(string) string { return stateDir }
	t.Cleanup(func() { systemStateDir = prev })
	var err error
	out := captureStderr(t, func() { err = prepareSystemLayout(context.Background(), file, false) })
	if err != nil {
		t.Fatalf("setup step on a read-only /etc/pam.d = %v, want a warning only", err)
	}
	for _, want := range []string{"warning:", string(errcode.PAMServiceMissing), pamservice.ServiceFile + " was not written", string(pamservice.Choose("/"))} {
		if !strings.Contains(out, want) {
			t.Errorf("warning %q lacks %q", out, want)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, pamservice.RecordName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record after a failed write: %v", err)
	}
}
