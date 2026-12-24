package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// fakeInstallHost is a machine with two services of ours, an uninstall entry and
// a machine Path. A localport.exe reports its file content as its release.
type fakeInstallHost struct {
	dirErr  error
	lockErr error
	locked  bool

	// definition is what the snapshot records and restore writes back.
	definition string
	existed    bool
	stops      int
	running    []string
	deleted    int
	restores   int

	key        json.RawMessage
	path       string
	expandable bool
	broadcasts int
	queued     []string
	warnings   []string
	// programPath is the service program each restore maps through
	// programAt, recording the result in programsSeen.
	programPath  string
	programsSeen []string

	// fail holds the failing operations, by the names the methods check. key
	// fails every entry restore, keydelete only one that deletes the entry, and
	// unsafeprogram makes restoreServices delete the services.
	fail    map[string]bool
	foreign []string
	// onKeyWrite runs after a successful uninstall entry write.
	onKeyWrite func()
}

var errInjected = errors.New("injected failure")

func (f *fakeInstallHost) failing(op string) error {
	if f.fail[op] {
		return errInjected
	}
	return nil
}

func (f *fakeInstallHost) prepareInstallDir(string) error { return f.dirErr }
func (f *fakeInstallHost) checkInstallDir(string) error   { return f.dirErr }
func (f *fakeInstallHost) lockServiceConfig(context.Context) (func(), error) {
	if f.lockErr != nil {
		return nil, f.lockErr
	}
	f.locked = true
	return func() { f.locked = false }, nil
}
func (f *fakeInstallHost) versionOf(_ context.Context, exe string) string {
	raw, _ := os.ReadFile(exe)
	return string(raw)
}
func (f *fakeInstallHost) snapshotServices() (json.RawMessage, []string, bool, error) {
	raw, _ := json.Marshal(f.definition)
	return raw, slices.Clone(f.running), f.existed, f.failing("snapshot")
}
func (f *fakeInstallHost) stopServices(context.Context) ([]string, error) {
	f.stops++
	if err := f.failing("stop"); err != nil {
		return nil, err
	}
	stopped := f.running
	f.running = nil
	return stopped, nil
}
func (f *fakeInstallHost) startServices(_ context.Context, raw json.RawMessage, names []string) error {
	if err := f.failing("start"); err != nil {
		return err
	}
	var recorded string
	if err := json.Unmarshal(raw, &recorded); err != nil {
		return err
	}
	for _, n := range names {
		if !slices.Contains(f.running, n) {
			f.running = append(f.running, n)
		}
	}
	return nil
}
func (f *fakeInstallHost) restoreServices(_ context.Context, raw json.RawMessage, programAt func(string) string) ([]string, error) {
	if f.programPath != "" {
		f.programsSeen = append(f.programsSeen, programAt(f.programPath))
	}
	f.restores++
	if err := f.failing("restore"); err != nil {
		return nil, err
	}
	f.running = nil
	if f.fail["unsafeprogram"] {
		// The recorded program fails the binary rule: deleted, not restored.
		f.definition, f.existed = "", false
		return slices.Clone(bothServices), nil
	}
	return nil, json.Unmarshal(raw, &f.definition)
}
func (f *fakeInstallHost) rewriteServices(_ context.Context, exe string) error {
	// Changed even on failure, as when the second of the two services fails.
	f.definition = "new:" + exe
	return f.failing("rewrite")
}
func (f *fakeInstallHost) deleteServices(context.Context) error {
	if err := f.failing("delete"); err != nil {
		return err
	}
	f.deleted++
	f.definition, f.existed, f.running = "", false, nil
	return nil
}
func (f *fakeInstallHost) foreignServicesIn(string) ([]string, error) {
	return f.foreign, f.failing("foreign")
}
func (f *fakeInstallHost) entryVersion() (string, error) {
	var v string
	if f.key != nil {
		_ = json.Unmarshal(f.key, &v)
	}
	return v, nil
}
func (f *fakeInstallHost) readUninstallKey() (json.RawMessage, error) { return f.key, nil }
func (f *fakeInstallHost) restoreUninstallKey(raw json.RawMessage) error {
	if err := f.failing("key"); err != nil {
		return err
	}
	if raw == nil && f.fail["keydelete"] {
		return errInjected
	}
	f.key = raw
	return nil
}
func (f *fakeInstallHost) writeUninstallKey(_, version string, _ uint32) error {
	if err := f.failing("keywrite"); err != nil {
		return err
	}
	f.key = json.RawMessage(`"` + version + `"`)
	if f.onKeyWrite != nil {
		f.onKeyWrite()
	}
	return nil
}
func (f *fakeInstallHost) readPath() (string, bool, error) { return f.path, f.expandable, nil }
func (f *fakeInstallHost) writePath(v string, expandable bool) error {
	if err := f.failing("path"); err != nil {
		return err
	}
	f.path, f.expandable = v, expandable
	return nil
}
func (f *fakeInstallHost) broadcastEnvironment() error { f.broadcasts++; return nil }
func (f *fakeInstallHost) expand(s string) string {
	return strings.ReplaceAll(s, "%SystemRoot%", `C:\Windows`)
}
func (f *fakeInstallHost) deleteAtReboot(p string) error { f.queued = append(f.queued, p); return nil }
func (f *fakeInstallHost) warn(msg string)               { f.warnings = append(f.warnings, msg) }

var bothServices = []string{"localport-session", "localport-device"}

const (
	release1 = "v1.0.0"
	release2 = "v2.0.0"
)

// installedHost is a machine running release1 from dir with both services up.
func installedHost(t *testing.T) (*fakeInstallHost, string) {
	t.Helper()
	dir := t.TempDir()
	writeExe(t, filepath.Join(dir, productExe), release1)
	return &fakeInstallHost{
		definition: "v1", existed: true, running: slices.Clone(bothServices),
		key: json.RawMessage(`"1.0.0"`), path: `C:\Windows;` + dir, expandable: true,
		fail: map[string]bool{},
	}, dir
}

func writeExe(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// installFrom installs release from a downloaded file, as up does.
func installFrom(t *testing.T, h *fakeInstallHost, dir, release string) (bool, error) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "download.exe")
	writeExe(t, src, release)
	unlock, err := lockAndRecover(context.Background(), h, dir)
	if err != nil {
		return false, err
	}
	defer unlock()
	return installRelease(context.Background(), h, dir, release, src)
}

func uninstallFrom(h *fakeInstallHost, dir string) error {
	unlock, err := lockAndRecover(context.Background(), h, dir)
	if err != nil {
		return err
	}
	defer unlock()
	return uninstallRelease(context.Background(), h, dir)
}

func installedExe(dir string) string {
	raw, _ := os.ReadFile(filepath.Join(dir, productExe))
	return string(raw)
}

func assertNoTransaction(t *testing.T, dir string) {
	t.Helper()
	if entries, _ := os.ReadDir(filepath.Join(dir, txnRoot)); len(entries) != 0 {
		t.Fatalf("transaction directories left: %v", entries)
	}
}

// An unsafe directory or a busy lock refuses the install before any change.
func TestSystemInstallRefuses(t *testing.T) {
	h, dir := installedHost(t)
	h.dirErr = errors.New("Users can add files")
	if _, err := installFrom(t, h, dir, release2); !errors.Is(err, errInstallDirUnsafe) || !errors.Is(err, h.dirErr) || h.locked {
		t.Fatalf("install = %v (locked %v), want errInstallDirUnsafe", err, h.locked)
	}
	h.dirErr, h.lockErr = nil, errServiceConfigBusy.With(nil, "held")
	if _, err := installFrom(t, h, dir, release2); !errors.Is(err, errServiceConfigBusy) {
		t.Fatalf("install with the lock held = %v", err)
	}
	if installedExe(dir) != release1 || h.stops != 0 {
		t.Fatal("a refused install changed the machine")
	}
	assertNoTransaction(t, dir)
}

// An upgrade replaces localport.exe, updates the uninstall entry and the service
// definitions, and restarts the running services. Path has the directory
// already and stays as it is.
func TestSystemInstallUpgrades(t *testing.T) {
	h, dir := installedHost(t)
	h.running = []string{"localport-device"}
	replaced, err := installFrom(t, h, dir, release2)
	if err != nil || !replaced {
		t.Fatalf("install = %v, %v", replaced, err)
	}
	exe := filepath.Join(dir, productExe)
	if installedExe(dir) != release2 || h.definition != "new:"+exe || !slices.Equal(h.running, []string{"localport-device"}) {
		t.Fatalf("localport.exe %q, definition %q, running %v", installedExe(dir), h.definition, h.running)
	}
	if string(h.key) != `"2.0.0"` || h.path != `C:\Windows;`+dir || h.broadcasts != 0 {
		t.Fatalf("key %s, path %q, broadcasts %d", h.key, h.path, h.broadcasts)
	}
	assertNoTransaction(t, dir)
}

// A first install adds dir to Path, keeps the value's type, broadcasts the
// change once and registers no service.
func TestSystemFirstInstall(t *testing.T) {
	dir := t.TempDir()
	h := &fakeInstallHost{path: `C:\Tools`, fail: map[string]bool{}}
	if replaced, err := installFrom(t, h, dir, release2); err != nil || !replaced {
		t.Fatalf("install = %v, %v", replaced, err)
	}
	if h.path != `C:\Tools;`+dir || h.expandable || h.broadcasts != 1 || h.definition != "" || h.stops != 0 {
		t.Fatalf("path %q (expandable %v), broadcasts %d, definition %q", h.path, h.expandable, h.broadcasts, h.definition)
	}
	assertNoTransaction(t, dir)
}

// The same release changes nothing. An older one, also when an upgrade replaced
// the file it runs from, or another build of the same release is refused before
// a service stops. A localport.exe put in place by
// hand gets its uninstall entry, Path and service definitions.
func TestSystemInstallVersionRules(t *testing.T) {
	h, dir := installedHost(t)
	if replaced, err := installFrom(t, h, dir, release1); err != nil || replaced || h.stops != 0 {
		t.Fatalf("the same release = %v, %v, %d stops", replaced, err, h.stops)
	}
	if _, err := installFrom(t, h, dir, "v0.9.0"); !errors.Is(err, errcode.New(errcode.InstalledNewer)) || h.stops != 0 {
		t.Fatalf("an older release = %v, %d stops", err, h.stops)
	}
	src := filepath.Join(t.TempDir(), "other.exe")
	writeExe(t, src, "another build")
	if _, err := installRelease(context.Background(), h, dir, release1, src); !errors.Is(err, errcode.New(errcode.SameReleaseDiffers)) || h.stops != 0 {
		t.Fatalf("another build of the release = %v, %d stops", err, h.stops)
	}
	if _, err := installRelease(context.Background(), h, dir, "v0.9.0", filepath.Join(dir, productExe)); !errors.Is(err, errcode.New(errcode.InstalledNewer)) || h.stops != 0 {
		t.Fatalf("an older release whose file was upgraded = %v, %d stops", err, h.stops)
	}
	assertNoTransaction(t, dir)

	writeExe(t, filepath.Join(dir, productExe), release2)
	replaced, err := installRelease(context.Background(), h, dir, release2, filepath.Join(dir, productExe))
	if err != nil || !replaced || string(h.key) != `"2.0.0"` || installedExe(dir) != release2 || len(h.running) != 2 {
		t.Fatalf("a file placed by hand = %v, %v, key %s, running %v", replaced, err, h.key, h.running)
	}
}

// A failed action restores localport.exe, the uninstall entry, Path and the
// service definitions, and restarts the services it stopped.
func TestSystemInstallRollsBackEveryAction(t *testing.T) {
	for op, want := range map[string]error{
		"snapshot": errInstallNotCommitted, "stop": errServicesNotStopped, "keywrite": errUninstallEntryNotSet,
		"path": errMachinePathNotSet, "rewrite": errServicesNotRestored,
	} {
		t.Run(op, func(t *testing.T) {
			h, dir := installedHost(t)
			h.path = `C:\Windows` // so the install adds dir and its undo is exercised
			h.fail[op] = true
			if _, err := installFrom(t, h, dir, release2); !errors.Is(err, want) || errors.Is(err, errInstallMixed) {
				t.Fatalf("install = %v, want %v", err, want)
			}
			if installedExe(dir) != release1 || h.definition != "v1" || string(h.key) != `"1.0.0"` || h.path != `C:\Windows` {
				t.Fatalf("after rollback: localport.exe %q, definition %q, key %s, path %q", installedExe(dir), h.definition, h.key, h.path)
			}
			if !slices.Contains(h.running, "localport-device") {
				t.Fatalf("running after rollback = %v, want the services that ran", h.running)
			}
			assertNoTransaction(t, dir)
		})
	}
}

// openTxn is the directory of the one transaction in dir.
func openTxn(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, txnRoot))
	if err != nil || len(entries) != 1 {
		t.Fatalf("transactions = %v, %v, want one", entries, err)
	}
	return filepath.Join(dir, txnRoot, entries[0].Name())
}

// An unfinished rollback reports AG090 and keeps the journal. The next command
// retries it first.
func TestSystemRollbackFailureIsRetried(t *testing.T) {
	h, dir := installedHost(t)
	h.fail["rewrite"], h.fail["restore"] = true, true
	if _, err := installFrom(t, h, dir, release2); !errors.Is(err, errInstallMixed) || !errors.Is(err, errServicesNotRestored) {
		t.Fatalf("install = %v, want errInstallMixed and the failed action's errServicesNotRestored", err)
	}
	if !exists(filepath.Join(openTxn(t, dir), journalFile)) {
		t.Fatal("no journal after a failed rollback")
	}
	h.fail = map[string]bool{}
	unlock, err := lockAndRecover(context.Background(), h, dir)
	if err != nil || !h.locked {
		t.Fatalf("lockAndRecover = %v (locked %v)", err, h.locked)
	}
	unlock()
	if installedExe(dir) != release1 || h.definition != "v1" || !slices.Contains(h.running, "localport-device") {
		t.Fatalf("after the retried rollback: localport.exe %q, definition %q, running %v", installedExe(dir), h.definition, h.running)
	}
	assertNoTransaction(t, dir)
}

const testTxn = "00112233445566aa"

// writeJournal leaves dir as a run killed in phase would: localport.exe in the
// backup of testTxn and release2 in its place.
func writeJournal(t *testing.T, dir, phase string) {
	t.Helper()
	txnDir := filepath.Join(dir, txnRoot, testTxn)
	for _, d := range []string{"staging", "backup"} {
		if err := os.MkdirAll(filepath.Join(txnDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(dir, productExe)
	backup := filepath.Join(txnDir, "backup", productExe)
	if err := os.Rename(current, backup); err != nil {
		t.Fatal(err)
	}
	writeExe(t, current, release2)
	snap, _ := json.Marshal("v1")
	j := journal{Op: opInstall, Txn: testTxn, Phase: phase, Services: snap, Running: []string{"localport-device"}, Key: json.RawMessage(`"1.0.0"`), KeyFound: true,
		Actions: []txnAction{
			{Kind: actStop, Names: []string{"localport-device"}, Done: true},
			{Kind: actMove, From: current, To: backup, Done: true},
			{Kind: actMove, From: filepath.Join(txnDir, "staging", productExe), To: current, Done: true},
		}}
	raw, _ := json.Marshal(j)
	if err := os.WriteFile(filepath.Join(txnDir, journalFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// lockAndRecover resolves an interrupted transaction by its phase:
//
//	applying   rolled back
//	committed  finished
//	begun      dropped
func TestSystemLockRecoversAnInterruptedTransaction(t *testing.T) {
	for phase, want := range map[string]string{phaseApplying: release1, phaseCommitted: release2, phaseBegun: release2} {
		t.Run(phase, func(t *testing.T) {
			h, dir := installedHost(t)
			h.running = nil
			writeJournal(t, dir, phase)
			unlock, err := lockAndRecover(context.Background(), h, dir)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
			if got := installedExe(dir); got != want {
				t.Fatalf("localport.exe = %q, want %q", got, want)
			}
			if started := slices.Contains(h.running, "localport-device"); started != (phase == phaseApplying) {
				t.Fatalf("running = %v", h.running)
			}
			assertNoTransaction(t, dir)
		})
	}
}

// A backup Windows will not delete (an image still running) is queued for
// deletion at reboot and blocks nothing.
func TestSystemQueuesABackupItCannotDelete(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root deletes from a read-only directory")
	}
	h, dir := installedHost(t)
	var backup string
	// By now the install has moved its files; only the deletion is left.
	h.onKeyWrite = func() {
		backup = filepath.Join(openTxn(t, dir), "backup")
		if err := os.Chmod(backup, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(backup, 0o700) })
	}
	if _, err := installFrom(t, h, dir, release2); err != nil {
		t.Fatal(err)
	}
	if len(h.queued) == 0 || !strings.HasPrefix(h.queued[0], backup) {
		t.Fatalf("queued for reboot = %v, want the backups", h.queued)
	}
	h.onKeyWrite = nil
	if _, err := installFrom(t, h, dir, "v3.0.0"); err != nil || installedExe(dir) != "v3.0.0" {
		t.Fatalf("the next install with a queued backup = %v", err)
	}
}

// The stop step runs even when no service does: after a crash Windows may have a
// restart queued, which only the stop step's disable refuses.
func TestSystemStopsExistingServicesWithNoneRunning(t *testing.T) {
	for _, c := range []struct{ name, fail string }{{"upgrade", ""}, {"rolled back upgrade", "keywrite"}, {"rolled back upgrade after a failed rewrite", "rewrite"}, {"rolled back uninstall", "delete"}} {
		t.Run(c.name, func(t *testing.T) {
			h, dir := installedHost(t)
			h.running = nil
			h.fail[c.fail] = c.fail != ""
			var err error
			if c.fail == "delete" {
				err = uninstallFrom(h, dir)
			} else {
				_, err = installFrom(t, h, dir, release2)
			}
			if (err != nil) != (c.fail != "") {
				t.Fatalf("step = %v, want a failure %v", err, c.fail != "")
			}
			if h.stops != 1 || len(h.running) != 0 {
				t.Fatalf("stopServices ran %d times, running %v; want once and none started", h.stops, h.running)
			}
		})
	}
}

func TestSystemUninstall(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h, dir := installedHost(t)
		if err := uninstallFrom(h, dir); err != nil {
			t.Fatal(err)
		}
		if h.deleted != 1 || h.key != nil || h.path != `C:\Windows` || h.broadcasts != 1 {
			t.Fatalf("deleted %d, key %s, path %q, broadcasts %d", h.deleted, h.key, h.path, h.broadcasts)
		}
		if exists(dir) {
			t.Fatal("the empty install directory stays")
		}
	})
	t.Run("another file in the directory", func(t *testing.T) {
		h, dir := installedHost(t)
		notes := filepath.Join(dir, "notes.txt")
		writeExe(t, notes, "mine")
		if err := uninstallFrom(h, dir); err != nil || !exists(notes) || exists(filepath.Join(dir, productExe)) {
			t.Fatalf("uninstall = %v; want only localport.exe gone", err)
		}
	})
	t.Run("foreign", func(t *testing.T) {
		h, dir := installedHost(t)
		h.foreign = []string{"OtherSvc"}
		if err := uninstallFrom(h, dir); !errors.Is(err, errForeignServiceInDir) || h.deleted != 0 {
			t.Fatalf("uninstall = %v, deleted %d", err, h.deleted)
		}
	})
	for _, op := range []string{"delete", "path", "keydelete"} {
		t.Run("rollback after "+op, func(t *testing.T) {
			h, dir := installedHost(t)
			h.path = `C:\Windows;` + dir + `;C:\Tools`
			h.fail[op] = true
			if err := uninstallFrom(h, dir); !errors.Is(err, errUninstallNotPrepared) {
				t.Fatalf("uninstall = %v", err)
			}
			if installedExe(dir) != release1 || h.definition != "v1" || h.path != `C:\Windows;`+dir+`;C:\Tools` || string(h.key) != `"1.0.0"` {
				t.Fatalf("after rollback: localport.exe %q, definition %q, path %q, key %s", installedExe(dir), h.definition, h.path, h.key)
			}
			if !slices.Contains(h.running, "localport-device") {
				t.Fatalf("running after rollback = %v", h.running)
			}
			assertNoTransaction(t, dir)
		})
	}
}

// Path edits keep every other entry and the value's type, match case- and
// separator-insensitively and after expansion, and are idempotent.
func TestSystemPathEdits(t *testing.T) {
	expand := (&fakeInstallHost{}).expand
	dir := `C:\Program Files\Localport`
	long := strings.Repeat(`C:\x;`, 2000) + `%SystemRoot%\system32`
	for _, tc := range []struct{ name, op, before, after string }{
		{"add", "add", `%SystemRoot%\system32;C:\Tools`, `%SystemRoot%\system32;C:\Tools;` + dir},
		{"re-add", "add", `C:\Tools;` + strings.ToUpper(dir) + `\`, `C:\Tools;` + strings.ToUpper(dir) + `\`},
		{"add to empty", "add", ``, dir},
		{"add after trailing separator", "add", `C:\Tools;`, `C:\Tools;` + dir},
		{"remove", "remove", `C:\Tools;` + dir + `;%SystemRoot%`, `C:\Tools;%SystemRoot%`},
		{"remove absent", "remove", `C:\Tools`, `C:\Tools`},
		{"long value kept", "add", long, long + ";" + dir},
	} {
		got := pathWithout(tc.before, dir, expand)
		if tc.op == "add" {
			got = pathWith(tc.before, dir, expand)
		}
		if got != tc.after {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.after)
		}
	}
	// An entry that expands to the directory is the directory.
	if got := pathWith(`C:\Tools;%LP%`, dir, func(s string) string { return strings.ReplaceAll(s, "%LP%", dir) }); got != `C:\Tools;%LP%` {
		t.Fatalf("an entry expanding to the directory was added again: %q", got)
	}
}

// copyRelease fails when the file it wrote does not have the expected hash.
func TestCopyReleaseChecksWhatItWrote(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.exe")
	writeExe(t, src, release2)
	if err := copyRelease(src, filepath.Join(dir, "dst.exe"), "not the sum"); err == nil || !strings.Contains(err.Error(), "does not hold") {
		t.Fatalf("copyRelease = %v, want a content refusal", err)
	}
}

// The journal in an install directory writable by others is never read.
func TestSystemTrustsNoJournalInAnUnsafeDirectory(t *testing.T) {
	h, dir := installedHost(t)
	writeJournal(t, dir, phaseApplying)
	h.dirErr = errors.New("Users can add files")
	if _, err := lockAndRecover(context.Background(), h, dir); !errors.Is(err, errInstallDirUnsafe) || h.locked {
		t.Fatalf("lockAndRecover = %v (locked %v), want errInstallDirUnsafe", err, h.locked)
	}
	if h.restores != 0 || installedExe(dir) != release2 {
		t.Fatal("an untrusted journal was replayed")
	}
}

// A journal naming a path outside the install directory is refused, not replayed.
func TestSystemRefusesAJournalWithAForeignPath(t *testing.T) {
	h, dir := installedHost(t)
	writeJournal(t, dir, phaseApplying)
	path := filepath.Join(dir, txnRoot, testTxn, journalFile)
	raw, _ := os.ReadFile(path)
	var j journal
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	j.Actions[1].To = filepath.Join(t.TempDir(), "elsewhere")
	raw, _ = json.Marshal(j)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := lockAndRecover(context.Background(), h, dir); !errors.Is(err, errInstallMixed) || h.restores != 0 || h.locked {
		t.Fatalf("lockAndRecover = %v, restores %d; want a refusal before any replay", err, h.restores)
	}
}

// A file that cannot be deleted is moved aside under a leftover name in
// .localport-txn, freeing its transaction directory; the next recovery
// deletes the leftover once nothing holds it.
func TestSystemMovesAnUndeletableFileAside(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, txnRoot)
	held := filepath.Join(root, testTxn, "backup", productExe)
	if err := os.MkdirAll(filepath.Dir(held), 0o755); err != nil {
		t.Fatal(err)
	}
	writeExe(t, held, release1)
	leftover, err := moveAside(root, held)
	if err != nil || !strings.HasPrefix(filepath.Base(leftover), leftoverPrefix) || filepath.Dir(leftover) != root || exists(held) {
		t.Fatalf("moveAside = %q, %v", leftover, err)
	}
	if err := recoverTransactions(context.Background(), &fakeInstallHost{}, dir); err != nil {
		t.Fatal(err)
	}
	if exists(leftover) {
		t.Fatal("recovery kept a leftover nothing holds")
	}
}

// When the recorded service program is unsafe, the rollback deletes the services
// instead of restoring them. It finishes, but reports AG090 since the machine is
// not as it was.
func TestSystemRollbackRemovesAServiceWithAnUnsafeProgram(t *testing.T) {
	h, dir := installedHost(t)
	h.fail["rewrite"], h.fail["unsafeprogram"] = true, true
	h.programPath = filepath.Join(dir, productExe)
	_, err := installFrom(t, h, dir, release2)
	if !errors.Is(err, errInstallMixed) || !strings.Contains(err.Error(), "localport service install") {
		t.Fatalf("install = %v, want AG090 naming the remedy", err)
	}
	if h.existed || len(h.running) != 0 {
		t.Fatalf("services after rollback: existed %v, running %v; want removed and none started", h.existed, h.running)
	}
	// The restore checked the file the rollback puts back, the backup.
	if len(h.programsSeen) != 1 || filepath.Base(filepath.Dir(h.programsSeen[0])) != "backup" {
		t.Fatalf("restore checked %v, want the backup", h.programsSeen)
	}
	if installedExe(dir) != release1 {
		t.Fatalf("localport.exe after rollback = %q", installedExe(dir))
	}
	assertNoTransaction(t, dir)
}

// programAfterRollback names the file whose content a path will have after the
// rollback: the backup of a replaced file, "" for an added one, and the path
// itself for an untouched file or once the moves are undone.
func TestSystemProgramAfterRollback(t *testing.T) {
	_, dir := installedHost(t)
	writeJournal(t, dir, phaseApplying)
	raw, _ := os.ReadFile(filepath.Join(dir, txnRoot, testTxn, journalFile))
	tr := &transaction{dir: dir}
	if err := json.Unmarshal(raw, &tr.j); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, productExe)
	backup := filepath.Join(dir, txnRoot, testTxn, "backup", productExe)
	staged := filepath.Join(dir, txnRoot, testTxn, "staging", productExe)
	if got := tr.programAfterRollback(exe); got != backup {
		t.Errorf("replaced file: %q, want the backup %q", got, backup)
	}
	if runtime.GOOS == "windows" {
		if got := tr.programAfterRollback(strings.ToUpper(exe)); got != backup {
			t.Errorf("case-different path: %q, want the backup", got)
		}
	}
	other := filepath.Join(dir, "notes.txt")
	writeExe(t, other, "mine")
	if got := tr.programAfterRollback(other); got != other {
		t.Errorf("untouched file: %q", got)
	}
	// A file the transaction added with nothing before it.
	moves := tr.j.Actions
	tr.j.Actions = moves[2:]
	if got := tr.programAfterRollback(exe); got != "" {
		t.Errorf("added file: %q, want none", got)
	}
	// An earlier rollback already moved both back.
	tr.j.Actions = moves
	if err := errors.Join(os.Rename(exe, staged), os.Rename(backup, exe)); err != nil {
		t.Fatal(err)
	}
	if got := tr.programAfterRollback(exe); got != exe {
		t.Errorf("moves already undone: %q, want %q", got, exe)
	}
}

// The next command deletes a directory without a journal, left by a killed run.
func TestSystemDropsATransactionWithoutAJournal(t *testing.T) {
	h, dir := installedHost(t)
	if err := os.MkdirAll(filepath.Join(dir, txnRoot, testTxn, "staging"), 0o755); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockAndRecover(context.Background(), h, dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Stat(filepath.Join(dir, txnRoot, testTxn)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("transaction directory left: %v", err)
	}
}
