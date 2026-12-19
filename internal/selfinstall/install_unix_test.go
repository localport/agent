//go:build !windows

package selfinstall

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/localport/agent/internal/security"
)

const (
	oldRelease = "v1.0.0"
	newRelease = "v1.1.0"
)

var bothJobs = []string{"agent", "launcher"}

// host is a machine with an installer over temporary directories and fake
// services. A binary's content is "<version> <anything>".
type host struct {
	t    *testing.T
	i    Installer
	self string
	// unsafe holds the paths someone other than root can change.
	unsafe map[string]bool
	ran    []string // binaries whose version command ran

	calls   []string
	running []string
	// upgradeErr and restoreErr fail the service steps, checkErr the check.
	checkErr, upgradeErr, restoreErr, runningErr error
}

func newHost(t *testing.T) *host {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
	h := &host{t: t, unsafe: map[string]bool{}, self: filepath.Join(root, "download", "localport")}
	for _, dir := range []string{"download", "local/bin", "opt", "var", "usr"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path string) error {
		if _, err := os.Lstat(path); err != nil {
			return err
		}
		if h.unsafe[path] {
			return security.ErrUnsafeExecutable.With(nil, path)
		}
		return nil
	}
	h.i = Installer{
		packagePath: filepath.Join(root, "usr", "localport"),
		dirs:        []string{filepath.Join(root, "local", "bin"), filepath.Join(root, "opt", "bin")},
		recordDir:   filepath.Join(root, "var", "install"),
		gid:         os.Getgid(),
		checkBinary: check, checkDir: check,
		self:     func() (string, error) { return h.self, nil },
		openSelf: func() (*os.File, error) { return os.Open(h.self) },
		version: func(_ context.Context, exe string) string {
			h.ran = append(h.ran, exe)
			return strings.Fields(h.read(exe))[0]
		},
		createLabelled: func(create func() (*os.File, error)) (*os.File, error) { return create() },
		at:             func(string) {},
	}
	return h
}

func (h *host) services() Services {
	return Services{
		Check:  func(exe string) error { h.calls = append(h.calls, "check "+exe); return h.checkErr },
		Policy: func(context.Context) error { h.calls = append(h.calls, "policy"); return nil },
		PolicyOf: func(_ context.Context, exe string) error {
			h.calls = append(h.calls, "policy of "+strings.Fields(h.read(exe))[0])
			return nil
		},
		Running: func(context.Context) ([]string, error) { return slices.Clone(h.running), h.runningErr },
		Upgrade: func(_ context.Context, exe string, running []string) error {
			h.calls = append(h.calls, "upgrade "+strings.Join(running, ",")+" on "+strings.Fields(h.read(exe))[0])
			if h.upgradeErr != nil {
				h.running = nil
				return h.upgradeErr
			}
			h.running = running
			return nil
		},
		Restore: func(_ context.Context, exe string, running []string) error {
			h.calls = append(h.calls, "restore "+strings.Join(running, ",")+" on "+strings.Fields(h.read(exe))[0])
			if h.restoreErr != nil {
				return h.restoreErr
			}
			h.running = running
			return nil
		},
	}
}

func (h *host) read(path string) string {
	h.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(raw)
}

func (h *host) write(path, content string) {
	h.t.Helper()
	_ = os.Remove(path)
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// download puts release version at self, the running binary.
func (h *host) download(version string) { h.t.Helper(); h.write(h.self, version+" build") }

func (h *host) place(version string) (Placement, error) {
	h.calls = nil
	return h.i.Place(context.Background(), version, h.services())
}

// install places release version from a download.
func (h *host) install(version string) string {
	h.t.Helper()
	h.download(version)
	p, err := h.place(version)
	if err != nil || !p.Replaced {
		h.t.Fatalf("install %s = %+v, %v", version, p, err)
	}
	return p.Exe
}

func (h *host) serviceCalls() []string {
	return slices.DeleteFunc(slices.Clone(h.calls), func(c string) bool { return strings.HasPrefix(c, "policy") || strings.HasPrefix(c, "check ") })
}

// settled fails the test unless exe holds version, the record describes it and
// nothing of an upgrade is left.
func (h *host) settled(exe, version string) {
	h.t.Helper()
	if got := strings.Fields(h.read(exe))[0]; got != version {
		h.t.Fatalf("%s holds %s, want %s", exe, got, version)
	}
	sum, err := FileSum(exe)
	if err != nil {
		h.t.Fatal(err)
	}
	rec, err := h.i.readRecord()
	if err != nil || rec == nil || *rec != (record{Path: exe, Version: version, SHA256: sum}) {
		h.t.Fatalf("record = %+v, %v, want %s %s", rec, err, exe, version)
	}
	h.noUpgradeLeft()
}

func (h *host) noUpgradeLeft() {
	h.t.Helper()
	if _, err := os.Lstat(h.i.journalPath()); !errors.Is(err, fs.ErrNotExist) {
		h.t.Fatalf("journal left: %v", err)
	}
	for _, dir := range append(slices.Clone(h.i.dirs), h.i.recordDir) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				h.t.Fatalf("%s left in %s", e.Name(), dir)
			}
		}
	}
}

func TestPlaceFirstCopy(t *testing.T) {
	h := newHost(t)
	exe := h.install(newRelease)
	if exe != filepath.Join(h.i.dirs[0], "localport") {
		t.Fatalf("installed at %s", exe)
	}
	h.settled(exe, newRelease)
	for path, want := range map[string]fs.FileMode{exe: 0o755, h.i.recordPath(): 0o644, h.i.recordDir: 0o755} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, %v, want %v", path, fi.Mode().Perm(), err, want)
		}
	}
	if want := []string{"check " + exe, "policy", "upgrade  on " + newRelease}; !slices.Equal(h.calls, want) {
		t.Fatalf("steps = %q, want %q", h.calls, want)
	}
	if got := h.i.Installed(); got != newRelease {
		t.Fatalf("Installed = %q", got)
	}
}

// The same content changes nothing. A newer release replaces the copy and
// restarts the running jobs. An older one, or another build of the same
// release, is refused before anything is checked or written.
func TestPlaceVersionRules(t *testing.T) {
	h := newHost(t)
	exe := h.install(oldRelease)
	h.running = bothJobs

	p, err := h.place(oldRelease)
	if err != nil || p.Replaced || p.Exe != exe || len(h.serviceCalls()) != 0 {
		t.Fatalf("same copy = %+v, %v, service calls %q", p, err, h.serviceCalls())
	}
	h.install(newRelease)
	h.settled(exe, newRelease)
	if want := []string{"upgrade agent,launcher on " + newRelease}; !slices.Equal(h.serviceCalls(), want) {
		t.Fatalf("service calls = %q, want %q", h.serviceCalls(), want)
	}
	for _, c := range []struct {
		content, version string
		want             error
	}{{oldRelease + " build", oldRelease, errInstalledNewer}, {newRelease + " other", newRelease, errSameRelease}} {
		h.write(h.self, c.content)
		if _, err := h.place(c.version); !errors.Is(err, c.want) || len(h.calls) != 0 {
			t.Fatalf("place %q = %v, calls %q, want %v and none", c.content, err, h.calls, c.want)
		}
		h.settled(exe, newRelease)
	}
}

// The package's binary is used but never written, whichever copy runs. A
// package binary writable by others is ignored.
func TestPlaceUsesThePackage(t *testing.T) {
	h := newHost(t)
	h.write(h.i.packagePath, oldRelease+" packaged")
	h.download(newRelease)
	p, err := h.place(newRelease)
	if err != nil || p != (Placement{Exe: h.i.packagePath, Package: true, Version: oldRelease}) {
		t.Fatalf("place beside a package = %+v, %v", p, err)
	}
	if h.read(h.i.packagePath) != oldRelease+" packaged" || h.i.Installed() != "" || len(h.serviceCalls()) != 0 {
		t.Fatal("the package's binary or a record was written")
	}
	if want := []string{"check " + p.Exe, "policy of " + oldRelease}; !slices.Equal(h.calls, want) {
		t.Fatalf("calls = %q, want the package's own policy: %q", h.calls, want)
	}
	h.self = h.i.packagePath
	if p, err = h.place(oldRelease); err != nil || !p.Package || !p.Running {
		t.Fatalf("place from the package = %+v, %v", p, err)
	}
	h.self = filepath.Join(filepath.Dir(h.i.recordDir), "..", "download", "localport")
	h.unsafe[h.i.packagePath] = true
	if p, err = h.place(newRelease); err != nil || p.Package || !p.Replaced {
		t.Fatalf("place beside an unsafe /usr/bin binary = %+v, %v", p, err)
	}
}

// A package installed after a first copy was cut off is used, and the copy's
// journal closes without running the copy. While the copy's service refuses the
// package, its jobs come back on the copy.
func TestPlaceUsesThePackageAfterAnInterruptedCopy(t *testing.T) {
	for _, refused := range []bool{false, true} {
		h := newHost(t)
		h.download(oldRelease)
		h.running = bothJobs
		h.kill("renamed", oldRelease)
		h.write(h.i.packagePath, newRelease+" packaged")
		want := []string{}
		if refused {
			h.checkErr, want = errors.New("another install's service"), []string{"restore agent,launcher on " + oldRelease}
		}
		if _, err := h.place(oldRelease); !errors.Is(err, h.checkErr) || !slices.Equal(h.serviceCalls(), want) {
			t.Fatalf("refused %v: place = %v, service calls %q, want %q", refused, err, h.serviceCalls(), want)
		}
		h.noUpgradeLeft()
	}
}

// A root-only binary run from an install directory stays where it is, without
// a record, so an uninstall keeps it.
func TestPlaceUsesARootOnlyBinaryInPlace(t *testing.T) {
	h := newHost(t)
	h.self = filepath.Join(h.i.dirs[0], "localport")
	h.download(newRelease)
	p, err := h.place(newRelease)
	if err != nil || p != (Placement{Exe: h.self, Version: newRelease, Running: true}) || h.i.Installed() != "" {
		t.Fatalf("place = %+v, %v, record %q", p, err, h.i.Installed())
	}
	if removed, kept, err := h.i.Remove(); err != nil || removed+kept != "" || h.read(h.self) == "" {
		t.Fatalf("Remove = %q, %q, %v", removed, kept, err)
	}
}

// The copy goes into the first directory that only root can change. A missing
// directory is created only under a safe parent.
func TestPlacePicksASafeDirectory(t *testing.T) {
	h := newHost(t)
	h.unsafe[h.i.dirs[0]] = true
	exe := h.install(newRelease)
	if exe != filepath.Join(h.i.dirs[1], "localport") {
		t.Fatalf("installed at %s", exe)
	}
	h.settled(exe, newRelease)

	h = newHost(t)
	h.unsafe[h.i.dirs[0]], h.unsafe[filepath.Dir(h.i.dirs[1])] = true, true
	h.download(newRelease)
	if _, err := h.place(newRelease); !errors.Is(err, errNoInstallDir) || !strings.Contains(err.Error(), h.i.dirs[0]) {
		t.Fatalf("place with no safe directory = %v", err)
	}
	if _, err := os.Lstat(h.i.dirs[1]); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a directory was created under an unsafe parent: %v", err)
	}
}

// An upgrade stays at the recorded path even when an earlier directory has become
// safe. A recorded path outside the install directories is refused.
func TestPlaceKeepsTheRecordedPath(t *testing.T) {
	h := newHost(t)
	h.unsafe[h.i.dirs[0]] = true
	exe := h.install(oldRelease)
	delete(h.unsafe, h.i.dirs[0])
	if got := h.install(newRelease); got != exe {
		t.Fatalf("upgraded at %s, want %s", got, exe)
	}

	// Beside the download: a directory the installer could write to.
	outside := filepath.Join(filepath.Dir(h.self), "recorded")
	h.write(outside, "v0.1.0 other")
	sum, _ := FileSum(outside)
	if err := h.i.writeRecord(record{Path: outside, Version: "v0.1.0", SHA256: sum}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.place(newRelease); !errors.Is(err, errCopyFailed) {
		t.Fatalf("place with a record outside the install directories = %v", err)
	}
	if removed, _, err := h.i.Remove(); err != nil || removed != "" || h.read(outside) != "v0.1.0 other" {
		t.Fatalf("Remove = %q, %v", removed, err)
	}
}

// A link at the target is refused and left alone. A binary writable by others is
// replaced without being run.
func TestPlaceOverAnExistingFile(t *testing.T) {
	h := newHost(t)
	target := filepath.Join(h.i.dirs[0], "localport")
	elsewhere := filepath.Join(t.TempDir(), "other")
	h.write(elsewhere, "v0.1.0 other")
	if err := os.Symlink(elsewhere, target); err != nil {
		t.Fatal(err)
	}
	h.unsafe[target] = true // as security.CheckServiceBinary judges a link
	h.download(newRelease)
	if _, err := h.place(newRelease); !errors.Is(err, errCopyFailed) || len(h.calls) != 0 {
		t.Fatalf("place over a link = %v, calls %q", err, h.calls)
	}
	if got, err := os.Readlink(target); err != nil || got != elsewhere || h.read(elsewhere) != "v0.1.0 other" {
		t.Fatalf("the link changed: %q, %v", got, err)
	}

	h.write(target, "v9.0.0 planted")
	h.i.at = func(step string) {
		if step == "renamed" {
			delete(h.unsafe, target)
		}
	}
	if _, err := h.place(newRelease); err != nil || len(h.ran) != 0 {
		t.Fatalf("place over an unsafe binary = %v, ran %q", err, h.ran)
	}
	h.settled(target, newRelease)

	// A root-only binary is run for its version.
	h = newHost(t)
	target = filepath.Join(h.i.dirs[0], "localport")
	h.write(target, newRelease+" by hand")
	h.download(oldRelease)
	if _, err := h.place(oldRelease); !errors.Is(err, errInstalledNewer) || !slices.Equal(h.ran, []string{target}) {
		t.Fatalf("an older release over an unrecorded binary = %v, ran %q", err, h.ran)
	}
}

// The services may run a binary put by hand in a later install directory. It is
// upgraded in place, and an older release beside it is refused.
func TestPlaceFindsABinaryPutInAnyInstallDirectory(t *testing.T) {
	h := newHost(t)
	byHand := filepath.Join(h.i.dirs[1], "localport")
	if err := os.MkdirAll(h.i.dirs[1], 0o755); err != nil {
		t.Fatal(err)
	}
	h.write(byHand, newRelease+" by hand")
	h.download(oldRelease)
	if _, err := h.place(oldRelease); !errors.Is(err, errInstalledNewer) {
		t.Fatalf("an older release beside %s = %v", byHand, err)
	}
	h.write(byHand, oldRelease+" by hand")
	if got := h.install(newRelease); got != byHand {
		t.Fatalf("upgraded at %s, want %s", got, byHand)
	}
	h.settled(byHand, newRelease)
}

// A binary in a read-only directory counts: no copy goes into the next one.
func TestPlaceFindsABinaryInAReadOnlyDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a directory without the write bit")
	}
	h := newHost(t)
	byHand := filepath.Join(h.i.dirs[0], "localport")
	h.write(byHand, newRelease+" by hand")
	if err := os.Chmod(h.i.dirs[0], 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(h.i.dirs[0], 0o755) })
	h.download(oldRelease)
	if _, err := h.place(oldRelease); !errors.Is(err, errInstalledNewer) {
		t.Fatalf("an older release = %v, want AG201", err)
	}
	h.download("v1.2.0")
	if _, err := h.place("v1.2.0"); !errors.Is(err, errCopyFailed) || !strings.Contains(err.Error(), h.i.dirs[0]) {
		t.Fatalf("a newer release = %v, want AG204 naming %s", err, h.i.dirs[0])
	}
	if _, err := os.Lstat(filepath.Join(h.i.dirs[1], "localport")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a second copy was installed: %v", err)
	}
}

func TestPlaceRefusesACorruptedCopy(t *testing.T) {
	h := newHost(t)
	exe := h.install(oldRelease)
	h.running = bothJobs
	h.i.at = func(step string) {
		if step != "staged" {
			return
		}
		staged, _ := filepath.Glob(filepath.Join(h.i.dirs[0], stagedPrefix+"*"))
		h.write(staged[0], "truncated")
	}
	h.download(newRelease)
	// The new policy is in place by then, so the old binary installs its own again.
	if _, err := h.place(newRelease); !errors.Is(err, errCopyFailed) || len(h.serviceCalls()) != 0 || h.calls[len(h.calls)-1] != "policy of "+oldRelease {
		t.Fatalf("place = %v, service calls %q", err, h.serviceCalls())
	}
	h.settled(exe, oldRelease)

	h.i.at = func(string) {}
	h.runningErr = errors.New("no answer")
	if _, err := h.place(newRelease); !errors.Is(err, h.runningErr) || h.calls[len(h.calls)-1] != "policy of "+oldRelease {
		t.Fatalf("place = %v, calls %q", err, h.calls)
	}
}

// A failed service check stops Place before the policy and any file.
func TestPlaceChecksTheHostFirst(t *testing.T) {
	h := newHost(t)
	h.checkErr = errors.New("foreign definition")
	h.download(newRelease)
	if _, err := h.place(newRelease); !errors.Is(err, h.checkErr) || len(h.calls) != 1 {
		t.Fatalf("place = %v, calls %q", err, h.calls)
	}
	if entries, _ := os.ReadDir(h.i.dirs[0]); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}
