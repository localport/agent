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
	"github.com/localport/agent/internal/service"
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
	rec, err := h.i.readRecord()
	if err != nil {
		t.Fatal(err)
	}
	if h.read(h.i.packagePath) != oldRelease+" packaged" || rec != nil || len(h.serviceCalls()) != 0 {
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

// An interrupted copy is resolved before the package is used. Jobs it stopped
// restart on the copy, even when the package refuses its service. Any other
// refusal runs nothing and keeps the journal.
func TestPlaceUsesThePackageAfterAnInterruptedCopy(t *testing.T) {
	restored := []string{"restore agent,launcher on " + oldRelease}
	for name, c := range map[string]struct {
		jobs     []string
		checkErr error
		calls    []string
		open     bool
	}{
		"no job":                   {nil, nil, nil, false},
		"jobs":                     {bothJobs, nil, restored, false},
		"jobs, service refused":    {bothJobs, service.ErrOtherInstall, restored, false},
		"no job, units masked":     {nil, service.ErrForeignUnit, nil, true},
		"jobs, foreign definition": {bothJobs, service.ErrForeignUnit, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.download(oldRelease)
			h.running = c.jobs
			h.kill("renamed", oldRelease)
			h.write(h.i.packagePath, newRelease+" packaged")
			h.checkErr = c.checkErr
			if _, err := h.place(oldRelease); !errors.Is(err, c.checkErr) || !slices.Equal(h.serviceCalls(), c.calls) {
				t.Fatalf("place = %v, service calls %q, want %q", err, h.serviceCalls(), c.calls)
			}
			if j, err := h.i.readJournal(); err != nil || (j != nil) != c.open {
				t.Fatalf("journal = %+v, %v, want open %v", j, err, c.open)
			}
		})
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

// An upgrade whose services do not come back is undone: the previous binary
// returns and restarts its jobs. If the restart fails, the journal stays and the
// next command retries.
func TestPlaceUndoesAFailedUpgrade(t *testing.T) {
	h := newHost(t)
	exe := h.install(oldRelease)
	h.running = bothJobs
	h.upgradeErr = errors.New("exited at once")
	h.download(newRelease)
	p, err := h.place(newRelease)
	if !errors.Is(err, h.upgradeErr) || !errors.Is(err, errCopyFailed) || p.Replaced {
		t.Fatalf("place = %+v, %v", p, err)
	}
	if want := []string{"upgrade agent,launcher on " + newRelease, "restore agent,launcher on " + oldRelease}; !slices.Equal(h.serviceCalls(), want) {
		t.Fatalf("service calls = %q, want %q", h.serviceCalls(), want)
	}
	h.settled(exe, oldRelease)

	h.restoreErr = errors.New("busy")
	if _, err := h.place(newRelease); !errors.Is(err, h.restoreErr) || !errors.Is(err, h.upgradeErr) {
		t.Fatalf("place with a failed restore = %v", err)
	}
	if j, err := h.i.readJournal(); err != nil || j == nil || !slices.Equal(j.Running, bothJobs) {
		t.Fatalf("journal after a failed restore = %+v, %v", j, err)
	}
	h.upgradeErr, h.restoreErr = nil, nil
	if _, err := h.place(newRelease); err != nil || !slices.Equal(h.running, bothJobs) {
		t.Fatalf("retry = %v, running %q", err, h.running)
	}
	h.settled(exe, newRelease)
}

// killed stops Place at a step, as a power loss would.
type killed struct{}

func (h *host) kill(step, version string) {
	h.t.Helper()
	h.i.at = func(s string) {
		if s == step {
			panic(killed{})
		}
	}
	defer func() {
		h.i.at = func(string) {}
		if r := recover(); r != (killed{}) {
			h.t.Fatalf("Place did not reach %q: %v", step, r)
		}
	}()
	_, _ = h.place(version)
}

// An upgrade killed at any step is resolved by the next command, whichever
// release runs it, and the jobs it stopped run again.
func TestPlaceResolvesAnInterruptedUpgrade(t *testing.T) {
	for _, first := range []bool{false, true} {
		for _, step := range []string{"staged", "linked", "journaled", "renamed", "restarted", "committed"} {
			for _, next := range []string{oldRelease, newRelease} {
				name := step + " then " + next
				if first {
					name = "first copy " + name
				}
				t.Run(name, func(t *testing.T) {
					h := newHost(t)
					exe := filepath.Join(h.i.dirs[0], "localport")
					if !first {
						h.install(oldRelease)
					}
					h.running = bothJobs
					h.download(newRelease)
					h.kill(step, newRelease)
					if step != "staged" && step != "linked" {
						h.running = nil // the kill came after the services stopped
					}

					h.download(next)
					_, err := h.place(next)
					// A copy that was recorded, or had nothing before it, stands;
					// an older release is refused over it.
					stands := step == "committed" || first && (step == "renamed" || step == "restarted")
					want := next
					if stands {
						want = newRelease
					}
					if refused := stands && next == oldRelease; refused != errors.Is(err, errInstalledNewer) || !refused && err != nil {
						t.Fatalf("next command = %v, want refused %v", err, refused)
					}
					h.settled(exe, want)
					if step != "committed" && !slices.Equal(h.running, bothJobs) {
						t.Fatalf("running = %q, want %q", h.running, bothJobs)
					}
				})
			}
		}
	}
}

// Without the previous binary, or with another file under its name, an
// interrupted upgrade is refused and left as it is, naming both files.
func TestPlaceRefusesWithoutThePreviousBinary(t *testing.T) {
	for name, spoil := range map[string]func(h *host, link string){
		"missing": func(h *host, link string) {
			if err := os.Remove(link); err != nil {
				h.t.Fatal(err)
			}
		},
		"another file": func(h *host, link string) { h.write(link, "v0.1.0 other") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			exe := h.install(oldRelease)
			h.download(newRelease)
			h.kill("renamed", newRelease)
			link := filepath.Join(h.i.dirs[0], previousName)
			spoil(h, link)
			_, err := h.place(newRelease)
			if !errors.Is(err, errCopyFailed) || !strings.Contains(err.Error(), exe) || !strings.Contains(err.Error(), link) {
				t.Fatalf("place = %v, want both paths named", err)
			}
			if j, err := h.i.readJournal(); err != nil || j == nil || strings.Fields(h.read(exe))[0] != newRelease {
				t.Fatalf("journal %+v, %v, binary %q", j, err, h.read(exe))
			}
		})
	}
}

// A release put at the recorded path by hand is recorded and the services
// restart on it.
func TestPlaceAdoptsAReplacedCopy(t *testing.T) {
	h := newHost(t)
	exe := h.install(oldRelease)
	h.running = bothJobs
	h.self = exe
	h.download(newRelease)
	if p, err := h.place(newRelease); err != nil || !p.Replaced {
		t.Fatalf("place = %+v, %v", p, err)
	}
	if want := []string{"upgrade agent,launcher on " + newRelease}; !slices.Equal(h.serviceCalls(), want) {
		t.Fatalf("service calls = %q, want %q", h.serviceCalls(), want)
	}
	h.settled(exe, newRelease)
}

// Remove deletes the recorded copy and the record. It keeps and names a file
// other than the recorded copy.
func TestRemove(t *testing.T) {
	h := newHost(t)
	if removed, kept, err := h.i.Remove(); err != nil || removed+kept != "" {
		t.Fatalf("Remove with nothing installed = %q, %q, %v", removed, kept, err)
	}
	exe := h.install(newRelease)
	if removed, kept, err := h.i.Remove(); err != nil || removed != exe || kept != "" {
		t.Fatalf("Remove = %q, %q, %v", removed, kept, err)
	}
	for _, path := range []string{exe, h.i.recordDir} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left: %v", path, err)
		}
	}
	if _, err := os.Lstat(h.i.dirs[0]); err != nil {
		t.Errorf("a system directory was removed: %v", err)
	}

	h.install(newRelease)
	h.write(exe, "someone else's")
	if removed, kept, err := h.i.Remove(); err != nil || removed != "" || kept != exe || h.read(exe) != "someone else's" {
		t.Fatalf("Remove of a changed file = %q, %q, %v", removed, kept, err)
	}
	if h.i.Installed() != "" {
		t.Error("the record stays")
	}
	h.install(newRelease)
	h.write(h.i.packagePath, oldRelease+" packaged")
	if got := h.i.Installed(); got != "" {
		t.Errorf("Installed = %q beside a package", got)
	}
	if err := os.Remove(h.i.packagePath); err != nil {
		t.Fatal(err)
	}
	h.write(exe, "someone else's")
	if _, _, err := h.i.Remove(); err != nil {
		t.Fatal(err)
	}

	// So are a link in the copy's place and a copy outside the install directories.
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	h.install(newRelease)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.self, exe); err != nil {
		t.Fatal(err)
	}
	if removed, kept, err := h.i.Remove(); err != nil || removed != "" || kept != exe || h.i.Installed() != "" {
		t.Fatalf("Remove of a link = %q, %q, %v", removed, kept, err)
	}
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	h.install(newRelease)
	h.i.dirs = h.i.dirs[1:]
	if removed, kept, err := h.i.Remove(); err != nil || removed != "" || kept != exe {
		t.Fatalf("Remove outside the install directories = %q, %q, %v", removed, kept, err)
	}
}

// An undeletable leftover stops no command. A user can plant one in a directory
// they own.
func TestPlaceIgnoresALeftoverItCannotDelete(t *testing.T) {
	h := newHost(t)
	if err := os.MkdirAll(filepath.Join(h.i.dirs[0], previousName, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.unsafe[h.i.dirs[0]] = true
	h.install(newRelease)
	if _, _, err := h.i.Remove(); err != nil {
		t.Fatalf("Remove = %v", err)
	}
}

// After a killed upgrade, Remove deletes the binary that Recover put back and the
// files the upgrade left.
func TestRemoveAfterAnInterruptedUpgrade(t *testing.T) {
	h := newHost(t)
	exe := h.install(oldRelease)
	h.download(newRelease)
	h.kill("renamed", newRelease)
	if err := h.i.Recover(); err != nil || strings.Fields(h.read(exe))[0] != oldRelease {
		t.Fatalf("Recover = %v, binary %q", err, h.read(exe))
	}
	if removed, _, err := h.i.Remove(); err != nil || removed != exe {
		t.Fatalf("Remove = %q, %v", removed, err)
	}
	h.noUpgradeLeft()
}

// The intent needs no recorded copy, and Remove deletes it. A copy alone is no
// intent, since up can still be refused after placing one.
func TestServiceIntent(t *testing.T) {
	h := newHost(t)
	if got, err := h.i.Intended(); got || err != nil {
		t.Fatalf("Intended with nothing recorded = %v, %v", got, err)
	}
	if err := h.i.RecordIntent(); err != nil {
		t.Fatal(err)
	}
	if got, err := h.i.Intended(); !got || err != nil {
		t.Fatalf("Intended after RecordIntent = %v, %v", got, err)
	}
	if removed, kept, err := h.i.Remove(); err != nil || removed+kept != "" {
		t.Fatalf("Remove = %q, %q, %v", removed, kept, err)
	}
	if got, err := h.i.Intended(); got || err != nil {
		t.Errorf("Intended after Remove = %v, %v", got, err)
	}
	h.install(newRelease)
	if got, err := h.i.Intended(); got || err != nil {
		t.Errorf("Intended with a placed copy alone = %v, %v; want false", got, err)
	}
}

// An intent someone other than root could have written is an error, never a
// reason to install a service.
func TestServiceIntentTrust(t *testing.T) {
	h := newHost(t)
	if err := h.i.RecordIntent(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.i.intentPath(), 0o666); err != nil {
		t.Fatal(err)
	}
	if got, err := h.i.Intended(); got || !errors.Is(err, security.ErrUntrustedPath) {
		t.Errorf("Intended = %v, %v; want false, ErrUntrustedPath", got, err)
	}
}

// Root acts on the recorded path, so a record writable by others is refused.
func TestRecordTrust(t *testing.T) {
	for name, spoil := range map[string]func(path string) error{
		"group-writable": func(path string) error { return os.Chmod(path, 0o664) },
		"world-writable": func(path string) error { return os.Chmod(path, 0o646) },
		"a link": func(path string) error {
			if err := os.Rename(path, path+".real"); err != nil {
				return err
			}
			return os.Symlink(path+".real", path)
		},
		"another owner": func(string) error { security.OverrideSystemOwner(os.Getuid() + 1); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.install(oldRelease)
			if err := spoil(h.i.recordPath()); err != nil {
				t.Fatal(err)
			}
			if got := h.i.Installed(); got != "" {
				t.Errorf("Installed = %q from an untrusted record", got)
			}
			if _, err := h.i.readRecord(); !errors.Is(err, security.ErrUntrustedPath) {
				t.Errorf("readRecord = %v, want ErrUntrustedPath", err)
			}
		})
	}
}
