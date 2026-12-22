package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// testApp is a sessionApp installing into a temp directory as the current user.
// Its launcher holds "v1", and a nil verify accepts every bundle.
func testApp(t *testing.T, verify func(context.Context, string) error) sessionApp {
	t.Helper()
	if verify == nil {
		verify = func(context.Context, string) error { return nil }
	}
	return sessionApp{
		path:     filepath.Join(t.TempDir(), "Localport", AppName),
		uid:      os.Getuid(),
		gid:      os.Getgid(),
		archive:  testArchive(t, "v1"),
		verify:   verify,
		checkDir: t.TempDir(),
	}
}

// testAppExe is a CLI path for Install and Upgrade.
func testAppExe(t *testing.T) string {
	t.Helper()
	cli := filepath.Join(t.TempDir(), "localport")
	writeFile(t, cli, "cli")
	return cli
}

type tarEntry struct {
	header tar.Header
	body   string
}

// testArchive is a gzip tar of a bundle whose launcher holds version, plus extra.
func testArchive(t *testing.T, version string, extra ...tarEntry) []byte {
	t.Helper()
	entries := []tarEntry{
		{header: tar.Header{Name: AppName + "/", Typeflag: tar.TypeDir, Mode: 0o755}},
		{header: tar.Header{Name: AppName + "/Contents/", Typeflag: tar.TypeDir, Mode: 0o755}},
		{header: tar.Header{Name: AppName + "/Contents/MacOS/", Typeflag: tar.TypeDir, Mode: 0o755}},
		{header: tar.Header{Name: AppName + "/Contents/Info.plist", Typeflag: tar.TypeReg, Mode: 0o644}, body: "<plist/>"},
		{header: tar.Header{Name: AppName + "/" + appExecutable, Typeflag: tar.TypeReg, Mode: 0o755}, body: version},
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range append(entries, extra...) {
		h := e.header
		h.Size = int64(len(e.body))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func installedVersion(t *testing.T, a sessionApp) string {
	t.Helper()
	b, err := os.ReadFile(a.executable())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertNoLeftovers(t *testing.T, a sessionApp) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(a.path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != AppName && e.Name() != installLockName {
			t.Errorf("%s left in the app directory", e.Name())
		}
	}
}

// An install or uninstall while another install holds the lock is refused
// at once (AG161) and leaves the running install's stage alone; the running
// install then completes.
func TestSessionAppInstallsAreSerialized(t *testing.T) {
	unixInitOnly(t)
	verifying, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(release) }) }
	first := testApp(t, func(context.Context, string) error {
		close(verifying)
		<-release
		return nil
	})
	done, finished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(finished)
		done <- first.install(context.Background())
	}()
	// A failure below still ends the first install before its stage is removed.
	t.Cleanup(func() { releaseFirst(); <-finished })
	<-verifying
	stages, _ := filepath.Glob(filepath.Join(filepath.Dir(first.path), ".staged-*"))
	if len(stages) != 1 {
		t.Fatalf("stages while the first install verifies: %v", stages)
	}

	second := first
	second.verify = func(context.Context, string) error { return nil }
	if err := second.install(context.Background()); !errors.Is(err, errInstallBusy) {
		t.Fatalf("concurrent install = %v, want errInstallBusy", err)
	}
	if err := second.uninstall(context.Background()); !errors.Is(err, errInstallBusy) {
		t.Fatalf("concurrent uninstall = %v, want errInstallBusy", err)
	}
	if _, err := os.Stat(stages[0]); err != nil {
		t.Fatalf("the running install's stage is gone: %v", err)
	}
	releaseFirst()
	if err := <-done; err != nil {
		t.Fatalf("first install = %v", err)
	}
	if got := installedVersion(t, first); got != "v1" {
		t.Fatalf("installed launcher = %q, want v1", got)
	}
	assertNoLeftovers(t, first)
}

// A lock held on a lock file an uninstall unlinked excludes nobody: it is not
// taken as the install lock. With the directory gone, an install is busy.
func TestInstallLockFollowsTheFileAtItsPath(t *testing.T) {
	unixInitOnly(t)
	dir := t.TempDir()
	path := filepath.Join(dir, installLockName)
	orphan, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer orphan.Close()
	if !lockedAtPath(orphan, path) {
		t.Fatal("the file at its path is not recognized")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if lockedAtPath(orphan, path) {
		t.Fatal("an unlinked lock file counts as the lock")
	}
	unlock, err := lockInstall(dir)
	if err != nil {
		t.Fatalf("lock after the unlink = %v", err)
	}
	unlock()
	if _, err := lockInstall(filepath.Join(dir, "gone")); !errors.Is(err, errInstallBusy) {
		t.Fatalf("lock in a removed directory = %v, want errInstallBusy", err)
	}
}

// The interleaving uninstall causes: an install opens the lock file, uninstall
// unlinks it and another install creates a new one before the lock is taken.
// lockInstall drops the lock on the unlinked file and takes the one at the
// path, so a further install is busy.
func TestInstallLockRetriesAfterAnUnlink(t *testing.T) {
	unixInitOnly(t)
	dir := t.TempDir()
	opens := 0
	saved := openInstallLock
	openInstallLock = func(p string) (*os.File, error) {
		opens++
		f, err := saved(p)
		if err == nil && opens == 1 {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			replacement, err := saved(p)
			if err != nil {
				t.Fatal(err)
			}
			_ = replacement.Close()
		}
		return f, err
	}
	t.Cleanup(func() { openInstallLock = saved })

	unlock, err := lockInstall(dir)
	if err != nil {
		t.Fatalf("lockInstall = %v", err)
	}
	defer unlock()
	if opens != 2 {
		t.Fatalf("%d opens, want a retry after the unlinked lock", opens)
	}
	if _, err := lockInstall(dir); !errors.Is(err, errInstallBusy) {
		t.Fatalf("a second install = %v, want errInstallBusy: the lock must be on the file at the path", err)
	}
}

// An uninstall whose directory a concurrent one removed is done, not busy.
func TestConcurrentUninstallIsDone(t *testing.T) {
	unixInitOnly(t)
	a := testApp(t, nil)
	if err := a.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved := openInstallLock
	openInstallLock = func(p string) (*os.File, error) {
		if err := os.RemoveAll(filepath.Dir(p)); err != nil {
			t.Fatal(err)
		}
		return saved(p)
	}
	t.Cleanup(func() { openInstallLock = saved })
	if err := a.uninstall(context.Background()); err != nil {
		t.Fatalf("uninstall after a concurrent one = %v, want nil", err)
	}
}

// An archive entry of another type than directory or regular file, or with a
// name outside the bundle, is refused before it is written.
func TestSessionAppRefusesForeignArchiveEntries(t *testing.T) {
	unixInitOnly(t)
	for name, e := range map[string]tarEntry{
		"symlink":          {header: tar.Header{Name: AppName + "/Contents/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/hosts"}},
		"hard link":        {header: tar.Header{Name: AppName + "/Contents/link", Typeflag: tar.TypeLink, Linkname: AppName + "/Contents/Info.plist"}},
		"fifo":             {header: tar.Header{Name: AppName + "/Contents/fifo", Typeflag: tar.TypeFifo}},
		"parent directory": {header: tar.Header{Name: AppName + "/../escape", Typeflag: tar.TypeReg, Mode: 0o644}},
		"absolute":         {header: tar.Header{Name: "/" + AppName + "/x", Typeflag: tar.TypeReg, Mode: 0o644}},
		"other bundle":     {header: tar.Header{Name: "Other.app/x", Typeflag: tar.TypeReg, Mode: 0o644}},
		"unclean name":     {header: tar.Header{Name: AppName + "/Contents//x", Typeflag: tar.TypeReg, Mode: 0o644}},
	} {
		t.Run(name, func(t *testing.T) {
			a := testApp(t, nil)
			a.archive = testArchive(t, "v1", e)
			dst := filepath.Join(t.TempDir(), AppName)
			if err := a.extract(dst); !errors.Is(err, errAppInvalid) {
				t.Fatalf("extract = %v, want errAppInvalid", err)
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(dst), "escape")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("an entry was written outside the bundle: %v", err)
			}
		})
	}
}

// The bundle is verified while staged and only its owner can write to it. An
// update replaces it whole.
func TestSessionAppInstallsAndReplaces(t *testing.T) {
	unixInitOnly(t)
	var verified []string
	a := testApp(t, func(_ context.Context, bundle string) error {
		verified = append(verified, bundle)
		return nil
	})
	if err := a.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := installedVersion(t, a); got != "v1" {
		t.Fatalf("installed launcher = %q, want v1", got)
	}
	for path, want := range map[string]os.FileMode{
		filepath.Dir(a.path):              0o755,
		a.path:                            0o755,
		filepath.Join(a.path, "Contents"): 0o755,
		a.executable():                    0o755,
		filepath.Join(a.path, "Contents/Info.plist"): 0o644,
	} {
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v, %v; want mode %v", path, fi, err, want)
		}
	}
	if len(verified) != 1 || verified[0] == a.path || filepath.Base(verified[0]) != AppName ||
		!strings.HasPrefix(verified[0], filepath.Join(filepath.Dir(a.path), ".staged-")) {
		t.Fatalf("verified %q, want the staged copy only", verified)
	}

	a.archive = testArchive(t, "v2")
	if err := a.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := installedVersion(t, a); got != "v2" {
		t.Fatalf("updated launcher = %q, want v2", got)
	}
	assertNoLeftovers(t, a)
}

// Every refusal and failure before the new bundle is in place keeps the old one.
func TestSessionAppFailureKeepsTheInstalledApp(t *testing.T) {
	unixInitOnly(t)
	for name, c := range map[string]struct {
		verify  func(a sessionApp) func(context.Context, string) error
		archive func(t *testing.T) []byte
		want    error
		// unwritable is a case that relies on a read-only directory, which
		// root ignores; its staging directory stays until the next install.
		unwritable bool
	}{
		"signature refused": {
			verify: func(sessionApp) func(context.Context, string) error {
				return func(context.Context, string) error { return errAppInvalid.With(nil, "unsigned") }
			},
			want: errAppInvalid,
		},
		"symlink in the bundle": {
			archive: func(t *testing.T) []byte {
				return testArchive(t, "v2", tarEntry{header: tar.Header{Name: AppName + "/Contents/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/hosts"}})
			},
			want: errAppInvalid,
		},
		// The app directory refuses the exchange.
		"exchange refused by the directory": {
			verify: func(a sessionApp) func(context.Context, string) error {
				return func(context.Context, string) error {
					return os.Chmod(filepath.Dir(a.path), 0o555)
				}
			},
			want:       errDefinition,
			unwritable: true,
		},
		// The staged bundle is gone when the exchange runs, so it fails and
		// leaves the installed bundle in place.
		"staged bundle gone before the exchange": {
			verify: func(sessionApp) func(context.Context, string) error {
				return func(_ context.Context, bundle string) error { return os.RemoveAll(bundle) }
			},
			want: errDefinition,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if c.unwritable && os.Getuid() == 0 {
				t.Skip("root writes to a read-only directory")
			}
			a := testApp(t, nil)
			if err := a.install(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Dir(a.path), 0o755) })
			a.archive = testArchive(t, "v2")
			if c.archive != nil {
				a.archive = c.archive(t)
			}
			if c.verify != nil {
				a.verify = c.verify(a)
			}
			if err := a.install(context.Background()); !errors.Is(err, c.want) {
				t.Fatalf("install = %v, want %v", err, c.want)
			}
			if err := os.Chmod(filepath.Dir(a.path), 0o755); err != nil {
				t.Fatal(err)
			}
			if got := installedVersion(t, a); got != "v1" {
				t.Fatalf("installed launcher = %q after a failed update, want v1", got)
			}
			if c.unwritable {
				removeLeftovers(filepath.Dir(a.path))
			}
			assertNoLeftovers(t, a)
		})
	}
}

// A build without a bundle creates nothing.
func TestSessionAppMissingIsRefused(t *testing.T) {
	unixInitOnly(t)
	a := testApp(t, nil)
	a.archive = nil
	if err := a.install(context.Background()); !errors.Is(err, errAppInvalid) {
		t.Fatalf("install = %v, want errAppInvalid", err)
	}
	if _, err := os.Lstat(filepath.Dir(a.path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the app directory was created: %v", err)
	}
}

// CheckApp refuses a missing or invalid bundle, does not touch the app directory
// and leaves no scratch copy.
func TestLaunchdCheckApp(t *testing.T) {
	unixInitOnly(t)
	l := newLaunchd(t, &recorder{})
	archive := l.app.archive
	l.app.archive = nil
	if err := l.CheckApp(context.Background()); !errors.Is(err, errAppInvalid) {
		t.Fatalf("no app = %v, want errAppInvalid", err)
	}
	l.app.archive = archive
	var checked string
	l.app.verify = func(_ context.Context, bundle string) error {
		checked = bundle
		return nil
	}
	if err := l.CheckApp(context.Background()); err != nil {
		t.Fatalf("accepted app = %v", err)
	}
	if !strings.HasPrefix(checked, l.app.checkDir+string(filepath.Separator)) {
		t.Fatalf("checked %q, want a copy in %s", checked, l.app.checkDir)
	}
	l.app.verify = func(context.Context, string) error { return errAppInvalid }
	if err := l.CheckApp(context.Background()); !errors.Is(err, errAppInvalid) {
		t.Fatalf("unsigned app = %v, want errAppInvalid", err)
	}
	if _, err := os.Lstat(filepath.Dir(l.app.path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CheckApp created the app directory: %v", err)
	}
	if entries, _ := os.ReadDir(l.app.checkDir); len(entries) != 0 {
		t.Fatalf("CheckApp left %v in its scratch directory", entries)
	}
}

// A foreground run as root gets its own verified copy beside the installed path,
// and remove deletes it.
func TestSessionAppRunCopy(t *testing.T) {
	unixInitOnly(t)
	var verified string
	a := testApp(t, func(_ context.Context, bundle string) error {
		verified = bundle
		return nil
	})
	exe, remove, err := a.runCopy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(exe))))
	if filepath.Dir(dir) != filepath.Dir(a.path) || !strings.HasPrefix(filepath.Base(dir), runCopyPrefix) {
		t.Fatalf("run copy launcher %s, want one in a %s directory beside %s", exe, runCopyPrefix, a.path)
	}
	if verified != filepath.Join(dir, AppName) {
		t.Fatalf("verified %q, want the run copy", verified)
	}
	if b, err := os.ReadFile(exe); err != nil || string(b) != "v1" {
		t.Fatalf("run copy launcher = %q, %v", b, err)
	}
	if _, err := os.Lstat(a.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the run wrote the installed path: %v", err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove left %s: %v", dir, err)
	}
}

func TestSessionAppRunCopyRefusedLeavesNothing(t *testing.T) {
	unixInitOnly(t)
	a := testApp(t, func(context.Context, string) error { return errAppInvalid })
	if _, _, err := a.runCopy(context.Background()); !errors.Is(err, errAppInvalid) {
		t.Fatalf("runCopy = %v, want errAppInvalid", err)
	}
	if dirs, _ := filepath.Glob(filepath.Join(filepath.Dir(a.path), runCopyPrefix+"*")); len(dirs) != 0 {
		t.Fatalf("a refused run left %v", dirs)
	}
}

// The sweep removes a dead run's copy and keeps one whose lock is still held.
func TestSweepRunCopiesKeepsLiveRuns(t *testing.T) {
	unixInitOnly(t)
	a := testApp(t, nil)
	liveExe, removeLive, err := a.runCopy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer removeLive()
	parent := filepath.Dir(a.path)
	stale := filepath.Join(parent, runCopyPrefix+"stale")
	if err := os.MkdirAll(filepath.Join(stale, AppName), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(stale, runLockName), "")
	sweepRunCopies(parent)
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the sweep kept a copy no run holds: %v", err)
	}
	if _, err := os.Stat(liveExe); err != nil {
		t.Fatalf("the sweep removed a live run's copy: %v", err)
	}
}

func TestLaunchdInstallRunsTheInstalledApp(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
	l := newLaunchd(t, r)
	if err := l.Install(context.Background(), testAppExe(t)); err != nil {
		t.Fatal(err)
	}
	plist, err := os.ReadFile(filepath.Join(filepath.Dir(l.plistPath), LaunchdLauncherLabel+".plist"))
	if err != nil {
		t.Fatal(err)
	}
	if strs := plistStrings(t, plist); !slices.Contains(strs, l.app.executable()) {
		t.Fatalf("launcher plist runs none of %q, want %s", strs, l.app.executable())
	}
	if got := installedVersion(t, l.app); got != "v1" {
		t.Fatalf("installed launcher = %q, want v1", got)
	}
}

// A refused bundle stops the install before any plist is written or any
// daemon is touched.
func TestLaunchdInstallStopsOnARefusedApp(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
	l := newLaunchd(t, r)
	l.app.verify = func(context.Context, string) error { return errAppInvalid }
	if err := l.Install(context.Background(), testAppExe(t)); !errors.Is(err, errAppInvalid) {
		t.Fatalf("Install = %v, want errAppInvalid", err)
	}
	for _, p := range l.plists() {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s written: %v", p, err)
		}
	}
	if len(r.calls) > 0 {
		t.Fatalf("commands ran: %q", r.calls)
	}
}

func TestCodeRequirement(t *testing.T) {
	if req, err := codeRequirement(AppBundleID, ""); err != nil || req != `identifier "io.localport.session"` {
		t.Errorf("ad-hoc requirement = %q, %v", req, err)
	}
	const sha = "fe8dd57e9c2c72b26bee46df1a0769ab217516ea"
	if req, err := codeRequirement(AppBundleID, sha); err != nil || req != `identifier "io.localport.session" and certificate leaf = H"`+sha+`"` {
		t.Errorf("release requirement = %q, %v", req, err)
	}
	if req, err := codeRequirement(CLIIdentifier, sha); err != nil || req != `identifier "io.localport.localport" and certificate leaf = H"`+sha+`"` {
		t.Errorf("CLI release requirement = %q, %v", req, err)
	}
	for _, bad := range []string{"FE8DD57E9C2C72B26BEE46DF1A0769AB217516EA", sha[:39], sha + `" or anchor trusted`} {
		if _, err := codeRequirement(AppBundleID, bad); !errors.Is(err, errAppInvalid) {
			t.Errorf("codeRequirement(%q) = %v, want errAppInvalid", bad, err)
		}
	}
}
