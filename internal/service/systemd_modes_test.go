package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// writeMarkedUnits writes our four units into dir, the agent unit running binary.
func writeMarkedUnits(t *testing.T, dir, binary string) {
	t.Helper()
	writeUnitsFor(t, dir, dir, binary)
}

// writeUnitsFor writes the four units carrying the marker into dir as written
// for the directory from: an `edit --full` copy when from is not dir.
func writeUnitsFor(t *testing.T, dir, from, binary string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range unitPaths(dir) {
		content := "[Unit]\n" + systemdMarker + "\n" + unitDirLine(from) + "\n"
		if filepath.Base(path) == SystemdUnit {
			content += "\n[Service]\nExecStart=" + binary + " run --service\n"
		}
		writeFile(t, path, content)
	}
}

// newPackageSystemd is a package-mode manager: the package's units in
// dirs.vendor, run by PackageExecutable.
func newPackageSystemd(t *testing.T, r *recorder) systemd {
	t.Helper()
	dirs := testSystemdDirs(t)
	writeMarkedUnits(t, dirs.vendor, PackageExecutable)
	s, err := detectSystemd(dirs, "systemctl", r.run, func() (string, error) { return PackageExecutable, nil })
	if err != nil {
		t.Fatal(err)
	}
	if !s.pkg {
		t.Fatal("the package's units in the vendor directory did not select package mode")
	}
	s.deviceDir = t.TempDir()
	return s
}

// enable links unit into a .wants directory of dirs.etc, as systemctl enable does.
func enable(t *testing.T, s systemd, target, unit string) string {
	t.Helper()
	dir := filepath.Join(s.dirs.etc, target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, unit)
	if err := os.Symlink(filepath.Join(s.dirs.vendor, unit), link); err != nil {
		t.Fatal(err)
	}
	return link
}

// mask links dirs.etc/unit to /dev/null, as systemctl mask does.
func mask(t *testing.T, s systemd, unit string) string {
	t.Helper()
	if err := os.MkdirAll(s.dirs.etc, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.dirs.etc, unit)
	if err := os.Symlink(os.DevNull, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// dirFiles lists the regular files and links under dir.
func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestDetectSystemdMode(t *testing.T) {
	unixInitOnly(t)
	executable := func() (string, error) { return exe, nil }
	for _, c := range []struct {
		name    string
		vendor  string
		wantPkg bool
	}{
		{"no vendor unit", "", false},
		// VENDOR is replaced by the test's vendor directory.
		{"the package's unit", "[Unit]\n" + systemdMarker + "\n" + unitDirLine("VENDOR") + "\n", true},
		{"a marked unit written for another directory", "[Unit]\n" + systemdMarker + "\n" + unitDirLine("/usr/local/lib/systemd/system") + "\n", false},
		{"a vendor unit without the marker", "[Unit]\nDescription=someone else\n", false},
	} {
		dirs := testSystemdDirs(t)
		if c.vendor != "" {
			if err := os.MkdirAll(dirs.vendor, 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dirs.vendor, SystemdUnit), strings.ReplaceAll(c.vendor, "VENDOR", dirs.vendor))
		}
		s, err := detectSystemd(dirs, "systemctl", (&recorder{}).run, executable)
		if err != nil || s.pkg != c.wantPkg {
			t.Errorf("%s: package mode = %v, %v, want %v", c.name, s.pkg, err, c.wantPkg)
		}
	}
}

// A tarball install's directory is the one already holding its agent unit,
// /usr/local first; a foreign agent unit there is refused.
func TestSystemdTarballDir(t *testing.T) {
	unixInitOnly(t)
	s := newSystemd(t, &recorder{})
	if dir, err := s.tarballDir(); dir != "" || err != nil {
		t.Fatalf("tarballDir with nothing installed = %q, %v", dir, err)
	}
	writeMarkedUnits(t, s.dirs.etc, exe)
	if dir, err := s.tarballDir(); dir != s.dirs.etc || err != nil {
		t.Fatalf("tarballDir with the /etc fallback install = %q, %v", dir, err)
	}
	writeMarkedUnits(t, s.dirs.local, exe)
	if dir, err := s.tarballDir(); dir != s.dirs.local || err != nil {
		t.Fatalf("tarballDir with /usr/local and an /etc copy = %q, %v", dir, err)
	}
	writeFile(t, s.agentUnit(), "[Service]\nExecStart=/usr/bin/someone-else\n")
	if _, err := s.tarballDir(); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("tarballDir with a foreign /usr/local unit = %v, want ErrForeignUnit", err)
	}
}

// failLocalWrites makes every unit write under dir fail with errno.
func failLocalWrites(t *testing.T, dir string, errno syscall.Errno) {
	t.Helper()
	saved := writeUnit
	writeUnit = func(path, marker string, content []byte) error {
		if filepath.Dir(path) == dir {
			return errDefinition.With(&fs.PathError{Op: "open", Path: path, Err: errno}, "write "+path)
		}
		return saved(path, marker, content)
	}
	t.Cleanup(func() { writeUnit = saved })
}

// On a read-only /usr/local the units go to /etc/systemd/system; any other
// write failure is returned and nothing is written to /etc.
func TestSystemdInstallFallsBackToEtcOnlyOnReadOnlyLocal(t *testing.T) {
	unixInitOnly(t)
	s := newSystemd(t, &recorder{out: map[string]string{systemdStateQuery: systemdIdle}})
	failLocalWrites(t, s.dirs.local, syscall.EROFS)
	if err := s.Install(context.Background(), exe); err != nil {
		t.Fatal(err)
	}
	for _, path := range unitPaths(s.dirs.etc) {
		if _, err := owned(path, systemdMarker); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s not written: %v", path, err)
		}
	}
	if dir, err := s.tarballDir(); dir != s.dirs.etc || err != nil {
		t.Fatalf("tarballDir after the fallback install = %q, %v", dir, err)
	}

	denied := newSystemd(t, &recorder{})
	failLocalWrites(t, denied.dirs.local, syscall.EACCES)
	if err := denied.Install(context.Background(), exe); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("Install with /usr/local denied = %v, want the EACCES failure", err)
	}
	if files := dirFiles(t, denied.dirs.etc); len(files) > 0 {
		t.Fatalf("a failure other than EROFS fell back to /etc: %q", files)
	}
}

// An existing install in the /etc fallback is upgraded in place, never moved.
func TestSystemdUpgradeKeepsTheEtcFallbackInstall(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("active", "active", "active", "active")}}
	s := newSystemd(t, r)
	writeMarkedUnits(t, s.dirs.etc, "/opt/localport/bin/localport")
	if err := s.Upgrade(context.Background(), "/opt/localport/bin/localport"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(t, filepath.Join(s.dirs.etc, SystemdUnit)), "ExecStart=/opt/localport/bin/localport run --service") {
		t.Fatal("the /etc fallback unit was not rewritten")
	}
	if files := dirFiles(t, s.dirs.local); len(files) > 0 {
		t.Fatalf("upgrade wrote /usr/local beside the /etc install: %q", files)
	}
	r.calls = nil
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if files := dirFiles(t, s.dirs.etc); len(files) > 0 {
		t.Fatalf("uninstall left %q", files)
	}
}

// An /etc fallback install whose administrator replaced one unit after the
// first with a mask upgrades and uninstalls around it: no write or remove
// touches the mask, and every other unit is rewritten, then removed.
func TestSystemdEtcFallbackWritesAndRemovesAroundAMask(t *testing.T) {
	unixInitOnly(t)
	for _, c := range []struct {
		name string
		mask func(path string)
	}{
		{"link to /dev/null", func(path string) {
			if err := os.Symlink(os.DevNull, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"empty file", func(path string) { writeFile(t, path, "") }},
	} {
		r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("active", "inactive", "active", "active", SystemdLauncherSocket)}}
		s := newSystemd(t, r)
		const binary = "/opt/localport/bin/localport"
		writeMarkedUnits(t, s.dirs.etc, binary)
		maskPath := filepath.Join(s.dirs.etc, SystemdLauncherSocket)
		if err := os.Remove(maskPath); err != nil {
			t.Fatal(err)
		}
		c.mask(maskPath)
		maskIntact := func(when string) {
			t.Helper()
			if !isMask(maskPath) {
				t.Errorf("%s: the mask is gone or changed %s", c.name, when)
			}
		}
		if err := s.Upgrade(context.Background(), binary); err != nil {
			t.Errorf("%s: Upgrade = %v", c.name, err)
			continue
		}
		maskIntact("after upgrade")
		generated, err := systemdUnits(s.dirs.etc, binary, SessionExecutable(binary))
		if err != nil {
			t.Fatal(err)
		}
		for i, path := range unitPaths(s.dirs.etc) {
			if path != maskPath && readFile(t, path) != string(generated[systemdUnitNames[i]]) {
				t.Errorf("%s: upgrade did not rewrite %s", c.name, path)
			}
		}
		r.calls = nil
		if err := s.Uninstall(context.Background()); err != nil {
			t.Errorf("%s: Uninstall = %v", c.name, err)
			continue
		}
		maskIntact("after uninstall")
		if files := dirFiles(t, s.dirs.etc); !slices.Equal(files, []string{maskPath}) {
			t.Errorf("%s: uninstall left %q, want only the mask", c.name, files)
		}
	}
}

// An /etc fallback install whose administrator replaced the agent unit with a
// mask is still found by its other units: it is installed, uninstall disables
// and stops it and leaves only the mask, and the package's owner check names
// it with the binary its launcher service runs.
func TestSystemdEtcFallbackInstallWithTheAgentMasked(t *testing.T) {
	unixInitOnly(t)
	const binary = "/opt/localport/bin/localport"
	maskAgent := func(dir string) string {
		path := filepath.Join(dir, SystemdUnit)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(os.DevNull, path); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, SystemdLauncherService), "[Unit]\n"+systemdMarker+"\n"+unitDirLine(dir)+"\n\n[Service]\nExecStart="+SessionExecutable(binary)+" launcher\n")
		return path
	}

	r := &recorder{out: map[string]string{}}
	s := newSystemd(t, r)
	writeMarkedUnits(t, s.dirs.etc, binary)
	maskPath := maskAgent(s.dirs.etc)
	if installed, err := s.Installed(); !installed || err != nil {
		t.Fatalf("Installed with the agent masked = %v, %v, want true", installed, err)
	}
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatalf("Uninstall with the agent masked = %v", err)
	}
	if !slices.Contains(r.calls, "systemctl disable --now "+SystemdLauncherSocket+" "+SystemdStatusSocket) {
		t.Fatalf("uninstall commands = %q, want the launcher sockets disabled", r.calls)
	}
	if files := dirFiles(t, s.dirs.etc); !slices.Equal(files, []string{maskPath}) {
		t.Fatalf("uninstall left %q, want only the mask", files)
	}

	pkg := newPackageSystemd(t, &recorder{})
	writeMarkedUnits(t, pkg.dirs.etc, binary)
	maskAgent(pkg.dirs.etc)
	err := pkg.checkOwner()
	if text, _ := errcode.Render(err); !errors.Is(err, ErrOtherInstall) || !strings.Contains(text, "runs "+binary) {
		t.Fatalf("package owner check beside the masked binary install = %v, want ErrOtherInstall naming %s", err, binary)
	}
}

// An /etc fallback write refuses before its first write when any unit it would
// replace is not ours, the last one included, so it leaves no partial set.
func TestSystemdEtcFallbackRefusesBeforeTheFirstWrite(t *testing.T) {
	unixInitOnly(t)
	s := newSystemd(t, &recorder{})
	copyPath := filepath.Join(s.dirs.etc, SystemdLauncherService)
	writeFile(t, copyPath, "[Unit]\n"+systemdMarker+"\n"+unitDirLine(s.dirs.local)+"\n")
	failLocalWrites(t, s.dirs.local, syscall.EROFS)
	if err := s.writeUnits(exe); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("/etc fallback write over a copy of the last unit = %v, want ErrForeignUnit", err)
	}
	if files := dirFiles(t, s.dirs.etc); !slices.Equal(files, []string{copyPath}) {
		t.Fatalf("the refused write left %q, want only the copy", files)
	}
}

// A tarball install in /usr/local upgrades with its agent masked in /etc: the
// mask is the administrator's, never read as a foreign unit, and stays.
func TestSystemdTarballUpgradeWithTheAgentMasked(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("inactive", "active", "active", "active", SystemdUnit)}}
	s := newSystemd(t, r)
	writeMarkedUnits(t, s.dirs.local, exe)
	maskPath := mask(t, s, SystemdUnit)
	if err := s.Upgrade(context.Background(), "/usr/local/bin/localport"); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(maskPath); err != nil || target != os.DevNull {
		t.Fatalf("mask = %q, %v after upgrade", target, err)
	}
	link := enable(t, s, "multi-user.target.wants", SystemdUnit)
	r.calls = nil
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the enablement link a mask leaves is still there: %v", err)
	}
	if target, err := os.Readlink(maskPath); err != nil || target != os.DevNull {
		t.Fatalf("mask = %q, %v after uninstall", target, err)
	}
	if files := dirFiles(t, s.dirs.local); len(files) > 0 {
		t.Fatalf("uninstall left %q", files)
	}
}

// Masks an uninstall kept, with no install left, are no install and no
// foreign file: Installed is false, Uninstall reports not installed, and
// Check refuses install with the mask remedy. systemd masks a unit by a link
// to /dev/null or by an empty file.
func TestSystemdTarballKeptMasksAreNotAnInstall(t *testing.T) {
	unixInitOnly(t)
	for _, c := range []struct {
		name string
		mask func(s systemd, unit string)
	}{
		{"link to /dev/null", func(s systemd, unit string) { mask(t, s, unit) }},
		{"empty file", func(s systemd, unit string) { writeFile(t, filepath.Join(s.dirs.etc, unit), "") }},
	} {
		r := &recorder{out: map[string]string{}}
		s := newSystemd(t, r)
		if err := os.MkdirAll(s.dirs.etc, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, unit := range []string{SystemdUnit, SystemdLauncherSocket} {
			c.mask(s, unit)
			r.out["systemctl show -p LoadState,FragmentPath,DropInPaths "+unit] = "LoadState=masked\nFragmentPath=" + filepath.Join(s.dirs.etc, unit) + "\n"
		}
		if installed, err := s.Installed(); installed || err != nil {
			t.Errorf("%s: Installed = %v, %v, want false", c.name, installed, err)
		}
		if err := s.Uninstall(context.Background()); !errors.Is(err, ErrNotInstalled) {
			t.Errorf("%s: Uninstall = %v, want ErrNotInstalled", c.name, err)
		}
		if _, err := s.Check(); !errors.Is(err, ErrForeignUnit) || !errors.Is(err, ErrMaskedUnit) {
			t.Errorf("%s: Check = %v, want ErrForeignUnit caused by ErrMaskedUnit", c.name, err)
		}
	}
}

// An administrator's `edit --full` copy in /etc names the directory it was
// copied from, so it is never the install: uninstall keeps it and lists it,
// it is then no install for Installed or the package's owner check, and an
// /etc fallback install refuses to replace it.
func TestSystemdEditFullCopyIsNeverTheInstall(t *testing.T) {
	unixInitOnly(t)
	s := newSystemd(t, &recorder{})
	writeMarkedUnits(t, s.dirs.local, exe)
	writeUnitsFor(t, s.dirs.etc, s.dirs.local, exe)
	copyPath := filepath.Join(s.dirs.etc, SystemdUnit)
	copyText := readFile(t, copyPath)
	dropIn := filepath.Join(s.dirs.etc, SystemdUnit+".d", "override.conf")
	writeFile(t, dropIn, "[Service]\nEnvironment=X=1\n")
	maskPath := filepath.Join(s.dirs.etc, "localport-unrelated.service")
	if err := os.Symlink(os.DevNull, maskPath); err != nil {
		t.Fatal(err)
	}

	kept, err := s.KeptOverrides()
	want := append(unitPaths(s.dirs.etc)[:1], dropIn)
	want = append(want, unitPaths(s.dirs.etc)[1:]...)
	if err != nil || !slices.Equal(kept, want) {
		t.Fatalf("KeptOverrides = %q, %v, want %q", kept, err, want)
	}
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, copyPath); got != copyText {
		t.Fatalf("uninstall changed the copy to %q", got)
	}
	if installed, err := s.Installed(); installed || err != nil {
		t.Fatalf("Installed with only the copy left = %v, %v, want false", installed, err)
	}
	if dir, err := s.tarballDir(); dir != "" || err != nil {
		t.Fatalf("tarballDir with only the copy left = %q, %v", dir, err)
	}
	pkg := newPackageSystemd(t, &recorder{})
	writeUnitsFor(t, pkg.dirs.etc, s.dirs.local, exe)
	if err := pkg.checkOwner(); err != nil {
		t.Fatalf("package owner check with a leftover copy = %v, want none", err)
	}

	failLocalWrites(t, s.dirs.local, syscall.EROFS)
	if err := s.writeUnits(exe); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("/etc fallback write over the copy = %v, want ErrForeignUnit", err)
	}
	if got := readFile(t, copyPath); got != copyText {
		t.Fatalf("the /etc fallback write replaced the copy with %q", got)
	}
}

// KeptOverrides leaves out masks and the units of an /etc fallback install.
func TestSystemdKeptOverridesSkipsMasksAndTheFallbackInstall(t *testing.T) {
	unixInitOnly(t)
	s := newSystemd(t, &recorder{})
	writeMarkedUnits(t, s.dirs.etc, exe)
	if kept, err := s.KeptOverrides(); len(kept) > 0 || err != nil {
		t.Fatalf("KeptOverrides over the /etc fallback install = %q, %v", kept, err)
	}
	masked := newSystemd(t, &recorder{})
	mask(t, masked, SystemdUnit)
	if kept, err := masked.KeptOverrides(); len(kept) > 0 || err != nil {
		t.Fatalf("KeptOverrides with a mask = %q, %v", kept, err)
	}
}

// Package mode enables, restarts and disables the package's units and never
// writes or removes a file in the vendor directory, or a unit anywhere.
func TestSystemdPackageModeWritesNoUnit(t *testing.T) {
	unixInitOnly(t)
	// Nothing runs before the install; the upgrade finds everything running.
	r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("inactive", "inactive", "inactive", "inactive")}}
	s := newPackageSystemd(t, r)
	vendor := map[string]string{}
	for _, path := range unitPaths(s.dirs.vendor) {
		vendor[path] = readFile(t, path)
	}
	if err := s.Install(context.Background(), PackageExecutable); err != nil {
		t.Fatal(err)
	}
	want := []string{
		systemdStateQuery,
		"systemctl daemon-reload",
		"systemctl enable --now " + SystemdLauncherSocket + " " + SystemdStatusSocket,
		"systemctl try-restart " + SystemdLauncherService,
		"systemctl enable " + SystemdUnit,
		"systemctl restart " + SystemdUnit,
		systemdSocketCat,
	}
	if !slices.Equal(r.calls, want) {
		t.Fatalf("install commands = %q, want %q", r.calls, want)
	}
	r.calls = nil
	r.out[systemdStateQuery] = systemdShow("active", "active", "active", "active")
	if err := s.Upgrade(context.Background(), PackageExecutable); err != nil {
		t.Fatal(err)
	}
	// The sockets are as Install recorded them: only the launcher restarts.
	if want := []string{systemdStateQuery, "systemctl daemon-reload", "systemctl stop " + SystemdUnit, systemdSocketCat, "systemctl restart " + SystemdLauncherService, "systemctl start " + SystemdUnit}; !slices.Equal(r.calls, want) {
		t.Fatalf("upgrade commands = %q, want %q", r.calls, want)
	}
	enable(t, s, "multi-user.target.wants", SystemdUnit)
	r.calls = nil
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"systemctl disable --now " + SystemdUnit,
		"systemctl disable --now " + SystemdLauncherSocket + " " + SystemdStatusSocket,
		"systemctl stop " + SystemdLauncherService,
		"systemctl daemon-reload",
	}; !slices.Equal(r.calls, want) {
		t.Fatalf("uninstall commands = %q, want %q", r.calls, want)
	}
	for path, content := range vendor {
		if got := readFile(t, path); got != content {
			t.Errorf("%s changed to %q", path, got)
		}
	}
	if files := dirFiles(t, s.dirs.vendor); len(files) != len(vendor) {
		t.Errorf("vendor directory holds %q", files)
	}
	for _, dir := range []string{s.dirs.local, s.dirs.etc} {
		if files := dirFiles(t, dir); len(files) > 0 {
			t.Errorf("package mode left files in %s: %q", dir, files)
		}
	}
}

// In package mode the units are always on disk: the service is installed when
// any of the four runs or has a persistent enablement link, masked or not.
func TestSystemdPackageInstalled(t *testing.T) {
	unixInitOnly(t)
	inactive := systemdShow("inactive", "inactive", "inactive", "inactive")
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, s systemd)
		state string
		want  bool
	}{
		{"shipped only", func(*testing.T, systemd) {}, inactive, false},
		{"enabled", func(t *testing.T, s systemd) {
			enable(t, s, "sockets.target.wants", SystemdLauncherSocket)
			enable(t, s, "multi-user.target.wants", SystemdUnit)
		}, inactive, true},
		{"disabled and stopped", func(t *testing.T, s systemd) {
			if err := os.MkdirAll(filepath.Join(s.dirs.etc, "multi-user.target.wants"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, inactive, false},
		{"active, not enabled", func(*testing.T, systemd) {}, systemdShow("active", "inactive", "inactive", "inactive"), true},
		{"masked after enable", func(t *testing.T, s systemd) {
			enable(t, s, "multi-user.target.wants", SystemdUnit)
			mask(t, s, SystemdUnit)
		}, systemdShow("inactive", "inactive", "inactive", "inactive", SystemdUnit), true},
		{"masked, never enabled", func(t *testing.T, s systemd) { mask(t, s, SystemdUnit) },
			systemdShow("inactive", "inactive", "inactive", "inactive", SystemdUnit), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{out: map[string]string{systemdStateQuery: c.state}}
			s := newPackageSystemd(t, r)
			c.setup(t, s)
			if got, err := s.Installed(); err != nil || got != c.want {
				t.Fatalf("Installed = %v, %v, want %v", got, err, c.want)
			}
		})
	}
}

// The session launcher decides its status socket from StatusPathOwned,
// which in package mode reads the service state from any binary, the
// package's /usr/bin/localport-session included; only a binary install's
// units beside the package refuse it. Installed still refuses a binary that
// is not the package's.
func TestSystemdPackageStatusPathFromTheSessionLauncher(t *testing.T) {
	unixInitOnly(t)
	for _, exe := range []string{SessionExecutable(PackageExecutable), "/usr/local/bin/localport-session"} {
		t.Run(exe, func(t *testing.T) {
			r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("active", "active", "active", "inactive")}}
			s := newPackageSystemd(t, r)
			s.executable = func() (string, error) { return exe, nil }
			if got, err := s.StatusPathOwned(); err != nil || !got {
				t.Fatalf("StatusPathOwned from %s = %v, %v, want true", exe, got, err)
			}
			if _, err := s.Installed(); !errors.Is(err, ErrOtherInstall) {
				t.Fatalf("Installed from %s = %v, want ErrOtherInstall", exe, err)
			}
		})
	}
	s := newPackageSystemd(t, &recorder{})
	writeMarkedUnits(t, s.dirs.local, "/usr/local/bin/localport")
	if _, err := s.StatusPathOwned(); !errors.Is(err, ErrOtherInstall) {
		t.Fatalf("StatusPathOwned beside a binary install = %v, want ErrOtherInstall", err)
	}
}

// Uninstall removes the enablement links a mask leaves (only symlinks named
// after our units in *.wants and *.requires directories) and keeps the mask
// and every other file in /etc.
func TestSystemdPackageUninstallKeepsTheMask(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("inactive", "active", "active", "inactive", SystemdUnit)}}
	s := newPackageSystemd(t, r)
	wants := enable(t, s, "multi-user.target.wants", SystemdUnit)
	requires := enable(t, s, "network-online.target.requires", SystemdUnit)
	sockets := enable(t, s, "sockets.target.wants", SystemdLauncherSocket)
	other := enable(t, s, "multi-user.target.wants", "someone-else.service")
	upholds := enable(t, s, "multi-user.target.upholds", SystemdUnit)
	maskPath := mask(t, s, SystemdUnit)
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{wants, requires, sockets} {
		if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there: %v", gone, err)
		}
	}
	for _, kept := range []string{other, upholds, maskPath} {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s was removed: %v", kept, err)
		}
	}
	if target, err := os.Readlink(maskPath); err != nil || target != os.DevNull {
		t.Errorf("mask = %q, %v", target, err)
	}
	r.out[systemdStateQuery] = systemdShow("inactive", "inactive", "inactive", "inactive", SystemdUnit)
	if got, err := s.Installed(); err != nil || got {
		t.Errorf("Installed after uninstall = %v, %v", got, err)
	}
}

// One install owns the device service: in package mode a binary install's
// agent unit, or a running binary that is not the package's, refuses
// Installed, Check, Install and Upgrade before anything runs or is written,
// and Uninstall leaves the other install's service alone.
func TestSystemdPackageRefusesAnotherInstall(t *testing.T) {
	unixInitOnly(t)
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, s *systemd)
	}{
		{"binary install in /usr/local", func(t *testing.T, s *systemd) {
			writeMarkedUnits(t, s.dirs.local, "/usr/local/bin/localport")
		}},
		{"binary install in /etc", func(t *testing.T, s *systemd) {
			writeMarkedUnits(t, s.dirs.etc, "/opt/localport/bin/localport")
		}},
		{"another running binary", func(t *testing.T, s *systemd) {
			s.executable = func() (string, error) { return "/usr/local/bin/localport", nil }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{}
			s := newPackageSystemd(t, r)
			c.setup(t, &s)
			before := map[string][]string{}
			for _, dir := range []string{s.dirs.vendor, s.dirs.local, s.dirs.etc} {
				before[dir] = dirFiles(t, dir)
			}
			if _, err := s.Installed(); !errors.Is(err, ErrOtherInstall) {
				t.Errorf("Installed = %v, want ErrOtherInstall", err)
			}
			if _, err := s.Check(); !errors.Is(err, ErrOtherInstall) {
				t.Errorf("Check = %v, want ErrOtherInstall", err)
			}
			if err := s.Install(context.Background(), PackageExecutable); !errors.Is(err, ErrOtherInstall) {
				t.Errorf("Install = %v, want ErrOtherInstall", err)
			}
			if err := s.Upgrade(context.Background(), PackageExecutable); !errors.Is(err, ErrOtherInstall) {
				t.Errorf("Upgrade = %v, want ErrOtherInstall", err)
			}
			if len(r.calls) > 0 {
				t.Errorf("commands ran: %q", r.calls)
			}
			for dir, files := range before {
				if got := dirFiles(t, dir); !slices.Equal(got, files) {
					t.Errorf("%s changed from %q to %q", dir, files, got)
				}
			}
		})
	}

	r := &recorder{}
	s := newPackageSystemd(t, r)
	writeMarkedUnits(t, s.dirs.local, "/usr/local/bin/localport")
	if err := s.Uninstall(context.Background()); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Uninstall beside a binary install = %v, want ErrNotInstalled naming it", err)
	}
	if len(r.calls) > 0 {
		t.Fatalf("Uninstall ran commands against the other install's units: %q", r.calls)
	}
}

// An administrator's `edit --full` copy of the package's unit names the
// package binary: it is not another install.
func TestSystemdPackageAcceptsAnEditFullCopy(t *testing.T) {
	unixInitOnly(t)
	show := func(name string) string { return "systemctl show -p LoadState,FragmentPath,DropInPaths " + name }
	r := &recorder{out: map[string]string{}}
	s := newPackageSystemd(t, r)
	writeUnitsFor(t, s.dirs.etc, s.dirs.vendor, PackageExecutable)
	for _, name := range systemdUnitNames {
		r.out[show(name)] = "FragmentPath=" + filepath.Join(s.dirs.etc, name) + "\nDropInPaths=\n"
	}
	dropIns, err := s.Check()
	if err != nil {
		t.Fatalf("Check with edit --full copies = %v", err)
	}
	if len(dropIns) != len(systemdUnitNames) {
		t.Fatalf("Check lists %q, want each copy", dropIns)
	}
	for _, d := range dropIns {
		if !strings.Contains(d, "edit --full") || strings.Contains(d, "which runs") {
			t.Errorf("listed %q, want the copy without another binary", d)
		}
	}
}

// Check accepts the mode's unit through another path to the same file and an
// `edit --full` copy in /etc running the running binary; it refuses a copy
// running another binary (ErrStaleOverride), before and after an install,
// and any other fragment.
func TestSystemdCheckFragments(t *testing.T) {
	unixInitOnly(t)
	show := "systemctl show -p LoadState,FragmentPath,DropInPaths " + SystemdUnit

	r := &recorder{out: map[string]string{}}
	s := newPackageSystemd(t, r)
	root := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(s.dirs.vendor))))
	lib := filepath.Join(root, "lib")
	if err := os.Symlink(filepath.Join(root, "usr", "lib"), lib); err != nil {
		t.Fatal(err)
	}
	r.out[show] = "FragmentPath=" + filepath.Join(lib, "systemd", "system", SystemdUnit) + "\n"
	if _, err := s.Check(); err != nil {
		t.Fatalf("Check with the vendor unit through /lib = %v", err)
	}

	r = &recorder{out: map[string]string{}}
	tarball := newSystemd(t, r)
	r.out[show] = "FragmentPath=" + filepath.Join(tarball.dirs.etc, SystemdUnit) + "\n"
	// Before an install: a copy left by an earlier one.
	writeUnitsFor(t, tarball.dirs.etc, tarball.dirs.local, "/opt/old/localport")
	if _, err := tarball.Check(); !errors.Is(err, ErrForeignUnit) || !errors.Is(err, ErrStaleOverride) {
		t.Fatalf("Check with a leftover copy running another binary = %v, want ErrForeignUnit caused by ErrStaleOverride", err)
	}
	writeMarkedUnits(t, tarball.dirs.local, exe)
	if _, err := tarball.Check(); !errors.Is(err, ErrStaleOverride) {
		t.Fatalf("Check with a copy running another binary = %v, want ErrStaleOverride", err)
	}
	if text, _ := errcode.Render(func() error { _, err := tarball.Check(); return err }()); !strings.Contains(text, "/opt/old/localport") || !strings.Contains(text, "systemctl revert "+SystemdUnit) {
		t.Fatalf("stale copy refusal = %q, want the binary it runs and the revert remedy", text)
	}
	writeUnitsFor(t, tarball.dirs.etc, tarball.dirs.local, exe)
	dropIns, err := tarball.Check()
	if err != nil || len(dropIns) != 1 || !strings.Contains(dropIns[0], "edit --full") {
		t.Fatalf("Check with an edit --full copy running this binary = %q, %v, want it listed", dropIns, err)
	}

	writeFile(t, filepath.Join(tarball.dirs.etc, SystemdUnit), "[Service]\nExecStart=/usr/bin/someone-else\n")
	if _, err := tarball.Check(); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("Check with an unmarked /etc fragment = %v, want ErrForeignUnit", err)
	}
	r.out[show] = "FragmentPath=/opt/elsewhere/" + SystemdUnit + "\n"
	writeMarkedUnits(t, tarball.dirs.etc, exe)
	if _, err := tarball.Check(); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("Check with a fragment outside /etc = %v, want ErrForeignUnit", err)
	}
}
