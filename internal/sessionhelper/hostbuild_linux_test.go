//go:build linux && cgo

package sessionhelper

import (
	"bufio"
	"bytes"
	"debug/elf"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/testroot"
)

// These tests run builds through a real loader in a chroot host root
// (loaderRoot) with /proc mounted, so the loader resolves /proc/self/fd as
// under the launcher's /proc/1/root. They need root and CAP_SYS_ADMIN, which
// the privileged containers of `make test-host-mode` have.

// selfBuild is this test binary as a host build: built with cgo, it is
// dynamically linked, and TestMain answers a load check.
type selfBuild struct {
	path   string
	interp string
}

func loadSelfBuild(t *testing.T) selfBuild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	interp, err := interpreter(f)
	if err != nil {
		t.Skipf("the test binary is not dynamically linked: %v", err)
	}
	return selfBuild{path: exe, interp: interp}
}

func isGlibc(loader string) bool { return strings.HasPrefix(path.Base(loader), "ld-linux") }

// requireChroot skips, or fails under LOCALPORT_REQUIRE_ROOT_TESTS, unless
// this process may chroot and mount.
func requireChroot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		testroot.Require(t, "needs root to chroot")
	}
	dir := t.TempDir()
	if err := syscall.Mount("proc", dir, "proc", 0, ""); err != nil {
		testroot.Require(t, "needs CAP_SYS_ADMIN to mount /proc (a host or a privileged container): "+err.Error())
	}
	_ = syscall.Unmount(dir, syscall.MNT_DETACH)
}

// loaderList returns every path `<loader> --list prog` prints, the loader's
// own included; glibc and musl print the same form.
func loaderList(t *testing.T, loader, prog string) []string {
	t.Helper()
	out, err := exec.Command(loader, "--list", prog).Output()
	if err != nil {
		t.Fatalf("%s --list %s: %v", loader, prog, err)
	}
	var paths []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		for i, f := range fields {
			if strings.HasPrefix(f, "/") && (i == 0 || fields[i-1] == "=>") {
				paths = append(paths, f)
			}
		}
	}
	return paths
}

// loaderRoot builds a host root with /proc mounted, the files the system
// loader resolves for progs at their own paths, and a /bin/sh copied from
// progs[0] naming loader as its PT_INTERP. pam adds /etc/pam.d and
// hostLibPAM's files. skip lists library base names to leave out.
func loaderRoot(t *testing.T, loader string, progs []string, pam bool, skip ...string) string {
	t.Helper()
	root := t.TempDir()
	var files []string
	for _, prog := range progs {
		files = append(files, loaderList(t, loader, prog)...)
	}
	if pam {
		files = append(files, hostLibPAM(t, loader)...)
	}
	for _, p := range files {
		if slices.Contains(skip, path.Base(p)) {
			continue
		}
		mustMkdir(t, filepath.Join(root, path.Dir(p)))
		copyFileForTest(t, p, filepath.Join(root, p))
	}
	mustMkdir(t, filepath.Join(root, "bin"))
	copyFileForTest(t, withInterpreter(t, progs[0], loader), filepath.Join(root, "bin/sh"))
	if pam {
		mustMkdir(t, filepath.Join(root, "etc/pam.d"))
	}
	mountProc(t, root)
	return root
}

// hostLibPAM returns the libpam this process loaded, at its soname path, and
// the files the system loader resolves for it; nil when this build or the
// system has no libpam.
func hostLibPAM(t *testing.T, loader string) []string {
	t.Helper()
	if !pamAvailable() {
		return nil
	}
	mapped := mappedLibrary(t, func(base string) bool { return strings.HasPrefix(base, "libpam.so") })
	lib := filepath.Join(filepath.Dir(mapped), "libpam.so.0")
	return append([]string{lib}, loaderList(t, loader, lib)...)
}

// mappedLibrary returns the first file in this process's memory map whose
// base name match accepts.
func mappedLibrary(t *testing.T, match func(base string) bool) string {
	t.Helper()
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if p := fields[len(fields)-1]; match(filepath.Base(p)) {
			return p
		}
	}
	t.Fatal("no matching library in /proc/self/maps")
	return ""
}

func mountProc(t *testing.T, root string) {
	t.Helper()
	mustMkdir(t, filepath.Join(root, "proc"))
	if err := syscall.Mount("proc", filepath.Join(root, "proc"), "proc", 0, ""); err != nil {
		t.Fatalf("mount /proc in %s: %v", root, err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(filepath.Join(root, "proc"), syscall.MNT_DETACH) })
}

// withInterpreter copies the build at src to a new file whose PT_INTERP is
// interp, standing in for a build linked against another loader.
func withInterpreter(t *testing.T, src, interp string) string {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	i := slices.IndexFunc(f.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
	p := f.Progs[i]
	if uint64(len(interp)) >= p.Filesz {
		t.Skipf("%s does not fit the PT_INTERP segment", interp)
	}
	seg := b[p.Off : p.Off+p.Filesz]
	clear(seg)
	copy(seg, interp)
	dst := filepath.Join(t.TempDir(), "localport-session")
	mustWrite(t, dst, b)
	return dst
}

// withoutInterpreter copies the build at src to a new file whose PT_INTERP
// program header is PT_NULL, standing in for a statically linked program.
func withoutInterpreter(t *testing.T, src string) string {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	i := slices.IndexFunc(f.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
	var phoff, phentsize uint64
	if f.Class == elf.ELFCLASS64 {
		phoff, phentsize = f.ByteOrder.Uint64(b[0x20:]), uint64(f.ByteOrder.Uint16(b[0x36:]))
	} else {
		phoff, phentsize = uint64(f.ByteOrder.Uint32(b[0x1c:])), uint64(f.ByteOrder.Uint16(b[0x2a:]))
	}
	f.ByteOrder.PutUint32(b[phoff+uint64(i)*phentsize:], uint32(elf.PT_NULL))
	dst := filepath.Join(t.TempDir(), "static")
	mustWrite(t, dst, b)
	return dst
}

func openAll(t *testing.T, paths []string) []*os.File {
	t.Helper()
	var files []*os.File
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		files = append(files, f)
	}
	return files
}

// The helper checks its own root without a chroot: this test binary loads
// through the system loader.
func TestLoadCheckOnTheRealRoot(t *testing.T) {
	self := loadSelfBuild(t)
	loader, err := hostLoader("/")
	if err != nil {
		t.Fatal(err)
	}
	f := openAll(t, []string{self.path})[0]
	pam, err := loadsOn("/", loader, f)
	if err != nil {
		t.Fatalf("the test binary does not load on this system: %v", err)
	}
	if pam != pamAvailable() {
		t.Fatalf("the load check reports PAM %v, this process %v", pam, pamAvailable())
	}
}

// HostPAM and pickHostBuild pick the first build the host's loader loads,
// in the host's root as the launcher sees it (a chroot).
func TestHostBuildSelection(t *testing.T) {
	requireChroot(t)
	self := loadSelfBuild(t)
	// A build for another loader, as the image's other libc build is.
	otherInterp := "/lib/ld-musl-x86_64.so.1"
	if !isGlibc(self.interp) {
		otherInterp = "/lib64/ld-linux-x86-64.so.2"
	}
	other := withInterpreter(t, self.path, otherInterp)
	static := withoutInterpreter(t, self.path)
	// A library the build links: libpam is loaded at run time, not linked.
	f, err := elf.Open(self.path)
	if err != nil {
		t.Fatal(err)
	}
	libs, err := f.ImportedLibraries()
	_ = f.Close()
	if err != nil || len(libs) == 0 {
		t.Fatalf("the test binary's libraries: %v %v", libs, err)
	}
	if slices.Contains(libs, "libpam.so.0") {
		t.Fatalf("the test binary links libpam: %v", libs)
	}
	missing := libs[0]

	for _, tc := range []struct {
		name    string
		root    func(t *testing.T) string
		want    string // build picked; "" when none loads
		wantErr string
		// noLibPAM: the host has a PAM configuration but no libpam, so the
		// build loads, HostPAM is false and pickHostBuild refuses it; a want
		// also turns into that refusal when this test build loads no libpam.
		noLibPAM bool
	}{
		{name: "host with PAM", root: func(t *testing.T) string { return loaderRoot(t, self.interp, []string{self.path}, true) }, want: self.path},
		{name: "host without PAM", root: func(t *testing.T) string { return loaderRoot(t, self.interp, []string{self.path}, false) }, want: self.path},
		{name: "PAM configuration without libpam", want: self.path, noLibPAM: true, root: func(t *testing.T) string {
			return loaderRoot(t, self.interp, []string{self.path}, true, "libpam.so.0")
		}},
		{name: "loader in another directory", want: self.path, root: func(t *testing.T) string {
			// Some hosts keep the x86_64 glibc loader in /lib, with no /lib64.
			root := loaderRoot(t, self.interp, []string{self.path}, true)
			moved := "/x/" + path.Base(self.interp)
			mustMkdir(t, filepath.Join(root, "x"))
			if err := os.Rename(filepath.Join(root, self.interp), filepath.Join(root, moved)); err != nil {
				t.Fatal(err)
			}
			copyFileForTest(t, withInterpreter(t, self.path, moved), filepath.Join(root, "bin/sh"))
			return root
		}},
		{name: "no dynamic host program", wantErr: "no dynamic loader", root: func(t *testing.T) string {
			root := t.TempDir()
			mustMkdir(t, filepath.Join(root, "bin"))
			copyFileForTest(t, static, filepath.Join(root, "bin/sh"))
			mustMkdir(t, filepath.Join(root, "etc/pam.d"))
			return root
		}},
		{name: "unknown loader", wantErr: "the host loader is", root: func(t *testing.T) string {
			root := loaderRoot(t, self.interp, []string{self.path}, true)
			unknown := "/lib/ld-unknown.so.1"
			mustMkdir(t, filepath.Join(root, "lib"))
			mustWrite(t, filepath.Join(root, unknown), nil)
			copyFileForTest(t, withInterpreter(t, self.path, unknown), filepath.Join(root, "bin/sh"))
			return root
		}},
		{name: "needed library missing", wantErr: "refused it", root: func(t *testing.T) string {
			return loaderRoot(t, self.interp, []string{self.path}, true, missing)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tc.root(t)
			paths := []string{other, self.path}
			pam, err := hostmode.HostHasPAM(root)
			if err != nil {
				t.Fatal(err)
			}
			gotPAM, err := HostPAM(root, paths, t.Logf)
			if err != nil {
				t.Fatal(err)
			}
			if wantPAM := pam && tc.want != "" && !tc.noLibPAM && pamAvailable(); gotPAM != wantPAM {
				t.Errorf("HostPAM = %v, want %v", gotPAM, wantPAM)
			}
			// A host without PAM takes the first loadable build.
			loader, got, err := pickHostBuild(root, openAll(t, paths), pam)
			if pam && tc.want != "" && (tc.noLibPAM || !pamAvailable()) {
				// The build loads but not with the host's libpam: refused.
				tc.want, tc.wantErr = "", "does not; install or repair libpam"
			}
			if tc.want != "" {
				if err != nil || got.Name() != tc.want || path.Base(loader) != path.Base(self.interp) {
					t.Fatalf("pickHostBuild = %s, %v, %v; want %s", loader, got, err, tc.want)
				}
				return
			}
			if !errors.Is(err, errNoHostBuild) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("pickHostBuild error = %v, want errNoHostBuild with %q", err, tc.wantErr)
			}
		})
	}
}

// hostLoader takes the loader PID 1's executable names before the shell's.
func TestHostLoaderReadsPID1First(t *testing.T) {
	self := loadSelfBuild(t)
	root := t.TempDir()
	pid1Loader, shLoader := "/x/"+path.Base(self.interp), "/y/"+path.Base(self.interp)
	for _, l := range []string{pid1Loader, shLoader} {
		mustMkdir(t, filepath.Join(root, path.Dir(l)))
		mustWrite(t, filepath.Join(root, l), nil)
	}
	mustMkdir(t, filepath.Join(root, "bin"))
	mustMkdir(t, filepath.Join(root, "sbin"))
	mustMkdir(t, filepath.Join(root, "proc/1"))
	copyFileForTest(t, withInterpreter(t, self.path, shLoader), filepath.Join(root, "bin/sh"))
	copyFileForTest(t, withInterpreter(t, self.path, pid1Loader), filepath.Join(root, "sbin/init"))
	if err := os.Symlink("/sbin/init", filepath.Join(root, "proc/1/exe")); err != nil {
		t.Fatal(err)
	}
	if got, err := hostLoader(root); err != nil || got != pid1Loader {
		t.Fatalf("hostLoader = %q, %v; want %q", got, err, pid1Loader)
	}
	if err := os.Remove(filepath.Join(root, "proc/1/exe")); err != nil {
		t.Fatal(err)
	}
	if got, err := hostLoader(root); err != nil || got != shLoader {
		t.Fatalf("hostLoader without PID 1 = %q, %v; want %q", got, err, shLoader)
	}
}

// loadCheckProgram is a build that answers a load check as RunLoadCheck does,
// unless built with NO_MARKER (exits 0 silently) or SLOW (sleeps first). It
// calls lp_v2 (libv, version V2) with USE_V2 and lp_g (libw, unversioned)
// with USE_G, only after the load check.
const loadCheckProgram = `#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifdef USE_V2
int lp_v2(void);
#endif
#ifdef USE_G
int lp_g(void);
#endif
int main(int argc, char **argv) {
	if (argc == 2 && strcmp(argv[1], "` + LoadCheckMode + `") == 0) {
#ifdef SLOW
		sleep(5);
#endif
#ifndef NO_MARKER
		fputs("localport load-check ok\n", stdout);
#endif
		return 0;
	}
#ifdef USE_V2
	return lp_v2();
#elif defined(USE_G)
	return lp_g();
#else
	return 0;
#endif
}
`

// loadCheckFixture compiles the load-check programs and libraries with the
// system C compiler in dir.
type loadCheckFixture struct {
	dir, loader string
}

func newLoadCheckFixture(t *testing.T) loadCheckFixture {
	t.Helper()
	if _, err := exec.LookPath("cc"); err != nil {
		testroot.Require(t, "needs a C compiler (cc)")
	}
	loader, err := hostLoader("/")
	if err != nil {
		t.Fatal(err)
	}
	fx := loadCheckFixture{dir: t.TempDir(), loader: loader}
	fx.write(t, "prog.c", loadCheckProgram)
	fx.write(t, "v.c", "int lp_v1(void) { return 1; }\nint lp_v2(void) { return 2; }\n")
	fx.write(t, "w.c", "int lp_g(void) { return 3; }\n")
	fx.write(t, "w-old.c", "int lp_other(void) { return 4; }\n")
	fx.write(t, "v.map", "V1 { global: lp_v1; local: *; };\nV2 { global: lp_v2; } V1;\n")
	fx.write(t, "v-old.map", "V1 { global: lp_v1; lp_v2; local: *; };\n")
	// libv with V1 and V2, and the older libv that defines lp_v2 only in V1.
	fx.cc(t, "-shared", "-fPIC", "-Wl,-soname,libv.so.1", "-Wl,--version-script=v.map", "-o", "full/libv.so.1", "v.c")
	fx.cc(t, "-shared", "-fPIC", "-Wl,-soname,libv.so.1", "-Wl,--version-script=v-old.map", "-o", "old/libv.so.1", "v.c")
	// libw with lp_g, and the older libw without it.
	fx.cc(t, "-shared", "-fPIC", "-Wl,-soname,libw.so.1", "-o", "full/libw.so.1", "w.c")
	fx.cc(t, "-shared", "-fPIC", "-Wl,-soname,libw.so.1", "-o", "old/libw.so.1", "w-old.c")
	fx.cc(t, "-o", "plain", "prog.c")
	fx.cc(t, "-DNO_MARKER", "-o", "no-marker", "prog.c")
	fx.cc(t, "-DSLOW", "-o", "slow", "prog.c")
	// Lazy binding, so only LD_BIND_NOW resolves lp_g at load on glibc.
	fx.cc(t, "-DUSE_V2", "-Wl,-z,lazy", "-o", "needs-v2", "prog.c", "full/libv.so.1")
	fx.cc(t, "-DUSE_G", "-Wl,-z,lazy", "-o", "needs-g", "prog.c", "full/libw.so.1")
	return fx
}

func (fx loadCheckFixture) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(fx.dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (fx loadCheckFixture) cc(t *testing.T, args ...string) {
	t.Helper()
	for i, a := range args {
		if a == "-o" {
			mustMkdir(t, filepath.Join(fx.dir, path.Dir(args[i+1])))
		}
	}
	cmd := exec.Command("cc", args...)
	cmd.Dir = fx.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cc %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// root returns a host root with the loader, libc and libs from fx.dir in /usr/lib.
func (fx loadCheckFixture) root(t *testing.T, libs ...string) string {
	t.Helper()
	root := loaderRoot(t, fx.loader, []string{filepath.Join(fx.dir, "plain")}, true)
	mustMkdir(t, filepath.Join(root, "usr/lib"))
	for _, lib := range libs {
		copyFileForTest(t, filepath.Join(fx.dir, lib), filepath.Join(root, "usr/lib", path.Base(lib)))
	}
	return root
}

func (fx loadCheckFixture) check(t *testing.T, root, build string) error {
	t.Helper()
	_, err := loadsOn(root, fx.loader, openAll(t, []string{filepath.Join(fx.dir, build)})[0])
	return err
}

// A build loads only when the host's own loader loads it with every symbol
// bound and it answers the load check.
func TestLoadCheck(t *testing.T) {
	requireChroot(t)
	fx := newLoadCheckFixture(t)
	glibc := isGlibc(fx.loader)
	for _, tc := range []struct {
		name  string
		libs  []string
		build string
		loads bool
	}{
		{name: "loads", build: "plain", loads: true},
		{name: "needed library missing", build: "needs-g", loads: false},
		{name: "needed library present", libs: []string{"full/libw.so.1"}, build: "needs-g", loads: true},
		// glibc checks symbol versions at load; musl checks only a symbol's
		// default version and finds lp_v2, as the session's own exec would.
		{name: "missing symbol version", libs: []string{"old/libv.so.1"}, build: "needs-v2", loads: !glibc},
		// Caught on glibc only because LD_BIND_NOW binds lp_g at load; musl
		// always binds at load.
		{name: "missing unversioned symbol", libs: []string{"old/libw.so.1"}, build: "needs-g", loads: false},
		{name: "exit 0 without the marker", build: "no-marker", loads: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fx.check(t, fx.root(t, tc.libs...), tc.build)
			if (err == nil) != tc.loads {
				t.Fatalf("loadsOn = %v, want loaded %v", err, tc.loads)
			}
		})
	}

	t.Run("library found through ld.so.cache", func(t *testing.T) {
		if !glibc {
			t.Skip("musl has no ld.so.cache")
		}
		root := fx.root(t)
		mustMkdir(t, filepath.Join(root, "opt/lp/lib"))
		copyFileForTest(t, filepath.Join(fx.dir, "full/libw.so.1"), filepath.Join(root, "opt/lp/lib/libw.so.1"))
		mustMkdir(t, filepath.Join(root, "etc/ld.so.conf.d"))
		if err := os.WriteFile(filepath.Join(root, "etc/ld.so.conf"), []byte("include /etc/ld.so.conf.d/*.conf\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/ld.so.conf.d/lp.conf"), []byte("/opt/lp/lib\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("ldconfig", "-r", root).CombinedOutput(); err != nil {
			t.Fatalf("ldconfig -r %s: %v\n%s", root, err, out)
		}
		if err := fx.check(t, root, "needs-g"); err != nil {
			t.Fatalf("a library in an ld.so.conf.d directory: %v", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		prev := loadCheckTimeout
		t.Cleanup(func() { loadCheckTimeout = prev })
		loadCheckTimeout = 200 * time.Millisecond
		start := time.Now()
		err := fx.check(t, fx.root(t), "slow")
		if err == nil || !strings.Contains(err.Error(), "did not finish") {
			t.Fatalf("loadsOn = %v, want a timeout", err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("a timed-out load check took %s", took)
		}
	})
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(name, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

func copyFileForTest(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
