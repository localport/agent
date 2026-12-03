//go:build linux

package sessionhelper

import (
	"debug/elf"
	"errors"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/localport/agent/internal/hostmode"
)

// selfBuild is this test binary as a host build: built with cgo, it is
// dynamically linked, and TestMain answers a load check.
type selfBuild struct {
	path   string
	interp string
	libs   []string // needed libraries
	needs  []elf.DynamicVersionNeed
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
	if !strings.Contains(interp, "ld-linux") {
		t.Skipf("the test binary's interpreter %s is not glibc's", interp)
	}
	libs, err := f.ImportedLibraries()
	if err != nil {
		t.Fatal(err)
	}
	needs, err := f.DynamicVersionNeeds()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		t.Fatal(err)
	}
	return selfBuild{path: exe, interp: interp, libs: libs, needs: needs}
}

// muslInterp is the musl loader path for this architecture.
func muslInterp(t *testing.T) string {
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "arm": "armhf", "386": "i386"}[runtime.GOARCH]
	if arch == "" {
		t.Skipf("no musl loader name for %s", runtime.GOARCH)
	}
	return "/lib/ld-musl-" + arch + ".so.1"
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

// hostProgs says which host programs name the loader in a host view.
type hostProgs int

const (
	shNamesLoader   hostProgs = iota // a dynamic /bin/sh, no PID 1 entry
	pid1NamesLoader                  // a dynamic PID 1 executable, a static /bin/sh
	noDynamicProgs                   // a static PID 1 executable and /bin/sh
)

// hostView builds a host root holding interp (when not empty), host
// programs naming it as progs says, the libraries in libs copied from this
// system or from the file a value names, and /etc/pam.d when pam is set.
func hostView(t *testing.T, self selfBuild, interp string, progs hostProgs, libs map[string]string, pam bool) string {
	t.Helper()
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "lib"))
	if interp != "" {
		mustMkdir(t, filepath.Join(root, path.Dir(interp)))
		mustWrite(t, filepath.Join(root, interp), nil)
	}
	dynamic, static := self.path, withoutInterpreter(t, self.path)
	if interp != "" {
		dynamic = withInterpreter(t, self.path, interp)
	}
	sh, init := dynamic, ""
	switch progs {
	case pid1NamesLoader:
		sh, init = static, dynamic
	case noDynamicProgs:
		sh, init = static, static
	}
	mustMkdir(t, filepath.Join(root, "bin"))
	copyFileForTest(t, sh, filepath.Join(root, "bin/sh"))
	if init != "" {
		mustMkdir(t, filepath.Join(root, "sbin"))
		mustMkdir(t, filepath.Join(root, "proc/1"))
		copyFileForTest(t, init, filepath.Join(root, "sbin/init"))
		if err := os.Symlink("/sbin/init", filepath.Join(root, "proc/1/exe")); err != nil {
			t.Fatal(err)
		}
	}
	dirs := librarySearchDirs("/", path.Dir(self.interp))
	for lib, src := range libs {
		if src == "" {
			var err error
			if src, err = findLibrary("/", dirs, lib); err != nil {
				t.Fatal(err)
			}
		}
		copyFileForTest(t, src, filepath.Join(root, "lib", lib))
	}
	if pam {
		mustMkdir(t, filepath.Join(root, "etc/pam.d"))
	}
	return root
}

func TestLoadableOnTheRealRoot(t *testing.T) {
	self := loadSelfBuild(t)
	f, err := elf.Open(self.path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	loader, err := hostLoader("/")
	if err != nil {
		t.Fatal(err)
	}
	if err := loadableOn(f, "/", loader); err != nil {
		t.Fatalf("the test binary does not load on this system: %v", err)
	}
}

func TestHostBuildSelection(t *testing.T) {
	self := loadSelfBuild(t)
	musl := muslInterp(t)
	muslBuild := withInterpreter(t, self.path, musl)
	allLibs := map[string]string{}
	for _, lib := range self.libs {
		allLibs[lib] = ""
	}
	without := func(lib string) map[string]string {
		m := maps.Clone(allLibs)
		delete(m, lib)
		return m
	}
	// A needed library the host lacks: libpam when the build links it.
	missing := self.libs[0]
	if slices.Contains(self.libs, "libpam.so.0") {
		missing = "libpam.so.0"
	}
	// A libc that defines none of the versions the build needs stands in
	// for a glibc older than the build's floor.
	oldLibc := maps.Clone(allLibs)
	versioned := slices.IndexFunc(self.needs, func(n elf.DynamicVersionNeed) bool { return n.Name == "libc.so.6" }) >= 0
	oldLibc["libc.so.6"] = self.path

	// The host keeps the build's loader in another directory, as some hosts
	// keep the x86_64 glibc loader in /lib with no /lib64.
	elsewhere := "/x/" + path.Base(self.interp)

	for _, tc := range []struct {
		name    string
		interp  string
		progs   hostProgs
		libs    map[string]string
		pam     bool
		want    string // build picked; "" when none loads
		wantErr string
	}{
		{name: "glibc host with PAM", interp: self.interp, libs: allLibs, pam: true, want: self.path},
		{name: "glibc host without PAM", interp: self.interp, libs: allLibs},
		{name: "musl host with PAM", interp: musl, libs: allLibs, pam: true, want: muslBuild},
		{name: "musl host without PAM", interp: musl, libs: allLibs},
		{name: "loader in another directory", interp: elsewhere, libs: allLibs, pam: true, want: self.path},
		{name: "PID 1 names the loader", interp: elsewhere, progs: pid1NamesLoader, libs: allLibs, pam: true, want: self.path},
		{name: "no dynamic host program", interp: self.interp, progs: noDynamicProgs, libs: allLibs, pam: true, wantErr: "no dynamic loader"},
		{name: "unknown loader", interp: "/lib/ld-unknown.so.1", libs: allLibs, pam: true, wantErr: "the host loader is"},
		{name: "needed library missing", interp: self.interp, libs: without(missing), pam: true, wantErr: "library " + missing + " not found"},
		{name: "glibc older than the floor", interp: self.interp, libs: oldLibc, pam: true, wantErr: "not defined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "glibc older than the floor" && !versioned {
				t.Skip("the build needs no libc.so.6 symbol versions")
			}
			root := hostView(t, self, tc.interp, tc.progs, tc.libs, tc.pam)
			if got := hostmode.HostHasPAM(root); got != tc.pam {
				t.Fatalf("hostHasPAM = %v, want %v", got, tc.pam)
			}
			paths := []string{self.path, muslBuild}
			gotPAM := HostPAM(root, paths, t.Logf)
			if wantPAM := tc.pam && tc.want != ""; gotPAM != wantPAM {
				t.Errorf("HostPAM = %v, want %v", gotPAM, wantPAM)
			}
			if !tc.pam {
				return
			}
			var files []*os.File
			for _, p := range paths {
				f, err := os.Open(p)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				files = append(files, f)
			}
			loader, got, err := pickHostBuild(root, files)
			if tc.want != "" {
				if err != nil || got.Name() != tc.want || loader != tc.interp {
					t.Fatalf("pickHostBuild = %s, %v, %v; want %s through %s", loader, got, err, tc.want, tc.interp)
				}
				return
			}
			if !errors.Is(err, errNoHostBuild) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("pickHostBuild error = %v, want errNoHostBuild with %q", err, tc.wantErr)
			}
		})
	}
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
