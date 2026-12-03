//go:build linux

package sessionhelper

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/localport/agent/internal/hostmode"
)

// A host-mode helper runs the session with the host's PAM by running one of
// the image's host-install builds through the host's dynamic loader, so its
// libraries and PAM modules come from the host. Hosts keep the loader in
// different directories (some have the x86_64 glibc loader in /lib, no
// /lib64), so the build's PT_INTERP path is not used. root is "/" in a helper
// inside the host's mount namespace and /proc/1/root in the launcher.

// errNoHostBuild means the host has a PAM configuration and no build loads
// there; the session is refused rather than run without the host's PAM.
var errNoHostBuild = errors.New("no localport-session build loads on this host")

// hostLoaderPrograms are the host programs whose PT_INTERP names the host's
// loader: PID 1's executable, else the POSIX shell.
var hostLoaderPrograms = []string{"/proc/1/exe", "/bin/sh"}

// hostLoader returns the host's dynamic loader as the host's own programs
// name it, after checking that it exists inside root.
func hostLoader(root string) (string, error) {
	var errs []error
	for _, prog := range hostLoaderPrograms {
		interp, err := programInterpreter(root, prog)
		if err == nil {
			if _, err = hostmode.Resolve(root, interp); err == nil {
				return interp, nil
			}
			err = fmt.Errorf("loader %s: %w", interp, err)
		}
		errs = append(errs, fmt.Errorf("%s: %w", prog, err))
	}
	return "", fmt.Errorf("no dynamic loader on this host: %w", errors.Join(errs...))
}

// programInterpreter returns the PT_INTERP of the program at name inside root.
func programInterpreter(root, name string) (string, error) {
	p, err := hostmode.Resolve(root, name)
	if err != nil {
		return "", err
	}
	f, err := elf.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return interpreter(f)
}

// HostPAM reports whether sessions on the host at root run with PAM: it has
// a PAM configuration and its loader loads one of the builds at paths. Read
// failures are logged and count as no PAM.
func HostPAM(root string, paths []string, log func(string, ...any)) bool {
	if !hostmode.HostHasPAM(root) {
		return false
	}
	loader, err := hostLoader(root)
	if err != nil {
		log("sessionhelper: %v", err)
		return false
	}
	for _, p := range paths {
		f, err := elf.Open(p)
		if err != nil {
			log("sessionhelper: host build %s: %v", p, err)
			continue
		}
		err = loadableOn(f, root, loader)
		_ = f.Close()
		if err == nil {
			return true
		}
	}
	return false
}

// pickHostBuild returns the host's loader and the first of files it loads.
func pickHostBuild(root string, files []*os.File) (loader string, build *os.File, err error) {
	if loader, err = hostLoader(root); err != nil {
		return "", nil, fmt.Errorf("%w: %w", errNoHostBuild, err)
	}
	var errs []error
	for _, file := range files {
		f, err := elf.NewFile(file)
		if err == nil {
			err = loadableOn(f, root, loader)
		}
		if err == nil {
			return loader, file, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", file.Name(), err))
	}
	return "", nil, fmt.Errorf("%w: %w", errNoHostBuild, errors.Join(errs...))
}

// loadableOn checks what the host's loader at root checks before it runs f:
// f is built for that loader (the same ABI loader name, such as
// ld-linux-x86-64.so.2 or ld-musl-aarch64.so.1, in any directory), and every
// library f needs is found in the loader's default search directories and
// defines every symbol version f needs from it.
func loadableOn(f *elf.File, root, loader string) error {
	interp, err := interpreter(f)
	if err != nil {
		return err
	}
	if path.Base(interp) != path.Base(loader) {
		return fmt.Errorf("built for %s, the host loader is %s", interp, loader)
	}
	libs, err := f.ImportedLibraries()
	if err != nil {
		return err
	}
	needs, err := f.DynamicVersionNeeds()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return err
	}
	dirs := librarySearchDirs(root, path.Dir(loader))
	for _, lib := range libs {
		p, err := findLibrary(root, dirs, lib)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(needs, func(n elf.DynamicVersionNeed) bool { return n.Name == lib })
		if i < 0 {
			continue
		}
		if err := definesVersions(p, needs[i].Needs); err != nil {
			return fmt.Errorf("%s: %w", lib, err)
		}
	}
	return nil
}

// interpreter returns f's PT_INTERP path.
func interpreter(f *elf.File) (string, error) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		b, err := io.ReadAll(p.Open())
		if err != nil {
			return "", err
		}
		return string(bytes.TrimRight(b, "\x00")), nil
	}
	return "", errors.New("not a dynamically linked executable")
}

// librarySearchDirs are the directories glibc and musl search by default:
// the loader's own, /lib, /usr/lib, their 64-bit and multiarch forms.
func librarySearchDirs(root, interpDir string) []string {
	dirs := []string{interpDir, "/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"}
	for _, base := range []string{"/lib", "/usr/lib"} {
		hostBase, err := hostmode.Resolve(root, base)
		if err != nil {
			continue
		}
		matches, _ := filepath.Glob(filepath.Join(hostBase, "*-linux-*"))
		for _, m := range matches {
			dirs = append(dirs, path.Join(base, filepath.Base(m)))
		}
	}
	return dirs
}

func findLibrary(root string, dirs []string, lib string) (string, error) {
	for _, d := range dirs {
		if p, err := hostmode.Resolve(root, path.Join(d, lib)); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("library %s not found", lib)
}

// definesVersions checks that the library at p defines every version in needs.
func definesVersions(p string, needs []elf.DynamicVersionDep) error {
	lib, err := elf.Open(p)
	if err != nil {
		return err
	}
	defer lib.Close()
	defs, err := lib.DynamicVersions()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return err
	}
	for _, n := range needs {
		if !slices.ContainsFunc(defs, func(d elf.DynamicVersion) bool { return d.Name == n.Dep }) {
			return fmt.Errorf("version %s not defined", n.Dep)
		}
	}
	return nil
}
