//go:build linux

package sessionhelper

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/localport/agent/internal/hostmode"
)

// A host-mode helper runs the session with the host's PAM by running one of
// the image's host-install builds through the host's dynamic loader, so its
// libraries and PAM modules come from the host. Hosts keep the loader in
// different directories (some have the x86_64 glibc loader in /lib, no
// /lib64), so the build's PT_INTERP path is not used. root is "/" in a helper
// inside the host's mount namespace and /proc/1/root in the launcher.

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

// HostPAM reports whether sessions on the host at root run with PAM: the host
// has a PAM configuration and the first build in paths that loads there, the
// one pickHostBuild picks, also loads libpam. Builds that fail to load are
// logged. An unreadable PAM configuration returns errcode.PAMConfigUnreadable.
func HostPAM(root string, paths []string, log func(string, ...any)) (bool, error) {
	if ok, err := hostmode.HostHasPAM(root); !ok || err != nil {
		return false, err
	}
	loader, err := hostLoader(root)
	if err != nil {
		log("sessionhelper: %v", err)
		return false, nil
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			log("sessionhelper: host build %s: %v", p, err)
			continue
		}
		pam, err := loadsOn(root, loader, f)
		_ = f.Close()
		if err == nil {
			if !pam {
				log("sessionhelper: host build %s loads on this host without libpam", p)
			}
			return pam, nil
		}
		log("sessionhelper: host build %s does not load on this host: %v", p, err)
	}
	return false, nil
}

// loadsOn reports whether the host's loader loads build and whether build then
// loads libpam. build must name a loader of the same ABI: the same file name,
// such as ld-linux-x86-64.so.2, in any directory. The result is not cached
// because the host's libraries and loader cache can change between sessions.
func loadsOn(root, loader string, build *os.File) (pam bool, err error) {
	f, err := elf.NewFile(build)
	if err != nil {
		return false, err
	}
	interp, err := interpreter(f)
	if err != nil {
		return false, err
	}
	if path.Base(interp) != path.Base(loader) {
		return false, fmt.Errorf("built for %s, the host loader is %s", interp, loader)
	}
	return runLoadCheck(root, loader, build)
}

// LoadCheckMode is the argument that makes a build print its load-check marker
// and exit before any other work.
const LoadCheckMode = "load-check"

// Markers a build prints in LoadCheckMode, the PAM one when it loaded libpam.
const (
	loadCheckMarker    = "localport-session load-check ok\n"
	loadCheckPAMMarker = "localport-session load-check ok pam\n"
)

// loadCheckStderrMax bounds the loader's error output kept for the log.
const loadCheckStderrMax = 1024

// loadCheckTimeout bounds one load check so HostPAM's checks of at most two
// builds fit the launcher's probe bound; tests replace it.
var loadCheckTimeout = time.Second

// RunLoadCheck runs first in every localport-session process; in LoadCheckMode
// it prints the marker and exits 0.
func RunLoadCheck() {
	if len(os.Args) == 2 && os.Args[1] == LoadCheckMode {
		marker := loadCheckMarker
		if buildLoadsPAM() {
			marker = loadCheckPAMMarker
		}
		_, _ = os.Stdout.WriteString(marker)
		os.Exit(0)
	}
}

// runLoadCheck runs build in LoadCheckMode through the host's loader, passed
// as descriptor 3 as execHostBuild does. LD_BIND_NOW=1, the only variable set,
// makes the loader bind every symbol before the build runs. Outside the
// helper's own root the loader runs chrooted to root. The build loaded only if
// it exits 0 with one marker on stdout within loadCheckTimeout.
func runLoadCheck(root, loader string, build *os.File) (pam bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), loadCheckTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, loader, programPath(3), LoadCheckMode)
	cmd.Env = []string{"LD_BIND_NOW=1"}
	cmd.ExtraFiles = []*os.File{build}
	stdout := &prefixWriter{max: len(loadCheckPAMMarker) + 1}
	stderr := &prefixWriter{max: loadCheckStderrMax}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 100 * time.Millisecond
	if root != "/" {
		// The child changes into the new root after the chroot, so its
		// working directory is never outside it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: root}
		cmd.Dir = "/"
	}
	err = cmd.Run()
	switch out := stdout.String(); {
	case ctx.Err() != nil:
		return false, fmt.Errorf("the load check did not finish within %s", loadCheckTimeout)
	case err != nil:
		return false, fmt.Errorf("the host loader refused it (%w): %q", err, strings.TrimSpace(stderr.String()))
	case out == loadCheckPAMMarker:
		return true, nil
	case out != loadCheckMarker:
		return false, fmt.Errorf("the load check printed %q, not a load-check marker", out)
	}
	return false, nil
}

// prefixWriter keeps the first max bytes written to it and discards the
// rest, so a chatty child never blocks on its pipe.
type prefixWriter struct {
	buf bytes.Buffer
	max int
}

func (w *prefixWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (w *prefixWriter) String() string { return w.buf.String() }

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
