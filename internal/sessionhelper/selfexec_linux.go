//go:build linux

package sessionhelper

import (
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// selfExePath names this binary, or the host loader running it, for the
// helper's own re-executions. The link resolves in every mount namespace,
// so it holds after namespace entry.
const selfExePath = "/proc/self/exe"

// programFDPrefix starts the program argument of an ld.so direct invocation
// whose program is an inherited descriptor. The loader passes it on as argv[0].
const programFDPrefix = "/proc/self/fd/"

// hostProgram is this binary's own descriptor while the host's loader runs
// it (execHostBuild): /proc/self/exe is then the loader, and a
// re-execution runs the loader with this descriptor as its program. Nil
// when the kernel loaded this binary itself.
var hostProgram *os.File

// programPath is the program argument naming descriptor fd.
func programPath(fd int) string { return programFDPrefix + strconv.Itoa(fd) }

// AdoptHostProgram runs first in every localport-session process. When the
// host's loader runs this binary from an inherited descriptor (argv[0] is
// /proc/self/fd/<n>, an open descriptor that is not the file /proc/self/exe
// names), it takes that descriptor as hostProgram and marks it close-on-exec
// so no session process inherits it.
func AdoptHostProgram() {
	if fd, ok := loaderProgramFD(os.Args[0]); ok {
		unix.CloseOnExec(fd)
		hostProgram = os.NewFile(uintptr(fd), "localport-session program")
	}
}

// loaderProgramFD reports the descriptor arg0 names when this process runs
// under a loader from it.
func loaderProgramFD(arg0 string) (int, bool) {
	s, ok := strings.CutPrefix(arg0, programFDPrefix)
	if !ok {
		return 0, false
	}
	fd, err := strconv.Atoi(s)
	if err != nil || fd < 3 || strconv.Itoa(fd) != s {
		return 0, false
	}
	var prog, exe unix.Stat_t
	if unix.Fstat(fd, &prog) != nil || unix.Stat(selfExePath, &exe) != nil {
		return 0, false
	}
	if prog.Dev == exe.Dev && prog.Ino == exe.Ino {
		return 0, false
	}
	return fd, true
}

// bindSelf makes cmd, when it re-executes this binary (Path selfExePath)
// while hostProgram is set, run the loader with hostProgram as its program:
// the program becomes the child's last inherited descriptor, named in the
// loader's arguments, and the child's own AdoptHostProgram takes it.
func bindSelf(cmd *exec.Cmd) {
	if hostProgram == nil || cmd.Path != selfExePath {
		return
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, hostProgram)
	args := []string{"localport-session", programPath(2 + len(cmd.ExtraFiles))}
	cmd.Args = append(args, cmd.Args[1:]...)
}
