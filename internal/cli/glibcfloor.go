package cli

import (
	"strconv"
	"strings"

	"github.com/localport/agent/internal/errcode"
)

// armGlibcFloorMajor and armGlibcFloorMinor are the oldest glibc the 32-bit ARM
// session launcher runs on (Makefile ARMV6_GLIBC_FLOOR); the install script
// installs no launcher below it.
const armGlibcFloorMajor, armGlibcFloorMinor = 2, 36

// glibcFloorNote returns AG192 when an arm host's glibc is below the
// launcher's floor. libc is getconf GNU_LIBC_VERSION output ("glibc 2.31").
func glibcFloorNote(arch, libc string) error {
	version, ok := strings.CutPrefix(strings.TrimSpace(libc), "glibc ")
	if arch != "arm" || !ok {
		return nil
	}
	major, minor, _ := strings.Cut(version, ".")
	maj, err1 := strconv.Atoi(major)
	mnr, err2 := strconv.Atoi(strings.SplitN(minor, ".", 2)[0])
	if err1 != nil || err2 != nil || maj > armGlibcFloorMajor || maj == armGlibcFloorMajor && mnr >= armGlibcFloorMinor {
		return nil
	}
	return errcode.New(errcode.SessionGlibcFloor).With(nil, "glibc "+version)
}
