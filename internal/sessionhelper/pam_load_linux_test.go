//go:build cgo && pam && linux

package sessionhelper

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A host without libpam loads nothing, and the error names the library.
func TestPAMLoadWithoutTheLibrary(t *testing.T) {
	err := loadPAMFrom("libpam-absent.so.0")
	if err == nil || !strings.Contains(err.Error(), "libpam-absent.so.0") {
		t.Fatalf("load of a missing library = %v, want an error naming it", err)
	}
}

// A library that lacks a function the binding calls is refused whole, so no
// session runs on a partial table; libc stands in for such a library.
func TestPAMLoadNeedsEveryFunction(t *testing.T) {
	libc := mappedLibc(t)
	err := loadPAMFrom(libc)
	if err == nil || !strings.Contains(err.Error(), "has no pam_start") {
		t.Fatalf("load of %s = %v, want a refusal naming pam_start", libc, err)
	}
}

// The test host's libpam loads with every function, when it has one.
func TestPAMLoadOnThisHost(t *testing.T) {
	if err := pamLoad(); err != nil {
		t.Skipf("this host has no usable libpam: %v", err)
	}
	if err := loadPAMFrom(pamSoname); err != nil {
		t.Fatalf("second load of %s = %v, want nil", pamSoname, err)
	}
}

// mappedLibc is the path of the C library this process runs on, from its
// memory map: libc.so.6 on glibc, the ld-musl loader on musl.
func mappedLibc(t *testing.T) string {
	t.Helper()
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 6 {
			continue
		}
		path := fields[len(fields)-1]
		if base := filepath.Base(path); base == "libc.so.6" || strings.HasPrefix(base, "ld-musl-") {
			return path
		}
	}
	t.Fatal("no C library in /proc/self/maps")
	return ""
}
