package cli

import (
	"errors"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// Only a 32-bit ARM glibc below 2.36 has the AG192 note.
func TestGlibcFloorNote(t *testing.T) {
	for _, tc := range []struct {
		arch, libc string
		note       bool
	}{
		{"arm", "glibc 2.31\n", true},
		{"arm", "glibc 2.35", true},
		{"arm", "glibc 2.36", false},
		{"arm", "glibc 3.0", false},
		{"arm64", "glibc 2.17", false},
		{"arm", "", false},
	} {
		err := glibcFloorNote(tc.arch, tc.libc)
		c, coded := errors.AsType[*errcode.Error](err)
		if got := coded && c.Code == errcode.SessionGlibcFloor; got != tc.note {
			t.Errorf("glibcFloorNote(%s, %q) = %v, want a note %v", tc.arch, tc.libc, err, tc.note)
		}
	}
}
