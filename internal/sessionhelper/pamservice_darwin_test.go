package sessionhelper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// CheckPAMService accepts only a regular file in /etc/pam.d: a missing file
// or a directory there is AG185.
func TestCheckPAMServiceDarwin(t *testing.T) {
	dir := t.TempDir()
	prev := pamDir
	pamDir = dir
	t.Cleanup(func() { pamDir = prev })
	missing := errcode.New(errcode.PAMServiceMissing)
	if err := CheckPAMService("localport"); !errors.Is(err, missing) {
		t.Fatalf("absent: %v, want AG185", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "localport-session-account"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckPAMService("localport-session-account"); !errors.Is(err, missing) {
		t.Fatalf("a directory: %v, want AG185", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "localport"), []byte("auth required pam_opendirectory.so\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckPAMService("localport"); err != nil {
		t.Fatalf("present: %v", err)
	}
}
