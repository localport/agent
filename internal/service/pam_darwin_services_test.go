//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/localport/agent/internal/launcher"
)

// TestWritePAMServicesLeavesCurrentFilesAlone: a second install does not
// rewrite a service file that already holds its content, mode and owner (each
// write under /etc/pam.d raises a consent dialog on macOS), and rewrites one
// whose content or mode drifted.
func TestWritePAMServicesLeavesCurrentFilesAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, launcher.PAMService)
	inode := func() uint64 {
		t.Helper()
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(fi.Sys().(*syscall.Stat_t).Ino)
	}
	write := func() {
		t.Helper()
		if err := writePAMServices(dir); err != nil {
			t.Fatal(err)
		}
	}

	write()
	first := inode()
	write()
	if inode() != first {
		t.Fatal("an unchanged service file was rewritten")
	}

	if err := os.WriteFile(path, []byte(scriptMarker+"\nauth required pam_permit.so\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	drifted := inode()
	write()
	if got, _ := os.ReadFile(path); string(got) != darwinPAMServices[launcher.PAMService] || inode() == drifted {
		t.Fatalf("drifted content was not rewritten: %q", got)
	}

	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	loose := inode()
	write()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 || inode() == loose {
		t.Fatalf("drifted mode was not rewritten: %v", fi.Mode())
	}
}
