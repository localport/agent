//go:build windows

package security

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// readHeld reads f from its start: the content the open handle still sees.
func readHeld(t *testing.T, f *os.File) string {
	t.Helper()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A private file a reader holds open with delete sharing is replaced in one
// step: the reader keeps the old bytes, a new read gets the new ones, and the
// result passes the private file checks.
func TestWritePrivateFileAtomicReplacesAHeldFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := EnsurePrivateDir(dir, dir, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "meta.json")
	if err := WritePrivateFileAtomic(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	held, err := OpenPrivateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := WritePrivateFileAtomic(path, []byte("new")); err != nil {
		t.Fatalf("replace a held file: %v", err)
	}
	if got := readHeld(t, held); got != "old" {
		t.Errorf("held handle reads %q, want old", got)
	}
	if got, err := ReadPrivateFile(path); err != nil || string(got) != "new" {
		t.Errorf("ReadPrivateFile = %q, %v; want new", got, err)
	}
}

// A system file a reader holds open with delete sharing is replaced, and the
// result keeps the system file DACL.
func TestWriteSystemFileAtomicReplacesAHeldFile(t *testing.T) {
	requireElevated(t)
	dir := filepath.Join(t.TempDir(), "localport-device")
	if err := EnsureSystemDir(dir, 0); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.yaml")
	if err := WriteSystemFileAtomic(path, []byte("old"), 0); err != nil {
		t.Fatal(err)
	}
	held, err := OpenNoFollow(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := WriteSystemFileAtomic(path, []byte("new"), 0); err != nil {
		t.Fatalf("replace a held file: %v", err)
	}
	if got := readHeld(t, held); got != "old" {
		t.Errorf("held handle reads %q, want old", got)
	}
	if got, err := ReadSystemFile(path); err != nil || string(got) != "new" {
		t.Errorf("ReadSystemFile = %q, %v; want new", got, err)
	}
}

// A file deleted while still held (delete pending) is replaced, as
// pending.json is after its removal.
func TestReplaceFileOverADeletePendingFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := EnsurePrivateDir(dir, dir, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pending.json")
	if err := WritePrivateFileAtomic(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	held, err := OpenPrivateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateFileAtomic(path, []byte("new")); err != nil {
		t.Fatalf("replace a delete-pending file: %v", err)
	}
	if got, err := ReadPrivateFile(path); err != nil || string(got) != "new" {
		t.Errorf("ReadPrivateFile = %q, %v; want new", got, err)
	}
}

// A reader without delete sharing (os.Open, as Win32-OpenSSH opens files) makes
// the replace fail; the file keeps its content and no temporary file is left.
func TestReplaceFileRefusedByAReaderWithoutDeleteSharing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := EnsurePrivateDir(dir, dir, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cert.pub")
	if err := WritePrivateFileAtomic(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	err = WritePrivateFileAtomic(path, []byte("new"))
	if err == nil {
		t.Fatal("replaced a file held without delete sharing")
	}
	if linkErr, ok := errors.AsType[*os.LinkError](err); ok {
		t.Logf("refused with %#v (%v)", linkErr.Err, linkErr.Err)
	}
	if got, err := ReadPrivateFile(path); err != nil || string(got) != "old" {
		t.Errorf("ReadPrivateFile = %q, %v; want old", got, err)
	}
	if _, err := os.Lstat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary file left: %v", err)
	}
}
