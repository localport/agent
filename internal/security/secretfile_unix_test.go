//go:build !windows

package security

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	callerUID  = 1000
	foreignUID = 4242
)

// secretTree is a directory tree standing in for /, with the owners and
// read-only mounts the test assigns by inode; the rest is root's on a writable mount.
type secretTree struct {
	t        *testing.T
	root     string
	owners   map[uint64]uint32
	readOnly map[uint64]bool
}

func newSecretTree(t *testing.T) *secretTree {
	return &secretTree{t: t, root: t.TempDir(), owners: map[uint64]uint32{}, readOnly: map[uint64]bool{}}
}

func (s *secretTree) path(rel string) string { return filepath.Join(s.root, rel) }

func (s *secretTree) ino(rel string) uint64 {
	s.t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(s.path(rel), &st); err != nil {
		s.t.Fatal(err)
	}
	return st.Ino
}

func (s *secretTree) dir(rel string, perm os.FileMode) {
	s.t.Helper()
	if err := os.MkdirAll(s.path(rel), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Chmod(s.path(rel), perm); err != nil {
		s.t.Fatal(err)
	}
}

func (s *secretTree) file(rel string, perm os.FileMode) {
	s.t.Helper()
	if err := os.WriteFile(s.path(rel), []byte(" tok_secret\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Chmod(s.path(rel), perm); err != nil {
		s.t.Fatal(err)
	}
}

func (s *secretTree) link(rel, target string) {
	s.t.Helper()
	if err := os.Symlink(target, s.path(rel)); err != nil {
		s.t.Fatal(err)
	}
}

func (s *secretTree) own(rel string, uid uint32) { s.owners[s.ino(rel)] = uid }
func (s *secretTree) mountRO(rel string)         { s.readOnly[s.ino(rel)] = true }

func (s *secretTree) read(rel string) ([]byte, error) {
	p := secretPolicy{
		root:     s.root,
		trusted:  func(uid uint32) bool { return uid == 0 || uid == callerUID },
		owner:    func(st *unix.Stat_t) uint32 { return s.owners[st.Ino] },
		readOnly: func(_ int, st *unix.Stat_t) (bool, error) { return s.readOnly[st.Ino], nil },
	}
	return p.read(rel)
}

func wantSecret(t *testing.T, s *secretTree, rel string) {
	t.Helper()
	got, err := s.read(rel)
	if err != nil || string(got) != " tok_secret\n" {
		t.Fatalf("read %s = %q, %v; want the secret", rel, got, err)
	}
}

func refusedSecret(t *testing.T, s *secretTree, rel string) {
	t.Helper()
	if got, err := s.read(rel); !errors.Is(err, ErrUntrustedPath) {
		t.Fatalf("read %s = %q, %v; want ErrUntrustedPath", rel, got, err)
	}
}

// The shapes secrets ship in are read: a Swarm or Podman secret (root 0444), a
// systemd credential (root 0400), a file the caller owns under its own
// directories, a Compose file secret (host uid, read-only bind) and a Kubernetes
// Secret volume (relative ..data links, a 0777 directory on a read-only mount).
func TestReadSecretFileAcceptsShippedShapes(t *testing.T) {
	s := newSecretTree(t)
	s.dir("run/secrets", 0o755)
	s.file("run/secrets/swarm", 0o444)
	s.file("run/secrets/cred", 0o400)
	wantSecret(t, s, "/run/secrets/swarm")
	wantSecret(t, s, "/run/secrets/cred")

	s.dir("home/me/lp", 0o700)
	s.own("home/me", callerUID)
	s.own("home/me/lp", callerUID)
	s.file("home/me/lp/token", 0o600)
	s.own("home/me/lp/token", callerUID)
	wantSecret(t, s, "/home/me/lp/token")

	s.file("run/secrets/compose", 0o644)
	s.own("run/secrets/compose", foreignUID)
	s.mountRO("run/secrets/compose")
	wantSecret(t, s, "/run/secrets/compose")

	s.dir("etc/k8s/..2026_11_30", 0o755)
	s.file("etc/k8s/..2026_11_30/token", 0o644)
	s.link("etc/k8s/..data", "..2026_11_30")
	s.link("etc/k8s/token", "..data/token")
	if err := os.Chmod(s.path("etc/k8s"), 0o777); err != nil {
		t.Fatal(err)
	}
	s.mountRO("etc/k8s")
	wantSecret(t, s, "/etc/k8s/token")
	wantSecret(t, s, "/etc/../etc/k8s/./token")
}

// A secret file of exactly 64 KiB is read; one byte more is
// ErrSecretFileTooLarge, read no further than the cap.
func TestReadSecretFileCapsItsSize(t *testing.T) {
	s := newSecretTree(t)
	s.dir("run/secrets", 0o755)
	for name, size := range map[string]int{"at": maxSecretFile, "over": maxSecretFile + 1} {
		if err := os.WriteFile(s.path("run/secrets/"+name), make([]byte, size), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.read("/run/secrets/at"); err != nil || len(got) != maxSecretFile {
		t.Fatalf("a file at the cap = %d bytes, %v; want it read", len(got), err)
	}
	if _, err := s.read("/run/secrets/over"); !errors.Is(err, ErrSecretFileTooLarge) {
		t.Fatalf("a file over the cap = %v, want ErrSecretFileTooLarge", err)
	}
}

// A file another uid could have written or placed is refused, and so is a
// path through a directory another uid can change.
func TestReadSecretFileRefusesForeignShapes(t *testing.T) {
	s := newSecretTree(t)
	s.dir("run/secrets", 0o755)

	s.file("run/secrets/foreign", 0o600)
	s.own("run/secrets/foreign", foreignUID)
	refusedSecret(t, s, "/run/secrets/foreign")

	s.file("run/secrets/groupw", 0o620)
	refusedSecret(t, s, "/run/secrets/groupw")

	s.dir("tmp/open", 0o777)
	s.file("tmp/open/token", 0o400)
	refusedSecret(t, s, "/tmp/open/token")

	s.dir("home/other", 0o755)
	s.own("home/other", foreignUID)
	s.file("home/other/token", 0o400)
	refusedSecret(t, s, "/home/other/token")

	if err := unix.Mkfifo(s.path("run/secrets/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	refusedSecret(t, s, "/run/secrets/fifo")
	refusedSecret(t, s, "/run/secrets")
}

// A symlink is followed only where root, the caller or a read-only mount placed
// it: one planted in a writable directory is refused even with a root file as
// target, also when the given path reaches it through a second link.
func TestReadSecretFileRefusesPlantedLinks(t *testing.T) {
	s := newSecretTree(t)
	s.dir("etc", 0o755)
	s.file("etc/shadow", 0o640)
	wantSecret(t, s, "/etc/shadow")

	s.dir("tmp/drop", 0o777)
	s.link("tmp/drop/token", "/etc/shadow")
	refusedSecret(t, s, "/tmp/drop/token")

	s.dir("run/secrets", 0o755)
	s.link("run/secrets/token", "/tmp/drop/token")
	refusedSecret(t, s, "/run/secrets/token")
}
