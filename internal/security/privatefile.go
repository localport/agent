package security

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/localport/agent/internal/errcode"
)

// Owner-only files and directories for private key material.
//
// Two properties the plain os package does not provide:
//
//   - Validation runs on an open descriptor, never on a path. Checking a path
//     and then opening it leaves a window in which the file can be replaced.
//   - Symlinks are refused rather than followed, so a link planted in advance
//     cannot redirect a key to a location its owner can read.
//
// On Unix the mode bits carry the policy. On Windows the Go runtime synthesises
// them from the read-only attribute alone, so they say nothing about who can
// read the file; the DACL carries the policy there instead.

const (
	privateDirPerm  os.FileMode = 0o700
	privateFilePerm os.FileMode = 0o600
)

// ReadPrivateFile reads a file only its owner can reach.
func ReadPrivateFile(path string) ([]byte, error) {
	f, err := OpenPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// OpenNoFollow opens path for reading and refuses a final symlink.
func OpenNoFollow(path string) (*os.File, error) { return openNoFollow(path) }

// OpenPrivateFile opens path for reading, refusing a file anyone but its owner can reach.
func OpenPrivateFile(path string) (*os.File, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	if err := verifyPrivate(f, path); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// WritePrivateFileAtomic replaces path with data. A concurrent reader sees the
// old file or the new one, never a partial write.
func WritePrivateFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("clear %s: %w", tmp, err)
	}
	f, err := createPrivate(tmp)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	// Flushed before the rename: a rename is ordered but the data is not, so a
	// power loss could leave the file present but empty.
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("flush %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("install %s: %w", path, err)
	}
	// Then the directory entry, so the rename itself survives a power loss. The
	// file's own contents are already durable either way, so a failed directory
	// sync costs the rename, not the key.
	SyncDir(filepath.Dir(path))
	return nil
}

// AppendPrivateFile appends data to path in a single write, following no
// symlink or reparse point. Concurrent processes appending to one file on a
// local filesystem never overwrite each other. A missing file returns an
// error wrapping fs.ErrNotExist.
func AppendPrivateFile(path string, data []byte) error { return appendPrivate(path, data) }

// SyncDir makes entries just created or renamed in dir survive a power loss.
// It is best effort and ignores errors.
func SyncDir(dir string) { syncDir(dir) }

// ErrUntrustedPath is returned for a private path that is a symlink or
// reparse point, is not the expected type, is owned by another user, or that
// another account can write (a directory) or reach (a file).
var ErrUntrustedPath = errcode.New(errcode.UntrustedPath)

// errForeignOwner marks ownership refusals, the only ones whose remedy is to
// change the owner.
var errForeignOwner = errors.New("owned by another account")

// EnsurePrivateDir creates dir and its missing parents under root, private to
// the effective user, refusing symlinks below root. Set followRoot only for a
// user's own home (LOCALPORT_HOME, $HOME): any local user can plant a symlink
// at a system-wide root before the first run.
func EnsurePrivateDir(root, dir string, followRoot bool) error {
	return walkPrivateDir(root, dir, followRoot, true)
}

// CheckPrivateDir runs the EnsurePrivateDir walk without creating or changing
// anything. Each component must also be writable by nobody but its owner (no
// group or other write bit on Unix, no write grant to another trustee in the
// DACL on Windows), since the walk cannot narrow it. A missing component
// returns an error wrapping fs.ErrNotExist.
func CheckPrivateDir(root, dir string, followRoot bool) error {
	return walkPrivateDir(root, dir, followRoot, false)
}

func walkPrivateDir(root, dir string, followRoot, secure bool) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", root, err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", dir, err)
	}
	rel, err := filepath.Rel(absRoot, absDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("%s is not inside %s", absDir, absRoot)
	}

	if secure {
		if err := os.MkdirAll(filepath.Dir(absRoot), privateDirPerm); err != nil {
			return fmt.Errorf("create %s: %w", filepath.Dir(absRoot), err)
		}
	}
	if err := inspectPrivateDir(absRoot, followRoot, secure); err != nil {
		if errors.Is(err, errForeignOwner) {
			if followRoot {
				return errcode.WithRemedy(err, "change its owner to this account, or when not running as root or Administrator, set LOCALPORT_HOME to a directory this account owns")
			}
			// The system-wide directory is meant to be owned by root or
			// Administrators, so the fix is to run as that account.
			return errcode.WithRemedy(err, "run the agent as the directory's owner (root, or an Administrator on Windows)")
		}
		return err
	}
	if rel == "." {
		return nil
	}
	cur := absRoot
	for part := range strings.SplitSeq(rel, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		if err := inspectPrivateDir(cur, false, secure); err != nil {
			return err
		}
	}
	return nil
}

// OpenLockFile opens or creates path read-write, following no symlink or reparse point.
func OpenLockFile(path string) (*os.File, error) {
	return openLockNoFollow(path)
}
