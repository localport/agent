//go:build !windows

package security

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/errcode"
)

// ReadSecretFile reads the secret file a LOCALPORT_*_FILE variable names. It
// returns ErrUntrustedPath when another account could have planted or changed
// the file. The file and each directory on its resolved path must be owned by
// root or this user and not writable by group or other, and the file must be
// regular. On a read-only mount, such as a mounted container secret, a
// directory may be group or other writable and the file may have any owner.
func ReadSecretFile(path string) ([]byte, error) {
	euid := uint32(os.Geteuid())
	p := secretPolicy{
		root:     "/",
		trusted:  func(uid uint32) bool { return uid == 0 || uid == euid },
		owner:    func(st *unix.Stat_t) uint32 { return st.Uid },
		readOnly: func(fd int, _ *unix.Stat_t) (bool, error) { return readOnlyMount(fd) },
	}
	return p.read(path)
}

// secretPolicy is ReadSecretFile's trust rule. Resolution and absolute
// symlinks start at root; tests replace owner and readOnly because they
// cannot chown or remount.
type secretPolicy struct {
	root     string
	trusted  func(uid uint32) bool
	owner    func(st *unix.Stat_t) uint32
	readOnly func(fd int, st *unix.Stat_t) (bool, error)
}

// maxSecretLinks matches Linux SYMLOOP_MAX.
const maxSecretLinks = 40

const secretFileRemedy = "make the file and each directory above it owned by root or this account and writable only by the owner, or mount the secret read-only"

func (p secretPolicy) read(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", path, err)
		}
		path = abs
	}
	rootFD, err := unix.Open(p.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p.root, Err: err}
	}
	// dirs is the stack of checked directories from root to the current one;
	// ".." pops it, so resolution never leaves root.
	dirs := []int{rootFD}
	names := []string{"/"}
	defer func() {
		for _, fd := range dirs {
			_ = unix.Close(fd)
		}
	}()
	if err := p.checkDir(rootFD, "/"); err != nil {
		return nil, err
	}
	pending := strings.Split(path, "/")
	links := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if len(dirs) > 1 {
				_ = unix.Close(dirs[len(dirs)-1])
				dirs, names = dirs[:len(dirs)-1], names[:len(names)-1]
			}
			continue
		}
		dir := dirs[len(dirs)-1]
		shown := filepath.Join(names[len(names)-1], name)
		var st unix.Stat_t
		if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, &os.PathError{Op: "stat", Path: shown, Err: err}
		}
		switch uint32(st.Mode) & unix.S_IFMT {
		case unix.S_IFLNK:
			if links++; links > maxSecretLinks {
				return nil, &os.PathError{Op: "resolve", Path: path, Err: unix.ELOOP}
			}
			target, err := readlinkat(dir, name)
			if err != nil {
				return nil, &os.PathError{Op: "readlink", Path: shown, Err: err}
			}
			if strings.HasPrefix(target, "/") {
				for _, fd := range dirs[1:] {
					_ = unix.Close(fd)
				}
				dirs, names = dirs[:1], names[:1]
			}
			pending = append(strings.Split(target, "/"), pending...)
		case unix.S_IFDIR:
			fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return nil, &os.PathError{Op: "open", Path: shown, Err: err}
			}
			dirs, names = append(dirs, fd), append(names, shown)
			if err := p.checkDir(fd, shown); err != nil {
				return nil, err
			}
		default:
			if strings.Join(pending, "") != "" {
				return nil, &os.PathError{Op: "resolve", Path: shown, Err: unix.ENOTDIR}
			}
			return p.readFile(dir, name, &st, shown)
		}
	}
	return nil, untrustedSecret(nil, fmt.Sprintf("%s is not a regular file", path))
}

// checkDir refuses a directory another account could change: owned by an
// untrusted uid, or group or other writable on a writable mount.
func (p secretPolicy) checkDir(fd int, shown string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "inspect", Path: shown, Err: err}
	}
	if uid := p.owner(&st); !p.trusted(uid) {
		return untrustedSecret(errForeignOwner, fmt.Sprintf("directory %s is owned by uid %d", shown, uid))
	}
	if uint32(st.Mode)&0o022 == 0 {
		return nil
	}
	ro, err := p.readOnly(fd, &st)
	if err != nil {
		return &os.PathError{Op: "statfs", Path: shown, Err: err}
	}
	if !ro {
		return untrustedSecret(nil, fmt.Sprintf("directory %s is writable by group or other (mode %#o)", shown, uint32(st.Mode)&0o7777))
	}
	return nil
}

// readFile opens name in the checked directory dir, the entry st describes,
// and reads it once the descriptor passes the file rule.
func (p secretPolicy) readFile(dir int, name string, st *unix.Stat_t, shown string) ([]byte, error) {
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return nil, untrustedSecret(nil, fmt.Sprintf("%s is not a regular file", shown))
	}
	// O_NONBLOCK: an entry swapped for a FIFO cannot block the open.
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: shown, Err: err}
	}
	f := os.NewFile(uintptr(fd), shown)
	defer f.Close()
	var got unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil {
		return nil, &os.PathError{Op: "inspect", Path: shown, Err: err}
	}
	if got.Dev != st.Dev || got.Ino != st.Ino || uint32(got.Mode)&unix.S_IFMT != unix.S_IFREG {
		return nil, untrustedSecret(nil, fmt.Sprintf("%s changed while it was opened", shown))
	}
	if perm := uint32(got.Mode) & 0o7777; perm&0o022 != 0 {
		return nil, untrustedSecret(nil, fmt.Sprintf("%s is writable by group or other (mode %#o)", shown, perm))
	}
	if uid := p.owner(&got); !p.trusted(uid) {
		ro, err := p.readOnly(fd, &got)
		if err != nil {
			return nil, &os.PathError{Op: "statfs", Path: shown, Err: err}
		}
		if !ro {
			return nil, untrustedSecret(errForeignOwner, fmt.Sprintf("%s is owned by uid %d on a writable mount", shown, uid))
		}
	}
	return io.ReadAll(f)
}

func untrustedSecret(cause error, detail string) error {
	return errcode.WithRemedy(ErrUntrustedPath.With(cause, detail), secretFileRemedy)
}

func readlinkat(dir int, name string) (string, error) {
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dir, name, buf)
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
}
