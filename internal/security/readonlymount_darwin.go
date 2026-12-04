package security

import "golang.org/x/sys/unix"

// readOnlyMount reports whether fd's filesystem is mounted read-only.
func readOnlyMount(fd int) (bool, error) {
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return false, err
	}
	return s.Flags&unix.MNT_RDONLY != 0, nil
}
