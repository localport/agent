package sessionhelper

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// accountLookupTimeout bounds the getent query for the running user.
const accountLookupTimeout = 5 * time.Second

// getentPaths are where glibc and busybox install getent, and NixOS's system
// profile link; the helper runs with an empty environment, so no PATH search
// applies. The first that exists answers.
var getentPaths = []string{"/usr/bin/getent", "/bin/getent", "/run/current-system/sw/bin/getent"}

// passwdPath is read when getent is absent or finds no entry.
var passwdPath = "/etc/passwd"

// currentAccount is the user running this process as the account database
// gives its uid: through NSS (getent), so directory (SSSD, LDAP) users
// resolve in a binary built without cgo, else passwdPath.
func currentAccount() (account, error) {
	uid := uint32(os.Getuid())
	ctx, cancel := context.WithTimeout(context.Background(), accountLookupTimeout)
	defer cancel()
	for _, getent := range getentPaths {
		out, err := exec.CommandContext(ctx, getent, "passwd", strconv.FormatUint(uint64(uid), 10)).Output()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if a, ok := passwdAccount(string(bytes.TrimSpace(out)), uid); err == nil && ok {
			return a, nil
		}
		break
	}
	f, err := os.Open(passwdPath)
	if err != nil {
		return account{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if a, ok := passwdAccount(sc.Text(), uid); ok {
			return a, nil
		}
	}
	if err := sc.Err(); err != nil {
		return account{}, fmt.Errorf("%s: %w", passwdPath, err)
	}
	return account{}, fmt.Errorf("uid %d has no account database entry", uid)
}

// passwdAccount parses line, a passwd(5) entry, when its uid field is uid.
func passwdAccount(line string, uid uint32) (account, bool) {
	fields := strings.Split(line, ":")
	if len(fields) != 7 || fields[0] == "" || fields[2] != strconv.FormatUint(uint64(uid), 10) {
		return account{}, false
	}
	gid, err := strconv.ParseUint(fields[3], 10, 32)
	if err != nil {
		return account{}, false
	}
	return account{Name: fields[0], UID: uid, GID: uint32(gid), Home: fields[5], Shell: fields[6]}, true
}
