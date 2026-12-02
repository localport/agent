package sessionhelper

import (
	"context"
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"
)

// shellLookupTimeout bounds the directory service query for a login shell.
const shellLookupTimeout = 5 * time.Second

// currentAccount is the user running this process, with its login shell
// (loginShell) when the directory service names one. os/user resolves through
// libSystem on darwin, cgo or not, so directory users resolve too.
func currentAccount() (account, error) {
	u, err := user.Current()
	if err != nil {
		return account{}, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return account{}, fmt.Errorf("uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return account{}, fmt.Errorf("gid %q: %w", u.Gid, err)
	}
	return account{Name: u.Username, UID: uint32(uid), GID: uint32(gid), Home: u.HomeDir, Shell: loginShell(u.Username)}, nil
}

// loginShell is the UserShell the directory service gives name; empty when
// it names none.
func loginShell(name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), shellLookupTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
	if err != nil {
		return ""
	}
	return dsclShell(string(out))
}

// dsclShell is the value of the `UserShell: <path>` line dscl prints.
func dsclShell(out string) string {
	v, ok := strings.CutPrefix(strings.TrimSpace(out), "UserShell:")
	if !ok || strings.Contains(v, "\n") {
		return ""
	}
	return strings.TrimSpace(v)
}
