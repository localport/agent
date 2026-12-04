package sessionhelper

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The own-uid helper resolves its user through getent first, so a directory
// user absent from /etc/passwd resolves without cgo, and through the passwd
// file when getent is missing or names no entry.
func TestCurrentAccountPrefersTheAccountDatabase(t *testing.T) {
	uid := os.Getuid()
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	nss := write("getent", fmt.Sprintf("#!/bin/sh\n[ \"$1 $2\" = \"passwd %d\" ] && echo 'ldapuser:*:%d:5000:LDAP:/home/ldapuser:/bin/zsh'\n", uid, uid), 0o755)
	empty := write("getent-none", "#!/bin/sh\nexit 2\n", 0o755)
	other := fmt.Sprintf("other:x:%d:%d::/home/other:/bin/sh\n", uid+1, uid+1)
	local := write("passwd", other+fmt.Sprintf("localuser:x:%d:100::/home/localuser:/bin/bash\n", uid), 0o644)
	prevGetent, prevPasswd := getentPaths, passwdPath
	t.Cleanup(func() { getentPaths, passwdPath = prevGetent, prevPasswd })
	passwdPath = local

	for _, tc := range []struct {
		name   string
		getent []string
		want   account
	}{
		{"directory user", []string{nss}, account{Name: "ldapuser", UID: uint32(uid), GID: 5000, Home: "/home/ldapuser", Shell: "/bin/zsh"}},
		{"later getent path", []string{filepath.Join(dir, "missing"), nss}, account{Name: "ldapuser", UID: uint32(uid), GID: 5000, Home: "/home/ldapuser", Shell: "/bin/zsh"}},
		{"no getent", []string{filepath.Join(dir, "missing")}, account{Name: "localuser", UID: uint32(uid), GID: 100, Home: "/home/localuser", Shell: "/bin/bash"}},
		{"getent names none", []string{empty}, account{Name: "localuser", UID: uint32(uid), GID: 100, Home: "/home/localuser", Shell: "/bin/bash"}},
	} {
		getentPaths = tc.getent
		got, err := currentAccount()
		if err != nil || got.Name != tc.want.Name || got.UID != tc.want.UID || got.GID != tc.want.GID || got.Home != tc.want.Home || got.Shell != tc.want.Shell {
			t.Errorf("%s: currentAccount = %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}

	getentPaths = []string{empty}
	passwdPath = write("passwd-other", other, 0o644)
	if a, err := currentAccount(); err == nil {
		t.Errorf("no entry for uid %d: currentAccount = %+v, want an error", uid, a)
	}
}

// getent is looked for where glibc, busybox and NixOS put it.
func TestGetentPathsCoverTheSupportedDistributions(t *testing.T) {
	for _, want := range []string{"/usr/bin/getent", "/bin/getent", "/run/current-system/sw/bin/getent"} {
		if !slices.Contains(getentPaths, want) {
			t.Errorf("getentPaths %q lacks %s", getentPaths, want)
		}
	}
}

func TestPasswdAccountMatchesOnlyAWholeEntryForTheUID(t *testing.T) {
	for _, line := range []string{
		"pi:x:1001:1001::/home/pi:/bin/sh",  // another uid
		"pi:x:1000:1000::/home/pi",          // six fields
		":x:1000:1000::/home/pi:/bin/sh",    // no name
		"pi:x:1000:staff::/home/pi:/bin/sh", // gid not a number
	} {
		if a, ok := passwdAccount(line, 1000); ok {
			t.Errorf("passwdAccount(%q) = %+v, want no match", line, a)
		}
	}
}
