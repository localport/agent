//go:build linux

package hostmode

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// allCaps is an effective capability set holding every capability up to 40.
const allCaps = "000001ffffffffff"

// procFixture is a /proc and host /etc view check reads.
type procFixture struct {
	uidMap     string
	capEff     string
	selfMnt    string
	pid1Mnt    string
	selfNet    string
	pid1Net    string
	hostPasswd string
	hostGroup  string
	// procs are other processes: pid -> {status, mount namespace}.
	procs map[string][2]string
	// hostFiles and hostLinks are further host files and symlinks, by path
	// from the host root.
	hostFiles   map[string]string
	hostLinks   map[string]string
	pamOverride string
}

func hostView() procFixture {
	return procFixture{
		uidMap:     "         0          0 4294967295\n",
		capEff:     allCaps,
		selfMnt:    "mnt:[4026532400]",
		pid1Mnt:    "mnt:[4026531841]",
		selfNet:    "net:[4026531840]",
		pid1Net:    "net:[4026531840]",
		hostPasswd: "root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh\n",
		hostGroup:  "root:x:0:\nadmin:x:1000:\n",
		procs: map[string][2]string{
			"1":   {"Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n", "mnt:[4026531841]"},
			"700": {"Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 27\n", "mnt:[4026531841]"},
		},
	}
}

var reserved = Reserved{UIDs: []uint32{64101, 64102}, GIDs: []uint32{64101, 64102, 64103}}

func (f procFixture) write(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, data string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(rel, target string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	if f.uidMap != "" {
		write("proc/self/uid_map", f.uidMap)
	}
	write("proc/self/status", "Name:\tlocalport\nCapEff:\t"+f.capEff+"\n")
	link("proc/self/ns/mnt", f.selfMnt)
	link("proc/self/ns/net", f.selfNet)
	link("proc/1/ns/mnt", f.pid1Mnt)
	link("proc/1/ns/net", f.pid1Net)
	if f.hostPasswd != "" {
		write("proc/1/root/etc/passwd", f.hostPasswd)
	}
	write("proc/1/root/etc/group", f.hostGroup)
	for name, data := range f.hostFiles {
		write("proc/1/root/"+name, data)
	}
	for name, target := range f.hostLinks {
		link("proc/1/root/"+name, target)
	}
	for pid, p := range f.procs {
		write("proc/"+pid+"/status", p[0])
		if pid != "1" {
			link("proc/"+pid+"/ns/mnt", p[1])
		}
	}
	return root
}

func TestPreflight(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*procFixture)
		want   errcode.Code
	}{
		{"host view passes", func(*procFixture) {}, ""},
		{"rootless or userns-remap", func(f *procFixture) { f.uidMap = "0 100000 65536\n" }, errcode.HostModeUserNamespace},
		{"uid map unreadable", func(f *procFixture) { f.uidMap = "" }, errcode.HostModeUnreadable},
		{"not privileged", func(f *procFixture) { f.capEff = "00000000a80425fb" }, errcode.HostModeCapabilities},
		{"no --pid=host", func(f *procFixture) { f.pid1Mnt = f.selfMnt }, errcode.HostModeNamespaces},
		{"no --network=host", func(f *procFixture) { f.selfNet = "net:[4026532500]" }, errcode.HostModeNamespaces},
		{"host account uid", func(f *procFixture) { f.hostPasswd += "svc:x:64101:900::/:/bin/false\n" }, errcode.HostModeIDCollision},
		{"host account primary gid", func(f *procFixture) { f.hostPasswd += "svc:x:900:64103::/:/bin/false\n" }, errcode.HostModeIDCollision},
		{"host group gid", func(f *procFixture) { f.hostGroup += "svc:x:64102:\n" }, errcode.HostModeIDCollision},
		{"host process uid", func(f *procFixture) {
			f.procs["800"] = [2]string{"Uid:\t64101\t64101\t64101\t64101\nGid:\t900\t900\t900\t900\nGroups:\t\n", "mnt:[4026532999]"}
		}, errcode.HostModeIDCollision},
		{"host process supplementary group", func(f *procFixture) {
			f.procs["801"] = [2]string{"Uid:\t900\t900\t900\t900\nGid:\t900\t900\t900\t900\nGroups:\t64103\n", "mnt:[4026532999]"}
		}, errcode.HostModeIDCollision},
		{"own container process with a reserved id passes", func(f *procFixture) {
			f.procs["900"] = [2]string{"Uid:\t64101\t64101\t64101\t64101\nGid:\t64101\t64101\t64101\t64101\nGroups:\t\n", f.selfMnt}
		}, ""},
		// An absolute symlink resolves in the host's view, not the container's.
		{"host passwd behind an absolute symlink", func(f *procFixture) {
			f.hostPasswd = ""
			f.hostFiles = map[string]string{"var/lib/extrausers/passwd": "svc:x:64101:900::/:/bin/false\n"}
			f.hostLinks = map[string]string{"etc/passwd": "/var/lib/extrausers/passwd"}
		}, errcode.HostModeIDCollision},
		{"host with PAM and sshd passes", func(f *procFixture) {
			f.hostFiles = map[string]string{"etc/pam.d/sshd": "account required pam_unix.so\n"}
		}, ""},
		{"host with PAM and no session service", func(f *procFixture) {
			f.hostFiles = map[string]string{"etc/pam.d/other": "account required pam_deny.so\n"}
		}, errcode.HostModePAMService},
		{"named PAM service missing on the host", func(f *procFixture) {
			f.hostFiles = map[string]string{"etc/pam.d/sshd": "account required pam_unix.so\n"}
			f.pamOverride = "localport-ops"
		}, errcode.HostModePAMService},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := hostView()
			tc.change(&f)
			err := check(f.write(t), reserved, f.pamOverride)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("check: %v", err)
				}
				return
			}
			if !errors.Is(err, errcode.New(tc.want)) {
				t.Fatalf("check = %v, want %s", err, tc.want)
			}
		})
	}
}
