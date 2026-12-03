//go:build linux

package hostmode

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/errcode"
)

// Reserved holds the image's account ids: the agent account, the session
// account and the status group. With the host's PID namespace shared, a
// process running as one of them could signal or trace a host process with
// the same id, so no host account, group or process may use one.
type Reserved struct {
	UIDs []uint32
	GIDs []uint32
}

// requiredCaps are the effective capabilities namespace entry and the
// session switch need: CAP_SETGID (6), CAP_SETUID (7), CAP_SYS_CHROOT (18),
// CAP_SYS_PTRACE (19, to open /proc/1/ns/*) and CAP_SYS_ADMIN (21, setns).
var requiredCaps = []uint{6, 7, 18, 19, 21}

// Check is the host-mode preflight. Each refusal has its own code: a user
// namespace (rootless Docker, userns-remap), a container without the host's
// PID or network namespace, missing capabilities, an image account id in use
// on the host, and a host with PAM but no service for sessions (PAMService). A
// file it cannot read is HostModeUnreadable, never a pass.
func Check() error {
	r, err := reservedIDs()
	if err != nil {
		return err
	}
	return check("/", r, os.Getenv(PAMServiceEnvVar))
}

// reservedIDs looks up the image's account ids inside the container.
func reservedIDs() (Reserved, error) {
	var r Reserved
	for _, name := range []string{agentaccount.Name, agentaccount.Session} {
		u, err := user.Lookup(name)
		if err != nil {
			return Reserved{}, errcode.New(errcode.HostModeUnreadable).With(err, "image account "+name)
		}
		uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
		gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
		if err := errors.Join(err1, err2); err != nil {
			return Reserved{}, errcode.New(errcode.HostModeUnreadable).With(err, "image account "+name)
		}
		r.UIDs = append(r.UIDs, uint32(uid))
		r.GIDs = append(r.GIDs, uint32(gid))
	}
	g, err := user.LookupGroup(agentaccount.Status)
	if err != nil {
		return Reserved{}, errcode.New(errcode.HostModeUnreadable).With(err, "image group "+agentaccount.Status)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return Reserved{}, errcode.New(errcode.HostModeUnreadable).With(err, "image group "+agentaccount.Status)
	}
	r.GIDs = append(r.GIDs, uint32(gid))
	return r, nil
}

// check runs the preflight against the file system at root.
func check(root string, r Reserved, pamOverride string) error {
	proc := filepath.Join(root, "proc")
	if err := checkUserNamespace(proc); err != nil {
		return err
	}
	if err := checkCapabilities(proc); err != nil {
		return err
	}
	ownMnt, err := checkNamespaces(proc)
	if err != nil {
		return err
	}
	if err := checkHostAccounts(filepath.Join(proc, "1", "root"), r); err != nil {
		return err
	}
	if err := checkHostProcesses(proc, ownMnt, r); err != nil {
		return err
	}
	_, err = pamService(filepath.Join(proc, "1", "root"), pamOverride)
	return err
}

func unreadable(err error, what string) error {
	return errcode.New(errcode.HostModeUnreadable).With(err, what)
}

// checkUserNamespace refuses any uid map but the initial identity map.
func checkUserNamespace(proc string) error {
	data, err := os.ReadFile(filepath.Join(proc, "self", "uid_map"))
	if err != nil {
		return unreadable(err, "/proc/self/uid_map")
	}
	if !slices.Equal(strings.Fields(string(data)), []string{"0", "0", "4294967295"}) {
		return errcode.New(errcode.HostModeUserNamespace).With(nil, "uid map "+strings.Join(strings.Fields(string(data)), " "))
	}
	return nil
}

// checkCapabilities refuses an effective set without requiredCaps.
func checkCapabilities(proc string) error {
	data, err := os.ReadFile(filepath.Join(proc, "self", "status"))
	if err != nil {
		return unreadable(err, "/proc/self/status")
	}
	hex, ok := statusField(data, "CapEff")
	if !ok {
		return unreadable(errors.New("no CapEff line"), "/proc/self/status")
	}
	eff, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		return unreadable(err, "/proc/self/status CapEff")
	}
	var missing []string
	for _, c := range requiredCaps {
		if eff&(1<<c) == 0 {
			missing = append(missing, strconv.FormatUint(uint64(c), 10))
		}
	}
	if len(missing) > 0 {
		return errcode.New(errcode.HostModeCapabilities).With(nil, "missing capability numbers "+strings.Join(missing, ", "))
	}
	return nil
}

// checkNamespaces refuses when PID 1 shares this process's mount namespace
// (PID 1 is in the container: no --pid=host) or not its network namespace
// (no --network=host). It returns this process's mount namespace.
func checkNamespaces(proc string) (string, error) {
	ns := func(pid, kind string) (string, error) {
		l, err := os.Readlink(filepath.Join(proc, pid, "ns", kind))
		if err != nil {
			return "", unreadable(err, "/proc/"+pid+"/ns/"+kind)
		}
		return l, nil
	}
	var got [4]string
	for i, q := range [4][2]string{{"self", "mnt"}, {"1", "mnt"}, {"self", "net"}, {"1", "net"}} {
		l, err := ns(q[0], q[1])
		if err != nil {
			return "", err
		}
		got[i] = l
	}
	if got[0] == got[1] {
		return "", errcode.New(errcode.HostModeNamespaces).With(nil, "PID 1 runs in this container")
	}
	if got[2] != got[3] {
		return "", errcode.New(errcode.HostModeNamespaces).With(nil, "the network namespace is not the host's")
	}
	return got[0], nil
}

// checkHostAccounts refuses when the host's passwd or group file holds a
// reserved id. A missing file holds no account.
func checkHostAccounts(hostRoot string, r Reserved) error {
	// fields maps a colon-separated field index to the reserved ids it may
	// not hold: passwd uid and primary gid, group gid.
	scan := func(name, kind string, fields map[int][]uint32) error {
		p, err := Resolve(hostRoot, "/etc/"+name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		var data []byte
		if err == nil {
			data, err = os.ReadFile(p)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return unreadable(err, "host /etc/"+name)
		}
		for line := range strings.Lines(string(data)) {
			f := strings.Split(strings.TrimRight(line, "\n"), ":")
			for i, ids := range fields {
				if i >= len(f) {
					continue
				}
				id, err := strconv.ParseUint(f[i], 10, 32)
				if err == nil && slices.Contains(ids, uint32(id)) {
					return errcode.New(errcode.HostModeIDCollision).With(nil, fmt.Sprintf("host %s %q uses id %d", kind, f[0], id))
				}
			}
		}
		return nil
	}
	if err := scan("passwd", "account", map[int][]uint32{2: r.UIDs, 3: r.GIDs}); err != nil {
		return err
	}
	return scan("group", "group", map[int][]uint32{2: r.GIDs})
}

// checkHostProcesses refuses when a process outside this container (another
// mount namespace than ownMnt) runs with a reserved uid or gid.
func checkHostProcesses(proc, ownMnt string, r Reserved) error {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return unreadable(err, "/proc")
	}
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(proc, pid, "status"))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errESRCH) {
			continue // exited
		}
		if err != nil {
			return unreadable(err, "/proc/"+pid+"/status")
		}
		if !usesReserved(data, r) {
			continue
		}
		mnt, err := os.Readlink(filepath.Join(proc, pid, "ns", "mnt"))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errESRCH) {
			continue
		}
		if err != nil {
			return unreadable(err, "/proc/"+pid+"/ns/mnt")
		}
		if mnt != ownMnt {
			return errcode.New(errcode.HostModeIDCollision).With(nil, "host process "+pid+" runs with a reserved id")
		}
	}
	return nil
}

// usesReserved reports whether a /proc/<pid>/status names a reserved id in
// its Uid, Gid or Groups line.
func usesReserved(status []byte, r Reserved) bool {
	for _, q := range []struct {
		field string
		ids   []uint32
	}{{"Uid", r.UIDs}, {"Gid", r.GIDs}, {"Groups", r.GIDs}} {
		v, _ := statusField(status, q.field)
		for s := range strings.FieldsSeq(v) {
			id, err := strconv.ParseUint(s, 10, 32)
			if err == nil && slices.Contains(q.ids, uint32(id)) {
				return true
			}
		}
	}
	return false
}

// errESRCH is what reading a process that exited mid-read can return.
var errESRCH = syscall.ESRCH

// statusField returns the value of a "Name:\tvalue" line of a proc status file.
func statusField(status []byte, name string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && k == name {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}
