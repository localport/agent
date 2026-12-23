//go:build linux || darwin

package elevate

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/errcode"
)

// stubTools makes lookPath find exactly the named tools under /test.
func stubTools(t *testing.T, tty bool, found ...string) {
	t.Helper()
	prevLook, prevTTY := lookPath, stdioTerminal
	t.Cleanup(func() { lookPath, stdioTerminal = prevLook, prevTTY })
	lookPath = func(name string) (string, error) {
		if slices.Contains(found, name) {
			return "/test/" + name, nil
		}
		return "", errors.New("not found")
	}
	stdioTerminal = func() bool { return tty }
}

func TestChooseTool(t *testing.T) {
	cases := []struct {
		found []string
		tty   bool
		want  string
	}{
		{[]string{"su", "run0", "doas", "sudo"}, true, "sudo"},
		{[]string{"su", "run0", "doas"}, true, "doas"},
		{[]string{"su", "run0"}, true, "run0"},
		{[]string{"su"}, true, "su"},
		{[]string{"su"}, false, ""},
		{nil, true, ""},
	}
	for _, tc := range cases {
		stubTools(t, tc.tty, tc.found...)
		got, err := chooseTool()
		if tc.want == "" {
			if !errors.Is(err, errUnavailable) {
				t.Fatalf("tools %v, tty %v = %v, %v; want AG198", tc.found, tc.tty, got, err)
			}
			continue
		}
		if err != nil || got.name != tc.want || got.path != "/test/"+tc.want {
			t.Fatalf("tools %v, tty %v = %+v, %v; want %s", tc.found, tc.tty, got, err, tc.want)
		}
	}
}

func TestToolArgv(t *testing.T) {
	args := []string{Command, "-", "501/x", "up", "--enable", "terminal"}
	prog := "/opt/my dir/localport"
	if got := (tool{"sudo", "/usr/bin/sudo"}).argv(prog, args); !slices.Equal(got,
		append([]string{"/usr/bin/sudo", "--", prog}, args...)) {
		t.Fatalf("sudo argv = %q", got)
	}
	if got := (tool{"su", "/bin/su"}).argv(prog, args); !slices.Equal(got,
		append([]string{"/bin/su", "-c", `exec "$0" "$@"`, "--", "root", prog}, args...)) {
		t.Fatalf("su argv = %q", got)
	}
	if got := (tool{"run0", "/usr/bin/run0"}).argv(prog, args); !slices.Equal(got,
		append([]string{"/usr/bin/run0", "--", "/bin/sh", "-c", `exec "$0" "$@"`, prog}, args...)) {
		t.Fatalf("run0 argv = %q", got)
	}
}

func TestRunRefusesWithoutTerminal(t *testing.T) {
	stubTools(t, true, "sudo")
	lookPath = func(string) (string, error) { return "/usr/bin/true", nil }
	prev := openTerminal
	t.Cleanup(func() { openTerminal = prev })
	openTerminal = func() error { return errors.New("no tty") }
	if err := Run(Request{Command: []string{"down"}}); !errors.Is(err, errcode.New(errcode.ElevationUnavailable)) {
		t.Fatalf("Run without a terminal = %v; want AG198", err)
	}
}

// useTempBase points the channel at a short private directory: the socket
// path must stay under the 104-byte limit of macOS.
func useTempBase(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "lpe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	prev := tempDir
	t.Cleanup(func() { tempDir = prev })
	tempDir = func() string { return base }
	return base
}

func channelDirs(t *testing.T, base string) []string {
	t.Helper()
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		dirs = append(dirs, e.Name())
	}
	return dirs
}

func TestOpenChannelDirectoryAndSweep(t *testing.T) {
	base := useTempBase(t)
	uid := os.Getuid()
	stale := filepath.Join(base, dirPrefix+"stale")
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(base, "unrelated")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	live, err := openChannel(uid)
	if err != nil {
		t.Fatal(err)
	}
	defer live.close()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("a directory no parent holds survived the sweep: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("the sweep removed a directory that is not a channel's: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(live.dir, &st); err != nil || st.Mode&0o7777 != 0o700 || int(st.Uid) != uid {
		t.Fatalf("channel directory mode %o uid %d (%v); want 0700 and %d", st.Mode&0o7777, st.Uid, err, uid)
	}
	// A second parent's sweep leaves the live directory alone.
	second, err := openChannel(uid)
	if err != nil {
		t.Fatal(err)
	}
	defer second.close()
	if _, err := os.Stat(live.addr); err != nil {
		t.Fatalf("a second parent's sweep removed a live channel: %v", err)
	}
	live.close()
	if _, err := os.Stat(live.dir); !os.IsNotExist(err) {
		t.Fatalf("close left the channel directory: %v", err)
	}
}

// Two parents sweeping: a sweep between another parent's mkdir and its lock
// removes the directory, and the parent makes a new one.
func TestOpenChannelLosesDirectoryToConcurrentSweep(t *testing.T) {
	base := useTempBase(t)
	uid := os.Getuid()
	prev := afterDirCreate
	t.Cleanup(func() { afterDirCreate = prev })
	var first string
	afterDirCreate = func(dir string) {
		if first == "" {
			first = dir
			sweep(base, uid)
		}
	}
	ch, err := openChannel(uid)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.close()
	if ch.dir == first {
		t.Fatal("the parent kept a directory the sweep removed")
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("swept directory still there: %v", err)
	}
	if got := channelDirs(t, base); len(got) != 1 {
		t.Fatalf("channel directories = %v; want only the live one", got)
	}
}

// A sweep locks and removes the directory between the parent's open and its
// lock: the parent's lock lands on a removed directory, so it makes a new one.
func TestOpenChannelLosesOpenedDirectoryToConcurrentSweep(t *testing.T) {
	base := useTempBase(t)
	uid := os.Getuid()
	prev := afterDirOpen
	t.Cleanup(func() { afterDirOpen = prev })
	var first string
	afterDirOpen = func(dir string) {
		if first == "" {
			first = dir
			sweep(base, uid)
		}
	}
	ch, err := openChannel(uid)
	if err != nil {
		t.Fatalf("openChannel after a sweep between open and lock = %v", err)
	}
	defer ch.close()
	if ch.dir == first {
		t.Fatal("the parent kept a directory the sweep removed")
	}
}

// A sweep holding the new directory's lock wins it: the parent gives it up.
func TestOpenChannelSkipsDirectoryASweepHolds(t *testing.T) {
	useTempBase(t)
	uid := os.Getuid()
	prev := afterDirCreate
	t.Cleanup(func() { afterDirCreate = prev })
	var held *os.File
	afterDirCreate = func(dir string) {
		if held != nil {
			return
		}
		f, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		held = f
	}
	ch, err := openChannel(uid)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.close()
	defer held.Close()
	if ch.dir == held.Name() {
		t.Fatal("the parent used a directory another process held locked")
	}
}

func dialAsUs(t *testing.T, addr string) *net.UnixConn {
	t.Helper()
	c, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	return c.(*net.UnixConn)
}

func TestAcceptRefusesNonRootPeer(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the peer is this process, which runs as root")
	}
	useTempBase(t)
	ch, err := openChannel(os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ch.close()
	go func() { _ = dialAsUs(t, ch.addr) }()
	if _, err := ch.accept(); !errors.Is(err, errChannel) || !strings.Contains(err.Error(), "not root") {
		t.Fatalf("accept of a uid %d peer = %v; want AG200", os.Getuid(), err)
	}
}

// After the one accepted client, the listener refuses any other.
func TestAcceptTakesOneClient(t *testing.T) {
	useTempBase(t)
	ch, err := openChannel(os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer ch.close()
	prev := readPeerUID
	t.Cleanup(func() { readPeerUID = prev })
	readPeerUID = func(*net.UnixConn) (int, error) { return 0, nil }
	go func() { _ = dialAsUs(t, ch.addr) }()
	conn, err := ch.accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ch.stopAccept()
	if c, err := net.Dial("unix", ch.addr); err == nil {
		c.Close()
		t.Fatal("a second client connected after the first was accepted")
	}
}

func TestDialCheckedRefusesUntrustedChannel(t *testing.T) {
	useTempBase(t)
	uid := os.Getuid()
	ch, err := openChannel(uid)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.close()
	go func() {
		for {
			c, err := ch.ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	c, err := dialChecked(ch.addr, uid)
	if err != nil {
		t.Fatalf("dial of the parent's own channel = %v", err)
	}
	c.Close()

	if _, err := dialChecked(ch.addr, uid+1); !errors.Is(err, errChannel) || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("channel of another uid = %v; want AG200 naming the owner", err)
	}

	t.Run("peer uid", func(t *testing.T) {
		prev := readPeerUID
		t.Cleanup(func() { readPeerUID = prev })
		readPeerUID = func(*net.UnixConn) (int, error) { return uid + 1, nil }
		if _, err := dialChecked(ch.addr, uid); !errors.Is(err, errChannel) || !strings.Contains(err.Error(), "peer runs as") {
			t.Fatalf("peer of another uid = %v; want AG200", err)
		}
	})

	t.Run("directory mode", func(t *testing.T) {
		if err := os.Chmod(ch.dir, 0o750); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ch.dir, 0o700) })
		if _, err := dialChecked(ch.addr, uid); !errors.Is(err, errChannel) || !strings.Contains(err.Error(), "0700") {
			t.Fatalf("directory 0750 = %v; want AG200", err)
		}
	})

	// Linux gives a directory made under a setgid one the bit.
	t.Run("setgid directory", func(t *testing.T) {
		if err := os.Chmod(ch.dir, 0o700|os.ModeSetgid); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ch.dir, 0o700) })
		if fi, err := os.Stat(ch.dir); err != nil || fi.Mode()&os.ModeSetgid == 0 {
			t.Skipf("the directory did not keep setgid: %v", err)
		}
		if err := checkOwned(ch.dir, uid, true); err != nil {
			t.Fatalf("setgid 0700 directory = %v; want it accepted", err)
		}
	})

	t.Run("linked directory", func(t *testing.T) {
		link := filepath.Join(filepath.Dir(ch.dir), dirPrefix+"link")
		if err := os.Symlink(ch.dir, link); err != nil {
			t.Fatal(err)
		}
		if _, err := dialChecked(filepath.Join(link, socketName), uid); !errors.Is(err, errChannel) {
			t.Fatalf("linked directory = %v; want AG200", err)
		}
	})

	for _, addr := range []string{"relative/" + dirPrefix + "x/s", "/tmp/other/s", ch.dir + "/t", ch.dir + "/../" + filepath.Base(ch.dir) + "/s"} {
		if _, err := dialChecked(addr, uid); !errors.Is(err, errChannel) {
			t.Fatalf("address %q = %v; want AG200", addr, err)
		}
	}
}

func TestJoinRefusesNonRoot(t *testing.T) {
	prev := geteuid
	t.Cleanup(func() { geteuid = prev })
	geteuid = func() int { return 501 }
	if _, _, err := Join([]string{"-", "501/sudo", "down"}); !errors.Is(err, errChannel) || !strings.Contains(err.Error(), "only as root") {
		t.Fatalf("Join as uid 501 = %v; want AG200", err)
	}
}

func TestJoinWithoutChannel(t *testing.T) {
	prev := geteuid
	t.Cleanup(func() { geteuid = prev })
	geteuid = func() int { return 0 }
	t.Setenv("SUDO_UID", "501")
	c, cmd, err := Join([]string{"-", "501/sudo", "down", "--all"})
	if err != nil || c.HasChannel() || strings.Join(cmd, " ") != "down --all" {
		t.Fatalf("Join = %v, %q, %v", c, cmd, err)
	}
	if _, ok := c.Login(); ok {
		t.Fatal("a join without a channel reported a confirmed login")
	}
}

func TestParseID(t *testing.T) {
	for _, bad := range []string{"0/sudo", "-1/sudo", "501", "x/sudo", "0501/sudo", "/sudo"} {
		if _, _, err := parseID(bad); !errors.Is(err, errChannel) {
			t.Fatalf("parseID(%q) = %v; want AG200", bad, err)
		}
	}
	if uid, name, err := parseID("501/doas"); err != nil || uid != 501 || name != "doas" {
		t.Fatalf("parseID = %d %q %v", uid, name, err)
	}
}

func TestCheckToolUID(t *testing.T) {
	me := os.Getuid()
	t.Setenv("SUDO_UID", strconv.Itoa(me+1))
	if err := checkToolUID(me, "sudo"); !errors.Is(err, errChannel) {
		t.Fatalf("sudo reporting another uid = %v; want AG200", err)
	}
	if err := checkToolUID(me, "run0"); !errors.Is(err, errChannel) {
		t.Fatalf("run0 reporting another uid = %v; want AG200", err)
	}
	// su sets nothing: a SUDO_UID it kept from the caller's environment is
	// not its report.
	if err := checkToolUID(me, "su"); err != nil {
		t.Fatalf("su with a stale SUDO_UID = %v; want nil", err)
	}
	t.Setenv("SUDO_UID", strconv.Itoa(me))
	if err := checkToolUID(me, "sudo"); err != nil {
		t.Fatal(err)
	}
	if err := checkToolUID(me, "pkexec"); !errors.Is(err, errChannel) {
		t.Fatalf("unknown tool = %v; want AG200", err)
	}
}
