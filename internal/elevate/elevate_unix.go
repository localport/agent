//go:build linux || darwin

package elevate

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// toolNames is the lookup order. Only the first tool found runs, even when it
// refuses the user.
var toolNames = []string{"sudo", "doas", "run0", "su"}

// Tests replace these.
var (
	lookPath      = exec.LookPath
	openTerminal  = defaultOpenTerminal
	stdioTerminal = func() bool { return isTerminal(os.Stdin) && isTerminal(os.Stdout) }
	executable    = resolvedExecutable
	tempDir       = os.TempDir
	geteuid       = os.Geteuid
	readPeerUID   = peerUID

	afterDirCreate = func(string) {}
	afterDirOpen   = func(string) {}
)

// noChannel stands for the channel address when there is none.
const noChannel = "-"

// The socket is <temp dir>/localport-elevate-<random>/s. macOS limits a socket
// path to 104 bytes.
const (
	dirPrefix  = "localport-elevate-"
	socketName = "s"
)

// defaultOpenTerminal checks for a controlling terminal. stdin does not tell:
// `curl | sh` pipes it, and sudo still asks on the terminal.
func defaultOpenTerminal() error {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	return err == nil
}

func resolvedExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

type tool struct{ name, path string }

func chooseTool() (tool, error) {
	for _, name := range toolNames {
		if name == "su" && !stdioTerminal() {
			continue // BusyBox su reads the password from stdin
		}
		if p, err := lookPath(name); err == nil {
			return tool{name, p}, nil
		}
	}
	return tool{}, errUnavailable.With(nil, "found none of sudo, doas, run0 or su")
}

// argv returns the command line that runs program as root. su and run0 go
// through a fixed shell script with program and args as positional parameters,
// so no shell parses them.
func (t tool) argv(program string, args []string) []string {
	const run = `exec "$0" "$@"`
	switch t.name {
	case "su":
		return append([]string{t.path, "-c", run, "--", "root", program}, args...)
	case "run0":
		// systemd starts the command, and SELinux denies it files in /home.
		return append([]string{t.path, "--", "/bin/sh", "-c", run, program}, args...)
	}
	return append([]string{t.path, "--", program}, args...)
}

// Run runs req.Command as root on the caller's terminal. A failed command is an
// *ExitStatus; a command that never ran is AG198, AG199 or AG200.
func Run(req Request) error {
	if err := openTerminal(); err != nil {
		return errUnavailable.With(nil, "no terminal to ask for a password on")
	}
	t, err := chooseTool()
	if err != nil {
		return err
	}
	program, err := executable()
	if err != nil {
		return errFailed.With(err, "locate the running localport")
	}
	addr := noChannel
	var ch *channel
	if req.Token != "" {
		if ch, err = openChannel(os.Getuid()); err != nil {
			return err
		}
		defer ch.close()
		addr = ch.addr
	}
	id := strconv.Itoa(os.Getuid()) + "/" + t.name
	argv := t.argv(program, append([]string{Command, addr, id}, req.Command...))

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return errFailed.With(err, "start "+t.name)
	}
	l := launched{
		wait:      func() exitResult { return exitOf(cmd.Wait()) },
		interrupt: func(sig os.Signal) { _ = cmd.Process.Signal(sig) },
	}
	if ch != nil {
		l.accept, l.stopAccept = ch.accept, ch.stopAccept
	}
	return drive(l, req.Token, signals)
}

// exitOf converts the error of Cmd.Wait; a signal becomes 128 plus its number,
// as in a shell.
func exitOf(err error) exitResult {
	if err == nil {
		return exitResult{}
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return exitResult{err: err}
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return exitResult{status: 128 + int(ws.Signal())}
	}
	return exitResult{status: exit.ExitCode()}
}

// channel is the parent's listening socket in a 0700 directory of its own. The
// parent keeps the directory locked, so sweep deletes only those of dead parents.
type channel struct {
	dir  string
	addr string
	lock *os.File
	ln   *net.UnixListener
}

// openChannel sweeps stale directories and listens in a new one. It tries again
// when a concurrent sweep takes the new directory before it is locked.
func openChannel(uid int) (*channel, error) {
	base := tempDir()
	sweep(base, uid)
	for range 3 {
		dir, err := os.MkdirTemp(base, dirPrefix)
		if err != nil {
			return nil, errChannel.With(err, "create the channel directory")
		}
		afterDirCreate(dir)
		lock, err := os.Open(dir)
		if err != nil {
			continue
		}
		afterDirOpen(dir)
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = lock.Close()
			continue
		}
		// A sweep removed the directory between the open and the lock.
		if !samePath(lock, dir) {
			_ = lock.Close()
			continue
		}
		addr := filepath.Join(dir, socketName)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: addr, Net: "unix"})
		if err != nil {
			_ = os.RemoveAll(dir)
			_ = lock.Close()
			return nil, errChannel.With(err, "listen")
		}
		return &channel{dir: dir, addr: addr, lock: lock, ln: ln}, nil
	}
	return nil, errChannel.With(nil, "create the channel directory: taken by a concurrent cleanup")
}

// samePath reports whether path still names the open file f.
func samePath(f *os.File, path string) bool {
	var held, named unix.Stat_t
	if unix.Fstat(int(f.Fd()), &held) != nil || unix.Lstat(path, &named) != nil {
		return false
	}
	return held.Dev == named.Dev && held.Ino == named.Ino
}

// sweep removes the channel directories of uid under base that no process has
// locked. One it cannot remove waits for the next sweep.
func sweep(base string, uid int) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), dirPrefix) {
			continue
		}
		dir := filepath.Join(base, e.Name())
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && int(st.Uid) == uid && unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) == nil {
			_ = os.RemoveAll(dir)
		}
		_ = unix.Close(fd)
	}
}

// accept returns the first client, which must be root.
func (c *channel) accept() (io.ReadWriteCloser, error) {
	conn, err := c.ln.AcceptUnix()
	if err != nil {
		return nil, errChannel.With(err, "accept")
	}
	uid, err := readPeerUID(conn)
	if err != nil {
		_ = conn.Close()
		return nil, errChannel.With(err, "read the peer's credentials")
	}
	if uid != 0 {
		_ = conn.Close()
		return nil, errChannel.With(nil, fmt.Sprintf("the peer runs as uid %d, not root", uid))
	}
	return conn, nil
}

func (c *channel) stopAccept() { _ = c.ln.Close() }

func (c *channel) close() {
	_ = c.ln.Close()
	_ = os.RemoveAll(c.dir)
	_ = c.lock.Close()
}

// Join connects the elevated child to its parent and returns the localport
// command to run. args are those of Command. It runs only as root, and only on
// a channel whose directory, socket and peer all belong to the parent's uid.
func Join(args []string) (*Child, []string, error) {
	addr, id, command, err := splitArgs(args)
	if err != nil {
		return nil, nil, err
	}
	if geteuid() != 0 {
		return nil, nil, errChannel.With(nil, Command+" runs only as root")
	}
	uid, toolName, err := parseID(id)
	if err != nil {
		return nil, nil, err
	}
	if err := checkToolUID(uid, toolName); err != nil {
		return nil, nil, err
	}
	if addr == noChannel {
		return &Child{}, command, nil
	}
	conn, err := dialChecked(addr, uid)
	if err != nil {
		return nil, nil, err
	}
	c := &Child{conn: conn, token: true}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "" {
		c.login, c.hasLogin = u.Username, true
	}
	return c, command, nil
}

// parseID splits "<uid>/<tool>". It refuses uid 0, which never elevates.
func parseID(id string) (int, string, error) {
	uidText, toolName, ok := strings.Cut(id, "/")
	uid, err := strconv.Atoi(uidText)
	if !ok || err != nil || uid <= 0 || uidText != strconv.Itoa(uid) {
		return 0, "", errChannel.With(nil, fmt.Sprintf("bad parent id %q", id))
	}
	return uid, toolName, nil
}

// checkToolUID refuses a uid other than the caller the tool reports. sudo and
// run0 set SUDO_UID, doas DOAS_USER, su nothing. Without a channel this is the
// only check of uid.
func checkToolUID(uid int, toolName string) error {
	var reported string
	switch toolName {
	case "sudo", "run0":
		reported = os.Getenv("SUDO_UID")
	case "doas":
		name := os.Getenv("DOAS_USER")
		if name == "" {
			return nil
		}
		u, err := user.Lookup(name)
		if err != nil {
			return errChannel.With(err, "look up DOAS_USER")
		}
		reported = u.Uid
	case "su":
		return nil
	default:
		return errChannel.With(nil, fmt.Sprintf("unknown elevation tool %q", toolName))
	}
	if reported != "" && reported != strconv.Itoa(uid) {
		return errChannel.With(nil, fmt.Sprintf("%s reports uid %s, the parent uid %d", toolName, reported, uid))
	}
	return nil
}

const dialWait = 5 * time.Second

// dialChecked connects to the socket at addr. uid must own the 0700 channel
// directory and the socket, and be the peer.
func dialChecked(addr string, uid int) (*net.UnixConn, error) {
	dir := filepath.Dir(addr)
	if !filepath.IsAbs(addr) || filepath.Clean(addr) != addr || filepath.Base(addr) != socketName || !strings.HasPrefix(filepath.Base(dir), dirPrefix) {
		return nil, errChannel.With(nil, fmt.Sprintf("bad channel address %q", addr))
	}
	if err := checkOwned(dir, uid, true); err != nil {
		return nil, err
	}
	if err := checkOwned(addr, uid, false); err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", addr, dialWait)
	if err != nil {
		return nil, errChannel.With(err, "connect")
	}
	uc := conn.(*net.UnixConn)
	peer, err := readPeerUID(uc)
	if err != nil {
		_ = uc.Close()
		return nil, errChannel.With(err, "read the peer's credentials")
	}
	if peer != uid {
		_ = uc.Close()
		return nil, errChannel.With(nil, fmt.Sprintf("the channel's peer runs as uid %d, not %d", peer, uid))
	}
	return uc, nil
}

// checkOwned refuses path unless uid owns it and it is a 0700 directory (dir)
// or a socket. Links are refused. The setgid bit is allowed: Linux inherits it
// from the parent directory.
func checkOwned(path string, uid int, dir bool) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return errChannel.With(err, "check "+path)
	}
	mode := st.Mode & unix.S_IFMT
	switch {
	case int(st.Uid) != uid:
		return errChannel.With(nil, fmt.Sprintf("%s is owned by uid %d, not %d", path, st.Uid, uid))
	case dir && (mode != unix.S_IFDIR || st.Mode&0o777 != 0o700):
		return errChannel.With(nil, fmt.Sprintf("%s is not a directory with mode 0700", path))
	case !dir && mode != unix.S_IFSOCK:
		return errChannel.With(nil, path+" is not a socket")
	}
	return nil
}
