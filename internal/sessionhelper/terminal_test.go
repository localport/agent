//go:build cgo && (linux || darwin)

package sessionhelper

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
)

// shell is a terminal running /bin/sh as the test's user, read through the
// agent's end of the channel.
type shell struct {
	k   *terminal
	fr  *launcher.FrameReader
	in  *os.File
	buf strings.Builder
}

func startShell(t *testing.T) *shell {
	t.Helper()
	return startShellArgs(t, "-sh")
}

// startShellArgs starts /bin/sh with args on a PTY.
func startShellArgs(t *testing.T, args ...string) *shell {
	t.Helper()
	s, _ := startShellGated(t, 0, args...)
	return s
}

// startShellGated is startShellArgs with a gateWriter parking the first
// frame of type park between the terminal and the channel.
func startShellGated(t *testing.T, park byte, args ...string) (*shell, *gateWriter) {
	t.Helper()
	agent, helper, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	master, slave, err := openPTY(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	gate := newGate(helper, park)
	plan := spawnPlan{path: "/bin/sh", args: args, env: []string{"PATH=/usr/bin:/bin", "TERM=dumb", "HOME=/", "PS1=$ "}, dir: "/"}
	k, err := startTerminal(&frameWriter{w: gate}, master, slave, plan, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		gate.release()
		k.finish()
		k.Wait()
		agent.Close()
		helper.Close()
	})
	_ = agent.SetDeadline(time.Now().Add(15 * time.Second))
	return &shell{k: k, fr: launcher.NewFrameReader(agent), in: agent}, gate
}

func (s *shell) send(t *testing.T, line string) {
	t.Helper()
	if err := s.k.handle(launcher.Frame{Type: launcher.FrameData, Data: []byte(line)}); err != nil {
		t.Fatal(err)
	}
}

// readUntil reads data frames until re matches the output so far and
// returns its first group.
func (s *shell) readUntil(t *testing.T, re *regexp.Regexp) string {
	t.Helper()
	for {
		if m := re.FindStringSubmatch(s.buf.String()); m != nil {
			return m[1]
		}
		f, err := s.fr.ReadFrame()
		if err != nil {
			t.Fatalf("read %q: %v; output so far %q", re, err, s.buf.String())
		}
		if f.Type == launcher.FrameExit {
			t.Fatalf("exit %d before %q; output %q", f.Code, re, s.buf.String())
		}
		s.buf.Write(f.Data)
	}
}

// expectExit skips output to the exit frame and requires code, then that
// no frame follows it.
func (s *shell) expectExit(t *testing.T, code int32) {
	t.Helper()
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			t.Fatalf("no exit frame: %v", err)
		}
		if f.Type == launcher.FrameExit {
			if f.Code != code {
				t.Fatalf("exit %d, want %d", f.Code, code)
			}
			break
		}
	}
	select {
	case <-s.k.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the terminal did not end after its exit frame")
	}
}

// The terminal names its session after the foreground group's leader has
// exited, when getsid on that group has nothing to ask.
func TestPTYSessionSurvivesAnExitedGroupLeader(t *testing.T) {
	master, slave, err := openPTY(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	cmd := exec.Command("/bin/sh", "-c", "set -m; sleep 0.3 | sleep 20")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	k := &terminal{master: master}
	deadline := time.Now().Add(10 * time.Second)
	var pgrp int
	for time.Now().Before(deadline) {
		p := k.foregroundGroup()
		if p != 0 && p != cmd.Process.Pid {
			pgrp = p
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pgrp == 0 {
		t.Fatal("the pipeline never became the foreground group")
	}
	for {
		if _, err := unix.Getsid(pgrp); errors.Is(err, unix.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the group leader did not exit")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := ptySession(master); got != cmd.Process.Pid {
		t.Fatalf("ptySession = %d, want the session leader %d", got, cmd.Process.Pid)
	}
}

// A process killed by a signal reports minus the signal; a process that
// exits 137 reports 137.
func TestExitCodeDistinguishesASignalFromAStatus(t *testing.T) {
	run := func(script string) int {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", script)
		_ = cmd.Run()
		return exitCode(cmd.ProcessState)
	}
	if got := run("kill -KILL $$"); got != -9 {
		t.Fatalf("killed = %d, want -9", got)
	}
	if got := run("exit 137"); got != 137 {
		t.Fatalf("exit 137 = %d", got)
	}
}

// A terminal shell killed by a signal sends the negative code.
func TestTerminalShellKilledBySignal(t *testing.T) {
	s := startShell(t)
	s.send(t, "kill -KILL $$\n")
	s.expectExit(t, -9)
}

func (k *terminal) sawExit() bool {
	k.procMu.Lock()
	defer k.procMu.Unlock()
	return k.exitSeen
}

// A revocation while an output write (the prompt) is parked on an agent that
// stopped reading hangs up the shell and releases the login before the
// output moves; the end frame follows that output once the agent reads again.
func TestTerminalEndWhileOutputIsParked(t *testing.T) {
	s, gate := startShellGated(t, launcher.FrameData, "-sh")
	gate.waitParked(t)
	e := startEnding(t, s.k, s.k.out)
	e.revoked <- launcher.EndFullDiskAccessRevoked
	waitClosed(t, "the login was released with the output parked", e.released)
	if !s.k.sawExit() {
		t.Fatal("the login was released before the shell exited")
	}
	gate.release()
	waitClosed(t, "endSession returned", e.done)
	expectFrames(t, s.in, launcher.Frame{Type: launcher.FrameData}, endRevoked)
}

// A shell that exits by itself while its output is parked, then the end frame
// during the exit drain: the exit path sees the stopped output, so the end
// frame follows the output and no exit frame is sent. The session's steps
// are driven directly to force this interleaving.
func TestTerminalEndDuringTheExitDrain(t *testing.T) {
	s, gate := startShellGated(t, launcher.FrameData, "sh", "-c", "echo x; exit 3")
	gate.waitParked(t)
	waitClosed(t, "the shell exited", s.k.exited)
	if !s.k.stop() {
		t.Fatal("the output had stopped before the end")
	}
	s.k.finish()
	ended := make(chan struct{})
	go func() { s.k.writeEnd(launcher.EndFullDiskAccessRevoked); close(ended) }()
	gate.release()
	waitClosed(t, "writeEnd returned", ended)
	s.k.Wait()
	expectFrames(t, s.in, launcher.Frame{Type: launcher.FrameData}, endRevoked)
}

// An end after the exit frame writes nothing: the exit frame stays last.
func TestTerminalEndAfterExitIsIgnored(t *testing.T) {
	s := startShell(t)
	s.send(t, "exit 3\n")
	s.expectExit(t, 3)
	e := startEnding(t, s.k, s.k.out)
	e.revoked <- launcher.EndFullDiskAccessRevoked
	waitClosed(t, "endSession returned", e.done)
	expectNoFrame(t, s.in)
}

// An agent that never reads cannot hold a terminal: the parked output write
// fails at sessionDrainBound, the reader returns and endSession returns.
func TestTerminalEndSessionBoundsAStalledAgent(t *testing.T) {
	setDrainBound(t, 200*time.Millisecond)
	agent, helper := pollablePair(t)
	defer agent.Close()
	defer helper.Close()
	master, slave, err := openPTY(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	plan := spawnPlan{path: "/bin/sh", args: []string{"sh", "-c", "yes"}, env: []string{"PATH=/usr/bin:/bin", "TERM=dumb"}, dir: "/"}
	w := &blockedWriter{f: helper}
	k, err := startTerminal(&frameWriter{w: w}, master, slave, plan, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	// Closing the helper's end first fails a write still pending.
	defer func() { helper.Close(); k.finish(); k.Wait() }()
	w.waitBlocked(t)
	e := startEnding(t, k, k.out)
	e.revoked <- launcher.EndFullDiskAccessRevoked
	waitClosed(t, "the login was released", e.released)
	waitClosed(t, "endSession returned", e.done)
}

func TestTerminalRoundTripAndExitCode(t *testing.T) {
	s := startShell(t)
	s.send(t, "echo hi-$((1+2))\n")
	s.readUntil(t, regexp.MustCompile(`(hi-3)\r\n`))
	if err := s.k.handle(launcher.Frame{Type: launcher.FrameResize, Cols: 120, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	s.send(t, "stty size\n")
	s.readUntil(t, regexp.MustCompile(`(40 120)`))
	s.send(t, "exit 5\n")
	s.expectExit(t, 5)
}

// The shell holds only its PTY: no channel, control or other descriptor of
// the helper leaks into it.
func TestTerminalShellHoldsOnlyThePTY(t *testing.T) {
	dir := "/dev/fd"
	if runtime.GOOS == "linux" {
		dir = "/proc/self/fd"
	}
	s := startShell(t)
	s.send(t, "sh -c 'cd "+dir+" && echo FDS= * END'\n")
	got := strings.Fields(s.readUntil(t, regexp.MustCompile(`FDS= ([0-9 ]*) END`)))
	extra := slices.DeleteFunc(slices.Clone(got), func(f string) bool { return f == "0" || f == "1" || f == "2" })
	if len(got) != 4 || len(extra) != 1 {
		t.Fatalf("fds %v, want 0 1 2 and the listing's own", got)
	}
	s.send(t, "exit\n")
	s.expectExit(t, 0)
}

// leakyFD returns a descriptor without close-on-exec, as a PAM module or NSS
// opens one after the helper started.
func leakyFD(t *testing.T) int {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	fd, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC != 0 {
		t.Fatalf("dup flags %#x, %v", flags, err)
	}
	return fd
}

// A descriptor opened without close-on-exec after the helper started does
// not reach a pipe session's command.
func TestPipeSessionDoesNotInheritLeakedFD(t *testing.T) {
	fd := leakyFD(t)
	_, fr := startPipe(t, "if [ -e /dev/fd/"+strconv.Itoa(fd)+" ]; then echo LEAKED; else echo CLEAN; fi")
	f, err := fr.ReadFrame()
	if err != nil || string(f.Data) != "CLEAN\n" {
		t.Fatalf("frame %+v %q, %v", f, f.Data, err)
	}
}

// The same holds for a command on a PTY. It runs non-interactively: an
// interactive login shell may close inherited descriptors itself.
func TestTerminalDoesNotInheritLeakedFD(t *testing.T) {
	fd := leakyFD(t)
	s := startShellArgs(t, "sh", "-c", "if [ -e /dev/fd/"+strconv.Itoa(fd)+" ]; then echo LEAKED; else echo CLEAN; fi")
	if got := s.readUntil(t, regexp.MustCompile(`(CLEAN|LEAKED)\r\n`)); got != "CLEAN" {
		t.Fatalf("command saw fd %d: %s", fd, got)
	}
	s.expectExit(t, 0)
}

// The shell leads its own session and process group.
func TestTerminalShellHasItsOwnSession(t *testing.T) {
	s := startShell(t)
	s.send(t, "echo PID=$$\n")
	pid, err := strconv.Atoi(s.readUntil(t, regexp.MustCompile(`PID=(\d+)\r\n`)))
	if err != nil {
		t.Fatal(err)
	}
	sid, err := unix.Getsid(pid)
	if err != nil {
		t.Fatal(err)
	}
	ownSid, _ := unix.Getsid(0)
	if sid != pid || sid == ownSid {
		t.Fatalf("shell %d: sid %d; test sid %d", pid, sid, ownSid)
	}
	s.send(t, "exit 0\n")
	s.expectExit(t, 0)
}

// The end path ends a shell that ignores SIGHUP with the SIGKILL step, and
// sends no exit frame for an end it decided.
func TestTerminalEndKillsAShellIgnoringHangup(t *testing.T) {
	s := startShell(t)
	s.send(t, "trap '' HUP; echo READY=$$; while :; do sleep 1; done\n")
	pid, err := strconv.Atoi(s.readUntil(t, regexp.MustCompile(`READY=(\d+)\r\n`)))
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	s.k.finish()
	s.k.Wait()
	if took := time.Since(begin); took > terminalKillDelay+3*time.Second {
		t.Fatalf("end took %v", took)
	}
	if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("shell %d still exists after the end: %v", pid, err)
	}
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			break
		}
		if f.Type == launcher.FrameExit {
			t.Fatal("an exit frame followed an end the helper decided")
		}
	}
}

func TestParseLoginDefsPath(t *testing.T) {
	defs := "# comment\nENV_SUPATH PATH=/usr/sbin:/usr/bin\nENV_PATH   /usr/local/bin:/usr/bin\n"
	if got := parseLoginDefsPath(defs, 0); got != "/usr/sbin:/usr/bin" {
		t.Errorf("root PATH %q", got)
	}
	if got := parseLoginDefsPath(defs, 1000); got != "/usr/local/bin:/usr/bin" {
		t.Errorf("user PATH %q", got)
	}
	if got := parseLoginDefsPath("UMASK 022\n", 1000); got != defaultPath {
		t.Errorf("no ENV_PATH: %q", got)
	}
}

// PAM's variables follow the login's and override them; the client's LANG
// and LC_* come last and override a PAM locale; nothing else is added.
func TestSessionEnv(t *testing.T) {
	a := account{Name: "pi", Home: "/home/pi"}
	got := sessionEnv(a, "/bin/bash", "xterm", "/usr/bin", "", []string{"XDG_SESSION_ID=4", "PATH=/pam/bin", "LANG=C", "bad", "=x"},
		map[string]string{"LC_TIME": "de_DE.UTF-8", "LANG": "en_GB.UTF-8"})
	want := []string{"HOME=/home/pi", "USER=pi", "LOGNAME=pi", "SHELL=/bin/bash", "TERM=xterm", "PATH=/pam/bin", "XDG_SESSION_ID=4",
		"LANG=en_GB.UTF-8", "LC_TIME=de_DE.UTF-8"}
	if !slices.Equal(got, want) {
		t.Fatalf("env %q, want %q", got, want)
	}
	// A known client origin adds SSH_CLIENT and SSH_CONNECTION after the
	// identity, as sshd does.
	got = sessionEnv(a, "/bin/bash", "", "/usr/bin", "203.0.113.9:40022", nil, nil)
	want = []string{"HOME=/home/pi", "USER=pi", "LOGNAME=pi", "SHELL=/bin/bash", "PATH=/usr/bin",
		"SSH_CLIENT=203.0.113.9 40022 22", "SSH_CONNECTION=203.0.113.9 40022 127.0.0.1 22"}
	if !slices.Equal(got, want) {
		t.Fatalf("env %q, want %q", got, want)
	}
}

// The utmp host is the client's IP, or localport without an origin.
func TestUtmpHost(t *testing.T) {
	for addr, want := range map[string]string{"203.0.113.9:40022": "203.0.113.9", "[2001:db8::7]:22": "2001:db8::7", "": "localport", "bad": "localport"} {
		if got := utmpHost(addr); got != want {
			t.Errorf("utmpHost(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestCheckShadow(t *testing.T) {
	now := time.Unix(20000*86400, 0)
	for _, tc := range []struct {
		password string
		expire   int64
		refused  bool
	}{
		{"$6$salt$hash", -1, false},
		{"*", -1, false},
		{"", -1, false},
		{"!$6$salt$hash", -1, true},
		{"!", -1, true},
		// Day 0 is expired, as pam_unix and sshd read it; -1 is no expiry.
		{"$6$x", 0, true},
		{"$6$x", 19999, true},
		{"$6$x", 20000, true},
		{"$6$x", 20001, false},
	} {
		err := checkShadow(tc.password, tc.expire, now)
		if (err != nil) != tc.refused || (err != nil && !errors.Is(err, errPAMAccount)) {
			t.Errorf("checkShadow(%q, %d) = %v, refused want %v", tc.password, tc.expire, err, tc.refused)
		}
	}
}

func TestCheckNologin(t *testing.T) {
	present := filepath.Join(t.TempDir(), "nologin")
	if err := os.WriteFile(present, []byte("maintenance\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "nologin")
	for _, tc := range []struct {
		uid     uint32
		path    string
		refused bool
	}{
		{0, present, false},
		{1000, present, true},
		{0, absent, false},
		{1000, absent, false},
	} {
		err := checkNologin(tc.uid, tc.path)
		if (err != nil) != tc.refused {
			t.Errorf("uid %d, %s: %v, refused want %v", tc.uid, tc.path, err, tc.refused)
		}
		if err != nil && (!errors.Is(err, errPAMAccount) || !errors.Is(err, errcode.New(errcode.LoginsDisabled))) {
			t.Errorf("uid %d: %v, want an account refusal coded LoginsDisabled", tc.uid, err)
		}
	}
}

// The nologin text the client sees is the file's start, at most
// maxNologinText bytes; a missing file gives none.
func TestNologinText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nologin")
	if err := os.WriteFile(path, []byte(strings.Repeat("m", 2*maxNologinText)), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := nologinText(path); len(got) != maxNologinText {
		t.Fatalf("%d bytes", len(got))
	}
	if got := nologinText(filepath.Join(t.TempDir(), "absent")); got != "" {
		t.Fatalf("missing file gave %q", got)
	}
}

// A nologin refusal carries the file's text to the client; another
// refusal carries none.
func TestNoteNologin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nologin")
	if err := os.WriteFile(path, []byte("down for maintenance\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	msgs := &pamMessages{}
	noteNologin(msgs, checkNologin(1000, path), path)
	if got := msgs.messages(); len(got) != 1 || got[0] != "down for maintenance\n" {
		t.Fatalf("messages %q", got)
	}
	other := &pamMessages{}
	noteNologin(other, checkShadow("!", -1, time.Now()), path)
	if len(other.messages()) != 0 {
		t.Fatalf("a locked account carried the nologin text: %q", other.messages())
	}
}

func TestShellUsable(t *testing.T) {
	if err := shellUsable("/bin/sh"); err != nil {
		t.Fatalf("/bin/sh: %v", err)
	}
	for _, sh := range []string{"sh", "/nonexistent/sh", "/etc/hosts", "/"} {
		if err := shellUsable(sh); !errors.Is(err, errPAMAccount) {
			t.Errorf("%s: %v, want errPAMAccount", sh, err)
		}
	}
}

// A login that resolves to the agent account's uid is refused under any
// name, and so is every login when the agent account cannot be resolved.
func TestNotAgentAccount(t *testing.T) {
	prev := agentAccountUID
	t.Cleanup(func() { agentAccountUID = prev })
	agentAccountUID = func() (uint32, error) { return 990, nil }
	if err := notAgentAccount(account{Name: "pi", UID: 1000}); err != nil {
		t.Fatalf("another account = %v, want accepted", err)
	}
	if err := notAgentAccount(account{Name: "alias", UID: 990}); err == nil {
		t.Fatal("an account with the agent account's uid was accepted")
	}
	agentAccountUID = func() (uint32, error) { return 0, errors.New("nss down") }
	if err := notAgentAccount(account{Name: "pi", UID: 1000}); err == nil {
		t.Fatal("a login was accepted while the agent account could not be resolved")
	}
}

// In host mode the helper takes the agent uid from the launcher instead of
// resolving the container-only account; a malformed value is refused.
func TestAgentAccountUIDFromTheLauncher(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  uint32
		ok    bool
	}{
		{value: "64101", want: 64101, ok: true},
		{value: ""},
		{value: "0"},
		{value: "064101"},
		{value: "-1"},
		{value: "4294967296"},
		{value: "localport"},
	} {
		t.Setenv(hostmode.AgentUIDEnvVar, tc.value)
		uid, err := agentAccountUID()
		if tc.ok != (err == nil) || uid != tc.want {
			t.Errorf("agentAccountUID with %q = %d, %v; want %d, ok %v", tc.value, uid, err, tc.want, tc.ok)
		}
	}
}
