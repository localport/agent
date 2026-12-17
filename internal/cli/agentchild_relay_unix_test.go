//go:build linux || darwin

package cli

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/childproc"
)

// relayTestStage makes a re-executed test binary act as an agent child.
const relayTestStage = "LOCALPORT_RELAY_TEST_STAGE"

func TestMain(m *testing.M) {
	switch os.Getenv(relayTestStage) {
	case "report":
		// The child's session and what its descriptors 0-2 are.
		sid, _ := unix.Getsid(0)
		fmt.Printf("pid=%d sid=%d", os.Getpid(), sid)
		for fd := range 3 {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				fmt.Printf(" fd%d=err", fd)
				continue
			}
			kind := "other"
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFCHR:
				kind = "chr"
			case unix.S_IFIFO:
				kind = "fifo"
			}
			fmt.Printf(" fd%d=%s:%d", fd, kind, uint64(st.Rdev))
		}
		fmt.Println(" END")
		os.Exit(0)
	case "foreground":
		// Whether the relay would take over stdin, the child's controlling
		// terminal in its own session.
		fmt.Printf("foreground=%v END\n", inForeground(os.Stdin))
		os.Exit(0)
	case "echo":
		// Echo each line of input until "bye".
		in := bufio.NewReader(os.Stdin)
		for {
			line, err := in.ReadString('\n')
			line = strings.TrimSpace(line)
			if err != nil || line == "bye" {
				os.Exit(0)
			}
			fmt.Printf("GOT %s END\n", line)
		}
	case "hold":
		// Report READY, outlive the terminal's loss, then record any SIGHUP.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		fmt.Println("READY")
		time.Sleep(1500 * time.Millisecond)
		got := "hup=false"
		select {
		case <-hup:
			got = "hup=true"
		default:
		}
		_ = os.WriteFile(os.Getenv("LOCALPORT_RELAY_RESULT"), []byte(got), 0o600)
		os.Exit(0)
	}
	// Commands run in-process whatever the euid; the tests of the root
	// dispatch set agentChildRoot themselves.
	agentChildRoot = func() bool { return false }
	// The service-definition lock lives in a private directory, so no test
	// opens the machine's device directory or needs root to create the lock.
	lockDir, err := os.MkdirTemp("", "localport-service-lock-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create the test lock directory:", err)
		os.Exit(1)
	}
	serviceLockDir = func() (string, error) { return lockDir, nil }
	openServiceLock = func(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) }
	code := m.Run()
	os.RemoveAll(lockDir)
	os.Exit(code)
}

// testTerminal is a PTY standing in for root's terminal: the relay gets the
// slave as its std files, the test reads what reaches it from the master.
type testTerminal struct {
	master, slave *os.File
	mu            sync.Mutex
	out           bytes.Buffer
	readerDone    chan struct{}
}

func newTestTerminal(t *testing.T) *testTerminal {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	// The test process is not in the foreground of this PTY, as root is in
	// its own terminal; it stands in for that terminal.
	prev := inForeground
	inForeground = func(f *os.File) bool { return f == slave || prev(f) }
	t.Cleanup(func() { inForeground = prev })
	tt := &testTerminal{master: master, slave: slave, readerDone: make(chan struct{})}
	go func() {
		defer close(tt.readerDone)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			tt.mu.Lock()
			tt.out.Write(buf[:n])
			tt.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = slave.Close(); _ = master.Close() })
	return tt
}

func (tt *testTerminal) waitFor(t *testing.T, re *regexp.Regexp) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tt.mu.Lock()
		m := re.FindStringSubmatch(tt.out.String())
		tt.mu.Unlock()
		if m != nil {
			return m
		}
		time.Sleep(10 * time.Millisecond)
	}
	tt.mu.Lock()
	defer tt.mu.Unlock()
	t.Fatalf("no %v in %q", re, tt.out.String())
	return nil
}

func stageCmd(t *testing.T, stage string, env ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append([]string{relayTestStage + "=" + stage}, env...)
	return cmd
}

func runRelayedAsync(cmd *exec.Cmd, stdin io.Reader, stdout, stderr io.Writer, hangupIgnored bool) <-chan error {
	done := make(chan error, 1)
	go func() { done <- runRelayed(cmd, stdin, stdout, stderr, hangupIgnored, nil) }()
	return done
}

func waitRelay(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runRelayed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runRelayed did not return")
	}
}

var reportPattern = regexp.MustCompile(`pid=(\d+) sid=(\d+) fd0=(\w+):(\d+) fd1=(\w+):(\d+) fd2=(\w+):(\d+) END`)

func ttyRdev(t *testing.T, f *os.File) string {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	return strconv.FormatUint(uint64(st.Rdev), 10)
}

// With root's descriptors 0-2 on a terminal, the child leads its own session
// and its descriptors 0-2 are a new PTY, never root's terminal.
func TestRunRelayedGivesTheChildItsOwnPTY(t *testing.T) {
	tt := newTestTerminal(t)
	waitRelay(t, runRelayedAsync(stageCmd(t, "report"), tt.slave, tt.slave, tt.slave, false))
	m := tt.waitFor(t, reportPattern)
	ownSid, _ := unix.Getsid(0)
	if m[1] != m[2] || m[2] == strconv.Itoa(ownSid) {
		t.Fatalf("child pid %s sid %s, test sid %d: want its own session", m[1], m[2], ownSid)
	}
	root := ttyRdev(t, tt.slave)
	for i := 3; i <= 7; i += 2 {
		if m[i] != "chr" || m[i+1] == root {
			t.Fatalf("child fd%d is %s:%s; root's terminal is %s", (i-3)/2, m[i], m[i+1], root)
		}
	}
	if m[4] != m[6] || m[6] != m[8] {
		t.Fatalf("child fds 0-2 on different terminals: %v", m[3:])
	}
}

// A stdin that is not a terminal stays a pipe; the terminal ones move to the PTY.
func TestRunRelayedKeepsANonTerminalStdin(t *testing.T) {
	tt := newTestTerminal(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_ = w.Close()
	waitRelay(t, runRelayedAsync(stageCmd(t, "report"), r, tt.slave, tt.slave, false))
	m := tt.waitFor(t, reportPattern)
	if m[3] != "fifo" || m[5] != "chr" || m[7] != "chr" || m[6] == ttyRdev(t, tt.slave) {
		t.Fatalf("child fds %v, want fd0 a pipe and fd1, fd2 a new PTY", m[3:])
	}
}

// A terminal whose foreground group is not root's (a background job; sudo in
// a pipeline runs its command in the background of its own terminal) still
// reaches the child only as a new PTY, and root leaves its mode alone: no
// raw mode outside the foreground.
func TestRunRelayedKeepsABackgroundTerminalFromTheChild(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	if inForeground(slave) {
		t.Fatal("the test process is in the foreground of a new PTY")
	}
	var out bytes.Buffer
	waitRelay(t, runRelayedAsync(stageCmd(t, "report"), slave, &out, io.Discard, false))
	m := reportPattern.FindStringSubmatch(out.String())
	if m == nil || m[3] != "chr" || m[4] == ttyRdev(t, slave) || m[5] != "fifo" {
		t.Fatalf("child report %q, want fd0 a new PTY, not the given terminal %s, and fd1 a pipe", out.String(), ttyRdev(t, slave))
	}
	if !canonical(t, slave) {
		t.Fatal("the background terminal was left in raw mode")
	}
}

// foregroundToggle makes tt's terminal report root's foreground as fg says.
// cont sets fg and sends SIGCONT, then waits for the relay's foreground check
// (waitAsked); the fake reports each check of the terminal without blocking.
type foregroundToggle struct {
	fg    atomic.Bool
	asked chan struct{}
}

func newForegroundToggle(t *testing.T, tt *testTerminal) *foregroundToggle {
	ft := &foregroundToggle{asked: make(chan struct{}, 16)}
	prev := inForeground
	inForeground = func(f *os.File) bool {
		if f != tt.slave {
			return prev(f)
		}
		defer func() {
			select {
			case ft.asked <- struct{}{}:
			default:
			}
		}()
		return ft.fg.Load()
	}
	t.Cleanup(func() { inForeground = prev })
	return ft
}

func (ft *foregroundToggle) waitAsked(t *testing.T, when string) {
	t.Helper()
	select {
	case <-ft.asked:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not check the foreground", when)
	}
}

func (ft *foregroundToggle) cont(t *testing.T, foreground bool) {
	t.Helper()
	for len(ft.asked) > 0 {
		<-ft.asked
	}
	ft.fg.Store(foreground)
	if err := syscall.Kill(os.Getpid(), syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	ft.waitAsked(t, "SIGCONT")
}

// Input waits while root is in the background; a SIGCONT in the foreground
// sets raw mode and relays it. Each later foreground SIGCONT sets raw mode
// again over the mode the shell restored while the job was stopped. The run
// ends with the mode from before the first raw mode.
func TestRunRelayedRelaysInputOnlyInTheForeground(t *testing.T) {
	tt := newTestTerminal(t)
	ft := newForegroundToggle(t, tt)
	cooked, err := unix.IoctlGetTermios(int(tt.slave.Fd()), ioctlReadTermios)
	if err != nil {
		t.Fatal(err)
	}
	absent := func(what string) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		tt.mu.Lock()
		defer tt.mu.Unlock()
		if strings.Contains(tt.out.String(), what) {
			t.Fatalf("input relayed in the background: %q", tt.out.String())
		}
	}
	done := runRelayedAsync(stageCmd(t, "echo"), tt.slave, tt.slave, tt.slave, false)
	ft.waitAsked(t, "the start")
	if _, err := tt.master.Write([]byte("early\r")); err != nil {
		t.Fatal(err)
	}
	absent("GOT early")
	if !canonical(t, tt.slave) {
		t.Fatal("raw mode in the background")
	}
	ft.cont(t, true)
	tt.waitFor(t, regexp.MustCompile(`GOT early END`))
	ft.cont(t, false)
	if _, err := tt.master.Write([]byte("late\r")); err != nil {
		t.Fatal(err)
	}
	absent("GOT late")
	ft.cont(t, true)
	tt.waitFor(t, regexp.MustCompile(`GOT late END`))
	// A shell puts its own mode back while the job is stopped.
	if err := unix.IoctlSetTermios(int(tt.slave.Fd()), ioctlWriteTermios, cooked); err != nil {
		t.Fatal(err)
	}
	ft.cont(t, true)
	waitRaw(t, tt.slave, "a SIGCONT in the foreground left the terminal in the shell's mode")
	// Another resume while raw: the mode restored at the end stays the first
	// one, not the raw mode found now.
	ft.cont(t, true)
	if _, err := tt.master.Write([]byte("bye\r")); err != nil {
		t.Fatal(err)
	}
	waitRelay(t, done)
	if !canonical(t, tt.slave) {
		t.Fatal("the terminal's mode was not restored")
	}
}

// The copier checks the terminal before each read: input that arrives once
// root is in the background, before any SIGCONT reached the relay (a stop,
// then bg, wakes the copier first), is not read until a SIGCONT finds root in
// the foreground again.
func TestRunRelayedChecksTheForegroundBeforeEachRead(t *testing.T) {
	tt := newTestTerminal(t)
	ft := newForegroundToggle(t, tt)
	ft.fg.Store(true)
	done := runRelayedAsync(stageCmd(t, "echo"), tt.slave, tt.slave, tt.slave, false)
	ft.waitAsked(t, "the start")
	waitRaw(t, tt.slave, "no raw mode in the foreground")
	ft.fg.Store(false)
	if _, err := tt.master.Write([]byte("late\r")); err != nil {
		t.Fatal(err)
	}
	ft.waitAsked(t, "the read")
	time.Sleep(300 * time.Millisecond)
	tt.mu.Lock()
	early := strings.Contains(tt.out.String(), "GOT late")
	tt.mu.Unlock()
	if early {
		t.Fatalf("input read in the background: %q", tt.out.String())
	}
	ft.cont(t, true)
	tt.waitFor(t, regexp.MustCompile(`GOT late END`))
	if _, err := tt.master.Write([]byte("bye\r")); err != nil {
		t.Fatal(err)
	}
	waitRelay(t, done)
}

// The copier's foreground check and resume decide the relay in one critical
// section: when the shell brings root back (SIGCONT) while the copier is
// finding it in the background, the resume that follows the copier's
// decision relays the input. Checked outside the lock, the copier would
// clear the relay after that resume and leave a raw terminal with no input.
func TestRunRelayedForegroundCheckIsOneCriticalSectionWithResume(t *testing.T) {
	tt := newTestTerminal(t)
	var fg, stall atomic.Bool
	resumed := make(chan struct{}, 1)
	prev := inForeground
	inForeground = func(f *os.File) bool {
		if f != tt.slave {
			return prev(f)
		}
		if stall.CompareAndSwap(true, false) {
			// The copier's check: the shell brings root back meanwhile.
			fg.Store(true)
			if err := syscall.Kill(os.Getpid(), syscall.SIGCONT); err != nil {
				t.Error(err)
			}
			select {
			case <-resumed:
				// The resume ran beside this check: return once its raw
				// mode is in place, so the check decides after it. This
				// runs on the copier, so failures use t.Error.
				deadline := time.Now().Add(10 * time.Second)
				for time.Now().Before(deadline) {
					tio, err := unix.IoctlGetTermios(int(tt.slave.Fd()), ioctlReadTermios)
					if err != nil {
						t.Error(err)
						break
					}
					if tio.Lflag&unix.ICANON == 0 {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
			case <-time.After(3 * time.Second):
				// The resume waits for this check's critical section; the
				// bound only has to exceed the time a resume beside an
				// unlocked check takes to reach its foreground check.
			}
			return false
		}
		select {
		case resumed <- struct{}{}:
		default:
		}
		return fg.Load()
	}
	t.Cleanup(func() { inForeground = prev })
	cooked, err := unix.IoctlGetTermios(int(tt.slave.Fd()), ioctlReadTermios)
	if err != nil {
		t.Fatal(err)
	}
	fg.Store(true)
	done := runRelayedAsync(stageCmd(t, "echo"), tt.slave, tt.slave, tt.slave, false)
	waitRaw(t, tt.slave, "no raw mode in the foreground")
	for len(resumed) > 0 {
		<-resumed
	}
	fg.Store(false)
	// The shell puts its own mode back while root is stopped, so the
	// resume's raw mode is visible.
	if err := unix.IoctlSetTermios(int(tt.slave.Fd()), ioctlWriteTermios, cooked); err != nil {
		t.Fatal(err)
	}
	stall.Store(true)
	if _, err := tt.master.Write([]byte("x\r")); err != nil {
		t.Fatal(err)
	}
	tt.waitFor(t, regexp.MustCompile(`GOT x END`))
	if _, err := tt.master.Write([]byte("bye\r")); err != nil {
		t.Fatal(err)
	}
	waitRelay(t, done)
}

// A resume in the foreground whose raw-mode change fails stops relaying the
// input, as in the background; the next SIGCONT tries again.
func TestRelayResumeFailureStopsTheInput(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	prev := inForeground
	inForeground = func(*os.File) bool { return true }
	t.Cleanup(func() { inForeground = prev })
	// A pipe is no terminal, so the raw-mode change fails.
	r := &ptyRelay{master: master, term: slave, input: pr, raw: true, foreground: make(chan struct{}, 1)}
	if err := r.resume(); err == nil {
		t.Fatal("resume with a failing mode change returned no error")
	}
	if r.relaying() {
		t.Fatal("the input is still relayed after a failed mode change")
	}
}

// A failed read of the input is its end, except EIO from a live terminal in
// the background, a read with SIGTTIN ignored. A terminal that hung up (its
// mode cannot be read) has ended in the background too.
func TestRelayInputEndedOnlyOnALossInTheForeground(t *testing.T) {
	_, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	var fg atomic.Bool
	prev := inForeground
	inForeground = func(*os.File) bool { return fg.Load() }
	t.Cleanup(func() { inForeground = prev })
	gone, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gone.Close()
	defer w.Close()
	for _, tc := range []struct {
		name       string
		input      *os.File
		foreground bool
		n          int
		err        error
		want       bool
	}{
		{"EIO in the background", slave, false, -1, unix.EIO, false},
		{"EIO in the foreground", slave, true, -1, unix.EIO, true},
		{"EIO from a terminal that hung up", gone, false, -1, unix.EIO, true},
		{"end of input", slave, true, 0, nil, true},
		{"bytes read", slave, true, 3, nil, false},
	} {
		fg.Store(tc.foreground)
		r := &ptyRelay{input: tc.input, raw: true}
		if got := r.inputEnded(tc.n, tc.err); got != tc.want {
			t.Errorf("%s: inputEnded = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A run that ends while root is in the background leaves the terminal's mode
// to the foreground job: a mode change from the background would stop root.
func TestRunRelayedLeavesTheModeWhenItEndsInTheBackground(t *testing.T) {
	tt := newTestTerminal(t)
	ft := newForegroundToggle(t, tt)
	ft.fg.Store(true)
	result := filepath.Join(t.TempDir(), "result")
	done := runRelayedAsync(stageCmd(t, "hold", "LOCALPORT_RELAY_RESULT="+result), tt.slave, tt.slave, tt.slave, false)
	ft.waitAsked(t, "the start")
	tt.waitFor(t, regexp.MustCompile(`READY`))
	waitRaw(t, tt.slave, "no raw mode in the foreground")
	ft.cont(t, false)
	waitRelay(t, done)
	if canonical(t, tt.slave) {
		t.Fatal("the mode was written from the background at the end")
	}
}

// waitRaw waits until f leaves canonical mode: the relay's foreground check
// comes before its mode change.
func waitRaw(t *testing.T, f *os.File, failure string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for canonical(t, f) {
		if time.Now().After(deadline) {
			t.Fatal(failure)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// canonical reports whether f is in canonical (line) mode, cleared by raw mode.
func canonical(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ICANON != 0
}

// In its own session with the PTY as its controlling terminal, a process is
// that terminal's foreground group, so the relay takes the terminal over.
func TestRelayedTerminalInItsForeground(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	var out bytes.Buffer
	cmd := stageCmd(t, "foreground")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, &out, io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "foreground=true END\n" {
		t.Fatalf("child in its terminal's foreground reports %q, want foreground=true", got)
	}
}

// Without a terminal the child keeps its pipes and still leads its own session.
func TestRunRelayedWithoutATerminal(t *testing.T) {
	var out bytes.Buffer
	waitRelay(t, runRelayedAsync(stageCmd(t, "report"), bytes.NewReader(nil), &out, io.Discard, false))
	m := reportPattern.FindStringSubmatch(out.String())
	ownSid, _ := unix.Getsid(0)
	if m == nil || m[1] != m[2] || m[2] == strconv.Itoa(ownSid) || m[3] != "fifo" || m[5] != "fifo" {
		t.Fatalf("child report %q, test sid %d: want its own session on pipes", out.String(), ownSid)
	}
}

// On terminal loss the child's group gets SIGHUP, unless root ignores
// SIGHUP: then the child runs on and its exit is returned.
func TestRunRelayedTerminalLoss(t *testing.T) {
	for _, tc := range []struct {
		hangupIgnored bool
		want          string
	}{
		{false, "hup=true"},
		{true, "hup=false"},
	} {
		t.Run(fmt.Sprintf("ignored=%v", tc.hangupIgnored), func(t *testing.T) {
			tt := newTestTerminal(t)
			result := filepath.Join(t.TempDir(), "result")
			done := runRelayedAsync(stageCmd(t, "hold", "LOCALPORT_RELAY_RESULT="+result), tt.slave, tt.slave, tt.slave, tc.hangupIgnored)
			tt.waitFor(t, regexp.MustCompile(`READY`))
			// A hangup of root's terminal: revoke (macOS, where closing the
			// master does not end its blocked Read), then close the master.
			if err := childproc.RevokeTTY(tt.slave.Name()); err != nil {
				t.Fatal(err)
			}
			_ = tt.master.Close()
			<-tt.readerDone
			waitRelay(t, done)
			got, err := os.ReadFile(result)
			if err != nil || string(got) != tc.want {
				t.Fatalf("child recorded %q, %v; want %s", got, err, tc.want)
			}
		})
	}
}
