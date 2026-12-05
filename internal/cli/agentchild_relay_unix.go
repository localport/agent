//go:build linux || darwin

package cli

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/childproc"
)

// relayDrainTimeout bounds the output read after the child exited: a
// background process the child left on the PTY may keep it open.
const relayDrainTimeout = time.Second

// newExitWatch creates the child's exit watch; tests replace it.
var newExitWatch = childproc.NewWatcher

// killGroup signals the process group pid leads; tests replace it.
var killGroup = func(pid int, s syscall.Signal) error { return syscall.Kill(-pid, s) }

// runRelayed runs cmd in its own session and waits for it, as sudo's use_pty
// does, so the child cannot push input into root's terminal (TIOCSTI) or act
// on root's session. Each standard stream that is a terminal is replaced by
// one new PTY, which becomes the child's controlling terminal; output and
// window size are relayed to root's terminal, input only while root is its
// foreground process group. Other streams pass through unchanged.
//
// It returns cmd.Wait's error. SIGINT, SIGTERM, a close of stop, and terminal
// loss (SIGHUP, unless hangupIgnored) signal the child's process group; once
// the exit watch fails the group number may be reused, so only the child.
func runRelayed(cmd *exec.Cmd, stdin io.Reader, stdout, stderr io.Writer, hangupIgnored bool, stop <-chan struct{}) error {
	std := [3]any{stdin, stdout, stderr}
	var term *os.File
	var onTerminal [3]bool
	ctty := -1
	for i, s := range std {
		if f, ok := s.(*os.File); ok && isTerminal(f) {
			onTerminal[i] = true
			if term == nil {
				term, ctty = f, i
			}
		}
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	// Closed in root once the child has its own copies.
	extra := cmd.ExtraFiles
	if term == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
		return runWithSignals(cmd, nil, hangupIgnored, stop, extra...)
	}
	master, slave, err := pty.Open()
	if err != nil {
		return err
	}
	if err := pty.InheritSize(term, slave); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return err
	}
	child := [3]any{stdin, stdout, stderr}
	for i := range std {
		if onTerminal[i] {
			child[i] = slave
		}
	}
	cmd.Stdin, _ = child[0].(io.Reader)
	cmd.Stdout, _ = child[1].(io.Writer)
	cmd.Stderr, _ = child[2].(io.Writer)
	cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, ctty
	r := &ptyRelay{master: master, slavePath: slave.Name(), term: term, hangupIgnored: hangupIgnored}
	if child[0] == slave {
		// Made before the start, so a started child never lacks an input relay.
		cr, cw, err := os.Pipe()
		if err != nil {
			_ = master.Close()
			_ = slave.Close()
			return err
		}
		r.input, r.cancelR, r.cancelW = term, cr, cw
		r.foreground, r.inputStop = make(chan struct{}, 1), make(chan struct{})
	}
	return runWithSignals(cmd, r, hangupIgnored, stop, append([]*os.File{slave}, extra...)...)
}

// runWithSignals starts cmd, forwards root's signals to its process group,
// sends it SIGTERM once stop is closed, runs the relay when there is one, and
// waits. closeAfterStart is closed after the start attempt.
func runWithSignals(cmd *exec.Cmd, r *ptyRelay, hangupIgnored bool, stop <-chan struct{}, closeAfterStart ...*os.File) error {
	sigs := []os.Signal{syscall.SIGINT, syscall.SIGTERM}
	if !hangupIgnored {
		sigs = append(sigs, syscall.SIGHUP)
	}
	if r != nil {
		sigs = append(sigs, syscall.SIGWINCH)
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, sigs...)
	defer signal.Stop(sig)
	// SIGCONT has its own channel, so a burst of other signals never drops
	// it; one pending SIGCONT stands for any number.
	var cont chan os.Signal
	if r != nil {
		cont = make(chan os.Signal, 1)
		signal.Notify(cont, syscall.SIGCONT)
		defer signal.Stop(cont)
	}
	watch, err := childproc.StartWatched(cmd, newExitWatch, (*exec.Cmd).Start, killGroup)
	for _, f := range closeAfterStart {
		_ = f.Close()
	}
	if err != nil {
		if r != nil {
			r.closeUnstarted()
		}
		return err
	}
	if r != nil {
		// Raw mode only once the child runs, so a failed start leaves the
		// terminal as it was.
		if err := r.resume(); err != nil {
			// The child is unreaped, so its group number is still its own.
			_ = killGroup(cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
			_ = watch.Close()
			r.closeUnstarted()
			return err
		}
		defer r.restoreTerminal()
	}
	pid := cmd.Process.Pid
	var exitMu sync.Mutex
	// exited: the exit was observed or the child reaped. unobserved: the
	// watch failed, so the group number may be reused before the reap.
	exited, unobserved := false, false
	// group signals the child's process group, only the child while its exit
	// is unobserved, and nothing after it exited.
	group := func(s syscall.Signal) {
		exitMu.Lock()
		defer exitMu.Unlock()
		switch {
		case exited:
		case unobserved:
			_ = cmd.Process.Signal(s)
		default:
			_ = killGroup(pid, s)
		}
	}
	if r != nil {
		r.hangup = func() { group(syscall.SIGHUP) }
		r.start()
	}
	done := make(chan error, 1)
	go func() {
		err := watch.Wait()
		exitMu.Lock()
		if err == nil {
			exited = true
		} else {
			unobserved = true
		}
		exitMu.Unlock()
		// Closed after the decision, so a closed watch implies it is recorded.
		_ = watch.Close()
		waitErr := cmd.Wait()
		exitMu.Lock()
		exited = true
		exitMu.Unlock()
		done <- errors.Join(err, waitErr)
	}()
	for {
		select {
		case s := <-sig:
			switch s {
			case syscall.SIGWINCH:
				_ = pty.InheritSize(r.term, r.master)
			case syscall.SIGHUP:
				if r != nil {
					r.lost()
				} else {
					group(syscall.SIGHUP)
				}
			default:
				group(s.(syscall.Signal))
			}
		case <-cont:
			// A failure here leaves the input unrelayed, as in the
			// background; the next SIGCONT tries again.
			_ = r.resume()
		case <-stop:
			group(syscall.SIGTERM)
			// Once: a nil channel never fires again.
			stop = nil
		case err := <-done:
			if r != nil {
				r.finish()
			}
			return err
		}
	}
}

// ptyRelay copies between root's terminal and the PTY master.
type ptyRelay struct {
	master    *os.File
	slavePath string
	term      *os.File
	// input is the terminal root reads input from, nil when stdin is not
	// one; it is in raw mode while root relays its input.
	input         *os.File
	hangupIgnored bool
	hangup        func()

	// mu guards raw, true while input is in raw mode and relayed, and
	// restore, which puts back the mode input had before the first raw mode.
	mu      sync.Mutex
	raw     bool
	restore func()
	// foreground wakes the input copier when the input is relayed again;
	// inputStop ends a copier that waits for it.
	foreground chan struct{}
	inputStop  chan struct{}

	lostOnce   sync.Once
	termLost   chan struct{}
	outputDone chan struct{}
	inputDone  chan struct{}
	cancelR    *os.File
	cancelW    *os.File
}

func (r *ptyRelay) start() {
	r.termLost = make(chan struct{})
	r.outputDone = make(chan struct{})
	go r.copyOutput()
	if r.input == nil {
		return
	}
	r.inputDone = make(chan struct{})
	go r.copyInput()
}

// closeUnstarted releases a relay whose child never ran.
func (r *ptyRelay) closeUnstarted() {
	_ = r.master.Close()
	if r.cancelR != nil {
		_ = r.cancelR.Close()
		_ = r.cancelW.Close()
	}
}

// lost records the terminal's loss once: output stops reaching it and,
// unless root ignores SIGHUP, the child's group gets SIGHUP.
func (r *ptyRelay) lost() {
	r.lostOnce.Do(func() {
		close(r.termLost)
		if !r.hangupIgnored {
			r.hangup()
		}
	})
}

func (r *ptyRelay) isLost() bool {
	select {
	case <-r.termLost:
		return true
	default:
		return false
	}
}

// copyOutput writes the master's output to the terminal until the master
// ends; after the terminal is lost it keeps reading and drops the output,
// so the child never blocks on a full PTY.
func (r *ptyRelay) copyOutput() {
	defer close(r.outputDone)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.master.Read(buf)
		if n > 0 && !r.isLost() {
			if _, werr := r.term.Write(buf[:n]); werr != nil {
				r.lost()
			}
		}
		if err != nil {
			return
		}
	}
}

// resume follows root's terminal after the start and each SIGCONT, as sudo's
// resume_terminal does. It copies the window size. In the foreground it sets
// raw mode again, since a shell restores its own mode while the job is
// stopped, and wakes the input relay. In the background it leaves the
// terminal alone: a mode change would stop root with SIGTTOU, and the input
// belongs to the foreground job.
func (r *ptyRelay) resume() error {
	_ = pty.InheritSize(r.term, r.master)
	if r.input == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !inForeground(r.input) {
		r.raw = false
		return nil
	}
	restore, err := makeRaw(r.input)
	if errors.Is(err, unix.EINTR) {
		// Moved to the background between the check and the change.
		r.raw = false
		return nil
	}
	if err != nil {
		r.raw = false
		return err
	}
	if r.restore == nil {
		r.restore = restore
	}
	r.raw = true
	select {
	case r.foreground <- struct{}{}:
	default:
	}
	return nil
}

// relaying reports whether the input is in raw mode and relayed.
func (r *ptyRelay) relaying() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.raw
}

// relayingInForeground reports whether the input is relayed and root is
// still the terminal's foreground process group. It checks the terminal under
// mu, as resume does, because the copier can wake after a stop and bg before
// the signal loop handles SIGCONT. A move to the background after this check
// stops root with SIGTTIN on the read, or fails it with EIO (inputEnded).
func (r *ptyRelay) relayingInForeground() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.raw {
		return false
	}
	if inForeground(r.input) {
		return true
	}
	r.raw = false
	return false
}

// inputEnded reports whether a read returning n and err means the terminal is
// gone. EIO while the terminal still answers a mode read and root is in the
// background is a read with SIGTTIN ignored; the input then waits for SIGCONT.
func (r *ptyRelay) inputEnded(n int, err error) bool {
	if errors.Is(err, unix.EIO) && isTerminal(r.input) && !r.relayingInForeground() {
		return false
	}
	return n <= 0
}

// restoreTerminal puts back the input's original mode when root is still its
// foreground process group, as sudo's pty_cleanup does.
func (r *ptyRelay) restoreTerminal() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.restore != nil && inForeground(r.input) {
		r.restore()
	}
	r.raw, r.restore = false, nil
}

// copyInput writes what root's terminal reads to the master while the input
// is relayed, until the terminal ends (its loss) or finish cancels it.
func (r *ptyRelay) copyInput() {
	defer close(r.inputDone)
	in, cancel := int(r.input.Fd()), int(r.cancelR.Fd())
	buf := make([]byte, 4<<10)
	for {
		if !r.relaying() {
			select {
			case <-r.foreground:
			case <-r.inputStop:
				return
			}
			continue
		}
		fds := []unix.PollFd{{Fd: int32(in), Events: unix.POLLIN}, {Fd: int32(cancel), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, -1); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			r.lost()
			return
		}
		if fds[1].Revents != 0 {
			return
		}
		if !r.relayingInForeground() {
			// Moved to the background since the poll.
			continue
		}
		n, err := unix.Read(in, buf)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if r.inputEnded(n, err) {
			r.lost()
			return
		}
		if n <= 0 {
			continue
		}
		if _, err := r.master.Write(buf[:n]); err != nil {
			return
		}
	}
}

// finish runs after the child exited: it drains the master for at most
// relayDrainTimeout, ends it (a revoke first, which macOS needs to end a
// blocked Read) and joins both copiers.
func (r *ptyRelay) finish() {
	t := time.NewTimer(relayDrainTimeout)
	select {
	case <-r.outputDone:
	case <-t.C:
	}
	t.Stop()
	_ = childproc.RevokeTTY(r.slavePath)
	_ = r.master.Close()
	<-r.outputDone
	if r.inputDone != nil {
		close(r.inputStop)
		_ = r.cancelW.Close()
		<-r.inputDone
		_ = r.cancelR.Close()
	}
}

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios)
	return err == nil
}

// inForeground reports whether this process's group is the foreground process
// group of terminal f. It is false in a background job, when sudo starts us in
// the background of its own terminal, and when f is not our controlling
// terminal. Tests replace it.
var inForeground = func(f *os.File) bool {
	fg, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
	return err == nil && fg == unix.Getpgrp()
}

// makeRaw puts f in raw mode, as cfmakeraw: every byte, ^C included, goes to
// the child's PTY, whose own line discipline applies it. restore puts the
// original mode back.
func makeRaw(f *os.File) (restore func(), err error) {
	fd := int(f.Fd())
	orig, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, err
	}
	raw := *orig
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &raw); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, ioctlWriteTermios, orig) }, nil
}
