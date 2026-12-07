//go:build linux || darwin

package sessionhelper

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/launcher"
)

// The descriptors a helper gets from its launcher: the session channel and
// the control socket.
const (
	channelFD = 3
	controlFD = 4
)

// account is a login as the helper resolves it: through NSS for the root
// helper (lookupAccount), the running user for the own-uid helper.
type account struct {
	Name   string
	UID    uint32
	GID    uint32
	Home   string
	Shell  string
	Groups []uint32
}

// relaySession starts plan on the PTY when master is set, else on pipes,
// answers reply on control, then relays the session over channel until it
// ends. onTerminal, when set, runs once a terminal's process started, with
// the slave and its pid. release runs on every path once the session's
// process is gone or failed to start; the caller's own resources (PAM, the
// login record) close there. It returns the helper's exit status.
func relaySession(channel, control *os.File, req launcher.HelperRequest, plan spawnPlan, master, slave *os.File, reply launcher.HelperReply,
	onTerminal func(slave *os.File, pid int), release func(), refuse func(code string, err error) int, log func(string, ...any)) int {
	out := &frameWriter{w: channel}
	var k helperSession
	if master != nil {
		t, err := startTerminal(out, master, slave, plan, log)
		if err != nil {
			release()
			_ = master.Close()
			_ = slave.Close()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		if onTerminal != nil {
			onTerminal(slave, t.cmd.Process.Pid)
		}
		k = t
	} else {
		p, err := startPipeSession(out, plan, log)
		if err != nil {
			release()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		k = p
	}
	if err := launcher.WriteHelperReply(control, reply); err != nil {
		log("sessionhelper: reply started: %v", err)
		k.finish()
	}
	// A session started with Full Disk Access granted runs on Localport.app's
	// grant and ends when it is denied. Other sessions need no control.
	var revoked <-chan string
	if req.FullDiskAccess == launcher.FullDiskAccessGranted {
		w := watchRevocation(control, launcher.ReadFullDiskAccess, realTicker, log)
		defer w.stop()
		revoked = w.C()
	} else {
		_ = control.Close()
	}

	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		fr := launcher.NewFrameReader(channel)
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if err := k.handle(f); err != nil {
				log("sessionhelper: input: %v", err)
				return
			}
		}
	}()
	endSession(k, out, inputDone, revoked, release, func(reason string) {
		log("sessionhelper: %s for %q ended: %s", req.Kind, req.Login, reason)
	}, log)
	_ = channel.Close()
	return 0
}

// sessionDrainBound bounds delivery of the remaining output and the last
// frame after a session ended. An SSH client that stops reading stalls the
// agent's relay, and with it this channel.
var sessionDrainBound = 30 * time.Second

// endExitWait bounds the wait for the session's process to exit after the
// end path: its SIGKILL step, then the reap.
const endExitWait = terminalKillDelay + terminalReapTimeout

// endSession waits for the session to end (process exit, output end, channel
// close or a revoked reason) and shuts it down. release closes the login
// record and PAM session once the process is gone, before the remaining
// output is delivered, so a client that stopped reading cannot hold them
// open. Delivery is bounded by sessionDrainBound; past it the channel ends
// without the last frame.
func endSession(k helperSession, out *frameWriter, inputDone <-chan struct{}, revoked <-chan string, release func(), ended func(reason string), log func(string, ...any)) {
	var endReason string
	select {
	case <-k.endedC():
	case <-inputDone:
	case <-k.exitedC():
	case reason := <-revoked:
		ended(reason)
		// Stopped before the end path, so neither output nor an exit frame
		// follows the end frame; false when the exit frame was sent first.
		if k.stop() {
			endReason = reason
		}
	}
	select {
	case <-k.exitedC():
		// Exited by itself: the waiter delivers the exit frame.
	default:
		k.finish()
	}
	exitWait := time.NewTimer(endExitWait)
	select {
	case <-k.exitedC():
	case <-exitWait.C:
		log("sessionhelper: the session's process did not exit %v after the end", endExitWait)
	}
	exitWait.Stop()
	release()
	if err := out.bound(sessionDrainBound); err != nil {
		log("sessionhelper: bound the session's output: %v", err)
	}
	if endReason != "" {
		// The agent ends the channel with the reason.
		k.writeEnd(endReason)
	}
	select {
	case <-k.endedC():
	case <-inputDone:
	}
	k.finish()
	k.Wait()
}

// helperSession is a running session: a terminal on a PTY or an exec
// session on pipes.
type helperSession interface {
	handle(f launcher.Frame) error
	// endedC is closed once the exit frame was sent or the output stopped.
	endedC() <-chan struct{}
	// exitedC is closed once the session's process has exited.
	exitedC() <-chan struct{}
	// stop stops the output and reports whether it was still running, so
	// that an end frame written after it is the session's last frame.
	stop() bool
	// writeEnd sends an end frame carrying reason, after stop returned true.
	writeEnd(reason string)
	finish()
	Wait()
}

// shellArgs is the shell's argv: a login shell ("-sh") for a terminal and
// for an exec session without a command, else `sh -c command`, as sshd
// runs a command.
func shellArgs(shell string, req launcher.HelperRequest) []string {
	if req.Kind == launcher.KindExec && req.Command != "" {
		return []string{filepath.Base(shell), "-c", req.Command}
	}
	return []string{"-" + filepath.Base(shell)}
}

// errPAMAccount is an account refusal: by the PAM account stack (expired,
// locked, password change required, denied by policy), or by the helper's own
// checks (checkShadow without PAM, shellUsable always).
var errPAMAccount = errors.New("account refused")

// shellUsable refuses a login shell that is missing, not a regular file or
// has no execute bit, as sshd's allowed_user does.
func shellUsable(shell string) error {
	if !filepath.IsAbs(shell) {
		return fmt.Errorf("%w: login shell %q is not an absolute path", errPAMAccount, shell)
	}
	fi, err := os.Stat(shell)
	if err != nil {
		return fmt.Errorf("%w: login shell %s: %w", errPAMAccount, shell, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%w: login shell %s is not an executable file", errPAMAccount, shell)
	}
	return nil
}

// workDir is home when it is a directory, else /.
func workDir(home string) string {
	if home != "" {
		if fi, err := os.Stat(home); err == nil && fi.IsDir() {
			return home
		}
	}
	return "/"
}

// defaultPath is PATH when /etc/login.defs sets none.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// loginDefsPath is the PATH /etc/login.defs gives uid (ENV_SUPATH for root,
// ENV_PATH otherwise, as "PATH=..." or a bare value), or defaultPath.
func loginDefsPath(uid uint32) string {
	raw, err := os.ReadFile("/etc/login.defs")
	if err != nil {
		return defaultPath
	}
	return parseLoginDefsPath(string(raw), uid)
}

func parseLoginDefsPath(defs string, uid uint32) string {
	key := "ENV_PATH"
	if uid == 0 {
		key = "ENV_SUPATH"
	}
	for line := range strings.SplitSeq(defs, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != key {
			continue
		}
		if v := strings.TrimPrefix(fields[1], "PATH="); v != "" {
			return v
		}
	}
	return defaultPath
}

// sessionEnv is the shell's environment: the login's identity, TERM, PATH and
// the client's origin (originEnv), then PAM's variables, which override those,
// then the client's LANG and LC_* (launcher.ValidEnv, checked by
// Request.Validate), which override a PAM locale. Nothing comes from the
// launcher's or agent's environment.
func sessionEnv(a account, shell, term, path, clientAddr string, pamEnv []string, clientEnv map[string]string) []string {
	env := map[string]string{
		"HOME": a.Home, "USER": a.Name, "LOGNAME": a.Name, "SHELL": shell,
		"TERM": term, "PATH": path,
	}
	order := []string{"HOME", "USER", "LOGNAME", "SHELL", "TERM", "PATH"}
	if term == "" {
		// A session without a terminal has no TERM, as under sshd.
		delete(env, "TERM")
		order = slices.Delete(order, 4, 5)
	}
	for _, kv := range launcher.OriginEnv(clientAddr) {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
		order = append(order, k)
	}
	for _, kv := range pamEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		if _, seen := env[k]; !seen {
			order = append(order, k)
		}
		env[k] = v
	}
	for _, k := range slices.Sorted(maps.Keys(clientEnv)) {
		if _, seen := env[k]; !seen {
			order = append(order, k)
		}
		env[k] = clientEnv[k]
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+env[k])
	}
	return out
}

// startChild starts every process the helper runs. PAM modules and NSS open
// descriptors without O_CLOEXEC, so each start first marks every descriptor
// close-on-exec; the child gets only its standard descriptors and the
// ExtraFiles exec.Cmd duplicates into place. bindSelf sends a re-execution of
// this binary through the host's loader when that loader runs this process.
func startChild(cmd *exec.Cmd) error {
	bindSelf(cmd)
	closeExtraFDs()
	return cmd.Start()
}

// pollableFile returns descriptor fd as a file in non-blocking mode, which
// os.NewFile registers with the runtime poller: Close then ends a pending
// read and SetWriteDeadline applies.
func pollableFile(fd int, name string) (*os.File, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set %s non-blocking: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, fmt.Errorf("%s: invalid descriptor %d", name, fd)
	}
	return f, nil
}

// closeExtraFDs makes every descriptor from 3 up close-on-exec.
func closeExtraFDs() {
	if closeRangeCloexec(3) == nil {
		return
	}
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err == nil && fd >= 3 {
			unix.CloseOnExec(fd)
		}
	}
}
