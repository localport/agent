//go:build cgo && (linux || darwin)

// Package sessionhelper is `localport-session helper`: one root process per
// session, started by the launcher with the session channel on fd 3 and its
// control socket on fd 4. It resolves the login through NSS, runs the PAM
// service pamServiceFor picks (account, setcred, open_session; without PAM,
// the account checks sshd applies), opens the PTY, writes utmp, starts the
// login's shell, relays the PTY over the channel, and at the end closes the
// PAM session and clears utmp.
//
// The caller runs Run on the main goroutine with the OS thread locked:
// pam_loginuid and pam_selinux act on the calling thread, and the shell is
// forked from it.
package sessionhelper

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
)

// pamServiceFor is the PAM service a session on goos runs, which is
// launcher.PAMService except for the session account on macOS.
func pamServiceFor(goos string, sessionAccount bool) string {
	if goos == "darwin" && sessionAccount {
		return launcher.PAMSessionAccountService
	}
	return launcher.PAMService
}

const (
	channelFD = 3
	controlFD = 4
)

// Run serves one session and returns the helper's exit status: 0 after a
// session ran, 1 when it did not start.
func Run(log func(string, ...any)) int {
	// The helper keeps using 3 and 4; no child may inherit either. startChild
	// marks every descriptor; these two are marked here as well so a host
	// where it cannot list descriptors still keeps them from the children.
	unix.CloseOnExec(channelFD)
	unix.CloseOnExec(controlFD)
	// Pollable, so closing it ends a pending read of the launcher's End.
	control, err := pollableFile(controlFD, "launcher-control")
	if err != nil {
		log("sessionhelper: control descriptor: %v", err)
		return 1
	}
	req, err := launcher.ReadHelperRequest(control)
	if err != nil {
		log("sessionhelper: read the request: %v", err)
		return 1
	}
	// A session relayed in frames writes with a deadline once it ended
	// (endSession), which needs a pollable descriptor. The forward server
	// takes the descriptor itself and keeps it as the launcher passed it.
	var channel *os.File
	if req.Kind != launcher.KindForward {
		channel, err = pollableFile(channelFD, "session-channel")
	} else if channel = os.NewFile(channelFD, "session-channel"); channel == nil {
		err = errors.New("invalid descriptor")
	}
	if err != nil {
		log("sessionhelper: channel descriptor: %v", err)
		return 1
	}
	// msgs is what PAM modules say; both the refusal and the started reply
	// carry it to the client.
	msgs := &pamMessages{}
	refuse := func(code string, err error) int {
		log("sessionhelper: %s for %q: %v", code, req.Login, err)
		_ = launcher.WriteHelperReply(control, launcher.HelperReply{Refused: code, Messages: msgs.messages()})
		return 1
	}
	if req.Kind != launcher.KindTerminal && req.Kind != launcher.KindExec && req.Kind != launcher.KindSFTP && req.Kind != launcher.KindForward {
		return refuse(launcher.CodeUnsupportedKind, errors.New(req.Kind))
	}
	// An exec session without a size, and a file session, run on pipes;
	// every other session on a PTY.
	usePTY := req.Kind == launcher.KindTerminal || (req.Kind == launcher.KindExec && req.Cols > 0)

	a, err := lookupAccount(req.Login)
	if err != nil {
		return refuse(launcher.CodeAccountUnavailable, err)
	}
	if err := notAgentAccount(a); err != nil {
		return refuse(launcher.CodeAccountRefused, err)
	}
	shell, filesHome := a.Shell, a.Home
	if req.SessionAccount {
		// The session account's shell is nologin and its password locked,
		// so no other login service can use it; its sessions run /bin/sh
		// and check /etc/nologin here on every build. It has no home, so
		// its file sessions start at /.
		if a.Name != launcher.SessionAccount {
			return refuse(launcher.CodeAccountRefused, fmt.Errorf("%s is not the session account %s", a.Name, launcher.SessionAccount))
		}
		shell, filesHome = "/bin/sh", "/"
		err = checkNologin(a.UID, nologinPath)
	} else {
		err = accountChecks(a)
	}
	if err != nil {
		noteNologin(msgs, err, nologinPath)
		return refuse(launcher.CodeAccountRefused, err)
	}
	if shell == "" {
		shell = "/bin/sh"
	}
	if err := shellUsable(shell); err != nil {
		return refuse(launcher.CodeAccountRefused, err)
	}

	var master, slave *os.File
	pamTTY := "ssh" // PAM_TTY of a session without a terminal, as sshd sets it
	if usePTY {
		if master, slave, err = openPTY(uint16(req.Cols), uint16(req.Rows)); err != nil {
			return refuse(launcher.CodeSpawnFailed, err)
		}
		if err := setPTYOwner(slave, a.UID, a.GID); err != nil {
			_ = master.Close()
			_ = slave.Close()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		pamTTY = slave.Name()
	}
	closePTY := func() {
		if usePTY {
			_ = master.Close()
			_ = slave.Close()
		}
	}
	// Before PAM, as sshd: the session and every process it starts belong to
	// the login's remote audit session (macOS; Linux has pam_loginuid).
	if err := newAuditSession(a.UID, a.Name, usePTY, req.ClientAddr); err != nil {
		closePTY()
		return refuse(launcher.CodeInternal, err)
	}
	var pam *pamSession
	if pamAvailable {
		if err := restoreStartFileLimit(); err != nil {
			closePTY()
			return refuse(launcher.CodePAMFailed, err)
		}
		rhost, _, _ := launcher.SplitClientAddr(req.ClientAddr)
		pam, err = openPAM(pamServiceFor(runtime.GOOS, req.SessionAccount), a.Name, pamTTY, rhost, a.GID, msgs)
		if err != nil {
			closePTY()
			if errors.Is(err, errPAMAccount) {
				return refuse(launcher.CodeAccountRefused, err)
			}
			return refuse(launcher.CodePAMFailed, err)
		}
	}
	var pamEnv []string
	if pam != nil {
		pamEnv = pam.env()
	}
	// reply is the started reply; an sftp session adds its view below.
	reply := launcher.HelperReply{Started: true}
	plan := spawnPlan{
		path: shell,
		args: shellArgs(shell, req),
		env:  sessionEnv(a, shell, req.Term, loginDefsPath(a.UID), req.ClientAddr, pamEnv, req.Env),
		dir:  workDir(a.Home),
		// With PAM, initgroups then pam_setcred already set this process's groups.
		cred: &syscall.Credential{Uid: a.UID, Gid: a.GID, Groups: a.Groups, NoSetGroups: pam != nil && pamAvailable},
	}
	if req.Kind == launcher.KindSFTP {
		// The file server is this binary run as the login, as sshd runs
		// sftp-server. It sees files_root, else the whole file system with
		// relative paths from the login's home (/ for the session account).
		// Without Full Disk Access it is confined to files_root, else the home.
		if plan.path, err = os.Executable(); err != nil {
			pam.close()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		access := FilesAccess{Download: req.FilesDownload, Upload: req.FilesUpload}
		var v launcher.Started
		if plan.args, v, err = filesSession(access, req.Root, filesHome, req.FullDiskAccess); err != nil {
			pam.close()
			if errors.Is(err, errProtectedRoot) {
				return refuse(launcher.CodeFullDiskAccessRequired, err)
			}
			return refuse(launcher.CodeSpawnFailed, err)
		}
		plan.events = true
		reply.Confined, reply.Home, reply.WholeDisk = v.Confined, v.Home, v.WholeDisk
	}
	// startLogDone closes at the start log's EOF: the exec or the mode's exit.
	// Nil unless shell-exec.
	var startLogDone chan struct{}
	joinStartLog := func() {
		if startLogDone != nil {
			<-startLogDone
		}
	}
	switch shellSpawn(req.Kind, req.FullDiskAccess, disclaimAvailable()) {
	case spawnShellExec:
		var exe string
		if exe, err = os.Executable(); err != nil {
			pam.close()
			closePTY()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		var startLog *os.File
		if startLog, plan.startLog, err = os.Pipe(); err != nil {
			pam.close()
			closePTY()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		startLogDone = make(chan struct{})
		prefix := fmt.Sprintf("sessionhelper: shell-exec for %q:", req.Login)
		go func() {
			defer close(startLogDone)
			defer startLog.Close()
			relayChildLog(startLog, prefix, log)
		}()
		plan.args = append([]string{"localport-session", ShellExecMode, plan.path}, plan.args...)
		plan.path = exe
	case spawnRefuse:
		pam.close()
		closePTY()
		return refuse(launcher.CodeFullDiskAccessRequired, errors.New("this macOS cannot start the shell as its own responsible process"))
	}
	if req.Kind == launcher.KindForward {
		// The forward server takes the channel itself: it passes connected
		// sockets to the agent as descriptors, so nothing is relayed here.
		cmd, logDone, err := startForwardServer(channel, plan, req.Login, log)
		if err != nil {
			pam.close()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		_ = channel.Close()
		if err := launcher.WriteHelperReply(control, launcher.HelperReply{Started: true, Messages: msgs.messages()}); err != nil {
			log("sessionhelper: reply started: %v", err)
		}
		_ = control.Close()
		<-logDone
		_ = cmd.Wait()
		pam.close()
		return 0
	}
	out := &frameWriter{w: channel}
	var k helperSession
	var ut *utmpEntry // nil without a PTY; logout is then a no-op
	if usePTY {
		t, err := startTerminal(out, master, slave, plan, log)
		if err != nil {
			joinStartLog()
			pam.close()
			closePTY()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		ut = utmpLogin(slave.Name(), a.Name, utmpHost(req.ClientAddr), t.cmd.Process.Pid)
		k = t
	} else {
		p, err := startPipeSession(out, plan, log)
		if err != nil {
			joinStartLog()
			pam.close()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		k = p
	}
	reply.Messages = msgs.messages()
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
	release := func() {
		joinStartLog()
		ut.logout()
		pam.close()
	}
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

// startForwardServer starts the forward server as plan's user with channel on
// its descriptor 3; the server dials and listens as that user and passes
// each connected socket to the agent over channel. Its stderr is relayed to
// log until logDone closes, which the caller waits for before cmd.Wait.
func startForwardServer(channel *os.File, plan spawnPlan, login string, log func(string, ...any)) (cmd *exec.Cmd, logDone <-chan struct{}, err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	cmd = &exec.Cmd{
		Path:        exe,
		Args:        []string{"localport-session", ForwardServerMode},
		Env:         plan.env,
		Dir:         plan.dir,
		ExtraFiles:  []*os.File{channel},
		SysProcAttr: &syscall.SysProcAttr{Setsid: true, Credential: plan.cred},
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := startChild(cmd); err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	prefix := fmt.Sprintf("sessionhelper: forward server %d for %q:", cmd.Process.Pid, login)
	go func() {
		defer close(done)
		relayChildLog(stderr, prefix, log)
	}()
	return cmd, done, nil
}

const (
	// maxChildLogLine bounds one relayed line; the rest of a longer line is dropped.
	maxChildLogLine = 1 << 10
	// maxChildLogBytes bounds what one child may write to the helper's log.
	maxChildLogBytes = 64 << 10
)

// relayChildLog writes each line r carries to log, %q-quoted after prefix:
// the child runs as the login, so its text is untrusted and must not forge
// log lines. Past maxChildLogBytes it logs one notice and drains r unread
// until EOF, so the child never blocks on a full pipe.
func relayChildLog(r io.Reader, prefix string, log func(string, ...any)) {
	br := bufio.NewReaderSize(r, maxChildLogLine)
	total := 0
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			long := errors.Is(err, bufio.ErrBufferFull)
			total += len(line)
			if total > maxChildLogBytes {
				log("%s output over %d bytes dropped", prefix, maxChildLogBytes)
				_, _ = io.Copy(io.Discard, br)
				return
			}
			log("%s %q", prefix, strings.TrimSuffix(string(line), "\n"))
			if long {
				// Skip the rest of the line.
				for errors.Is(err, bufio.ErrBufferFull) {
					line, err = br.ReadSlice('\n')
					total += len(line)
				}
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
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

// maxPAMMessageBytes bounds the PAM message text one session keeps; the
// reply then fits what is kept under launcher.MaxMessage.
const maxPAMMessageBytes = 8 << 10

// pamMessages collects the session setup's messages for the client: the
// informational and error messages PAM modules send (pam_nologin's text, an
// expiry warning, pam_motd) and, without PAM, the /etc/nologin text. They are
// sanitized for the client's terminal: invalid UTF-8 and control bytes other
// than tab and newline become U+FFFD.
type pamMessages struct {
	list  []string
	bytes int
}

func (m *pamMessages) add(s string) {
	if m == nil || s == "" || m.bytes >= maxPAMMessageBytes {
		return
	}
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(s, string(utf8.RuneError)))
	m.list = append(m.list, s)
	m.bytes += len(s)
}

// messages returns what was collected, fitted to the reply bound.
func (m *pamMessages) messages() []string {
	if m == nil {
		return nil
	}
	return launcher.FitMessages(m.list)
}

// errPAMAccount is an account refusal: by the PAM account stack (expired,
// locked, password change required, denied by policy), or by the checks a
// no-PAM build and every build apply (checkShadow, shellUsable).
var errPAMAccount = errors.New("account refused")

// checkShadow refuses a locked password field and an account on or past its
// expiry day (days since 1970-01-01, so 0 is expired; -1, an empty field, is
// none), as pam_unix and sshd's auth-shadow read it. Locked is a leading
// '!', as sshd's platform_locked_account on Linux (LOCKED_PASSWD_PREFIX);
// '*' alone only disables password logins, which these sessions never use.
func checkShadow(password string, expireDay int64, now time.Time) error {
	if strings.HasPrefix(password, "!") {
		return fmt.Errorf("%w: the account is locked", errPAMAccount)
	}
	if expireDay >= 0 && now.Unix()/86400 >= expireDay {
		return fmt.Errorf("%w: the account expired", errPAMAccount)
	}
	return nil
}

// nologinPath stops logins of every account but root; with PAM, pam_nologin
// applies it to every login but the agent account's.
const nologinPath = "/etc/nologin"

// maxNologinText bounds the nologin text passed to the client.
const maxNologinText = 1 << 10

// nologinText is the start of the file at path, the text sshd prints for a
// login it refuses; empty when it cannot be read.
func nologinText(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxNologinText))
	return string(b)
}

// noteNologin adds the nologin file's text to msgs when err is a nologin
// refusal: the client sees it, as sshd prints it.
func noteNologin(msgs *pamMessages, err error, path string) {
	if errors.Is(err, errcode.New(errcode.LoginsDisabled)) {
		msgs.add(nologinText(path))
	}
}

// agentAccountUID returns the agent account's uid; tests replace it.
var agentAccountUID = func() (uint32, error) {
	a, err := lookupAccount(launcher.AgentAccount)
	return a.UID, err
}

// notAgentAccount refuses a login that resolves to the agent account's uid,
// under any name: a session as that uid could reach the launcher socket, the
// device keys and the run lock. A failed lookup refuses too.
func notAgentAccount(a account) error {
	uid, err := agentAccountUID()
	if err != nil {
		return fmt.Errorf("resolve the agent account %s: %w", launcher.AgentAccount, err)
	}
	if a.UID == uid {
		return fmt.Errorf("%s resolves to the agent account %s", a.Name, launcher.AgentAccount)
	}
	return nil
}

// checkNologin refuses uid when the file at path exists and uid is not root,
// as sshd's do_nologin on a host without PAM.
func checkNologin(uid uint32, path string) error {
	if uid == 0 {
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		return errcode.New(errcode.LoginsDisabled).With(errPAMAccount, "")
	}
	return nil
}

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
	for _, line := range strings.Split(defs, "\n") {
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
// ExtraFiles exec.Cmd duplicates into place.
func startChild(cmd *exec.Cmd) error {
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
