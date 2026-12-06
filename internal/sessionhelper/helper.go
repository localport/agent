//go:build cgo && (linux || darwin)

// Package sessionhelper is `localport-session helper`: one root process per
// session, started by the launcher with the session channel on fd 3 and its
// control socket on fd 4. It resolves the login through NSS, runs the PAM
// service pamServiceFor picks (account, setcred, open_session; without PAM,
// the account checks sshd applies), opens the PTY, writes utmp, starts the
// login's shell, relays the PTY over the channel, and at the end closes the
// PAM session and clears utmp.
//
// Run is called on the main goroutine with the OS thread locked: pam_loginuid
// and pam_selinux act on the calling thread, and the shell is forked from it.
//
// RunOwnUID is the same relay without root: the CLI's `__session helper` mode
// runs terminal, exec and sftp sessions as the running user. Their shared code
// (session_unix.go, terminal.go, exec.go) needs no cgo, so the CLI links it.
package sessionhelper

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
)

// pamServiceFor is the PAM service a session on goos runs:
// launcher.PAMServiceFor, or in host mode hostService, the host's own service
// (host mode has no session account).
func pamServiceFor(goos string, sessionAccount bool, hostService string) string {
	if hostService != "" {
		return hostService
	}
	return launcher.PAMServiceFor(goos, sessionAccount)
}

// Run serves one session and returns the helper's exit status: 0 after a
// session ran, 1 when it did not start.
func Run(log func(string, ...any)) int {
	// In the agent-host image this re-executes the build the host can load,
	// before 3 and 4 become close-on-exec; a failure is refused once the
	// request is read.
	hostErr := execHostBuild()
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
	// msgs collects the PAM modules' text; the refusal and the started reply
	// both carry it to the client.
	msgs := &pamMessages{}
	refuse := func(code string, err error) int {
		log("sessionhelper: %s for %q: %v", code, req.Login, err)
		_ = launcher.WriteHelperReply(control, launcher.HelperReply{Refused: code, Messages: msgs.messages()})
		return 1
	}
	if hostErr != nil {
		return refuse(launcher.CodeHostLoginUnavailable, hostErr)
	}
	// A host-mode helper (the launcher states the agent uid) runs in the
	// host's namespaces: an account or group the host gained since the
	// preflight with one of the image's ids refuses the session.
	if _, hostMode := os.LookupEnv(hostmode.AgentUIDEnvVar); hostMode {
		if err := hostmode.CheckSessionIDs(); err != nil {
			return refuse(launcher.CodeHostLoginUnavailable, err)
		}
	}
	// Set by the agent-host launcher only (hostmode.PAMServiceEnvVar).
	hostPAMService := os.Getenv(hostmode.PAMServiceEnvVar)
	if hostPAMService != "" && !hostmode.ValidPAMService(hostPAMService) {
		return refuse(launcher.CodeHostLoginUnavailable, fmt.Errorf("invalid host PAM service %q", hostPAMService))
	}
	if err := pamLoadRefusal(hostmode.HostHasPAM); err != nil {
		return refuse(launcher.CodePAMFailed, err)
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
	if a.UID == 0 && !req.AllowRootLogin {
		return refuse(launcher.CodeRootLoginNotAllowed, fmt.Errorf("%s has uid 0 and the device does not set allow_root_login", a.Name))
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
		err = loginAccountChecks(a, accountChecks)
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
	if pamAvailable() {
		if err := restoreStartFileLimit(); err != nil {
			closePTY()
			return refuse(launcher.CodePAMFailed, err)
		}
		rhost, _, _ := launcher.SplitClientAddr(req.ClientAddr)
		pam, err = openPAM(pamServiceFor(runtime.GOOS, req.SessionAccount, hostPAMService), a.Name, pamTTY, rhost, a.GID, msgs)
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
		cred: &syscall.Credential{Uid: a.UID, Gid: a.GID, Groups: a.Groups, NoSetGroups: pam != nil && pamAvailable()},
	}
	if req.Kind == launcher.KindSFTP {
		// The file server is this binary run as the login, as sshd runs
		// sftp-server. It sees files_root, else the whole file system with
		// relative paths from the login's home (/ for the session account).
		// Without Full Disk Access it is confined to files_root, else the home.
		if plan.path, err = selfExecutable(); err != nil {
			pam.close()
			return refuse(launcher.CodeSpawnFailed, err)
		}
		access := FilesAccess{Download: req.FilesDownload, Upload: req.FilesUpload}
		var v launcher.Started
		var env []string
		if plan.args, env, v, err = filesSession(access, req.Root, filesHome, req.FullDiskAccess); err != nil {
			pam.close()
			if errors.Is(err, errProtectedRoot) {
				return refuse(launcher.CodeFullDiskAccessRequired, err)
			}
			return refuse(launcher.CodeSpawnFailed, err)
		}
		plan.env = withEnv(plan.env, env...)
		plan.events = true
		reply.Confined, reply.Home, reply.WholeDisk = v.Confined, v.Home, v.WholeDisk
	}
	// startLogDone, set for shell-exec only, closes at the start log's EOF:
	// the exec or the mode's exit.
	var startLogDone chan struct{}
	joinStartLog := func() {
		if startLogDone != nil {
			<-startLogDone
		}
	}
	switch shellSpawn(req.Kind, req.FullDiskAccess, disclaimAvailable()) {
	case spawnShellExec:
		var exe string
		if exe, err = selfExecutable(); err != nil {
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
		cmd, logDone, err := startForwardServer(channel, plan, req.Login, req.PermitOpen, req.FullDiskAccess, log)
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
	var ut *utmpEntry // nil without a PTY; logout is then a no-op
	reply.Messages = msgs.messages()
	return relaySession(channel, control, req, plan, master, slave, reply,
		func(slave *os.File, pid int) { ut = utmpLogin(slave.Name(), a.Name, utmpHost(req.ClientAddr), pid) },
		func() {
			joinStartLog()
			ut.logout()
			pam.close()
		}, refuse, log)
}

// startForwardServer starts the forward server as plan's user, with channel on
// descriptor 3 and permitOpen and fullDiskAccess in its environment over any
// login variables of the same names. The server dials and listens as the user
// and passes each connected socket to the agent over channel. Its stderr goes
// to log until logDone closes; wait for that before cmd.Wait.
func startForwardServer(channel *os.File, plan spawnPlan, login string, permitOpen []string, fullDiskAccess string, log func(string, ...any)) (cmd *exec.Cmd, logDone <-chan struct{}, err error) {
	exe, err := selfExecutable()
	if err != nil {
		return nil, nil, err
	}
	cmd = &exec.Cmd{
		Path:        exe,
		Args:        []string{"localport-session", ForwardServerMode},
		Env:         forwardServerEnv(plan.env, permitOpen, fullDiskAccess),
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

// setPTYOwner gives the slave to the login, group tty (the login's group on
// a host without one), mode 0620, as sshd's pty_setowner: other accounts
// cannot open it, and write(1) reaches it through the tty group.
func setPTYOwner(slave *os.File, uid, loginGID uint32) error {
	gid := loginGID
	g, err := user.LookupGroup("tty")
	switch {
	case err == nil:
		n, err := strconv.ParseUint(g.Gid, 10, 32)
		if err != nil {
			return fmt.Errorf("tty group id %q: %w", g.Gid, err)
		}
		gid = uint32(n)
	case !errors.As(err, new(user.UnknownGroupError)):
		return fmt.Errorf("look up the tty group: %w", err)
	}
	if err := slave.Chown(int(uid), int(gid)); err != nil {
		return err
	}
	return slave.Chmod(0o620)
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

// maxPAMMessageBytes bounds the PAM message text one session keeps, so the
// reply stays under launcher.MaxMessage.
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

// agentAccountUID returns the agent account's uid; tests replace it. In host
// mode it comes from the launcher (hostmode.AgentUIDEnvVar): the account
// exists only in the container, and the helper resolves names on the host.
var agentAccountUID = func() (uint32, error) {
	if v, ok := os.LookupEnv(hostmode.AgentUIDEnvVar); ok {
		return parseAgentUID(v)
	}
	a, err := lookupAccount(launcher.AgentAccount)
	return a.UID, err
}

// parseAgentUID parses the launcher's decimal agent uid; anything else, root
// included, is refused.
func parseAgentUID(v string) (uint32, error) {
	uid, err := strconv.ParseUint(v, 10, 32)
	if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != v {
		return 0, fmt.Errorf("%s %q is not an agent uid", hostmode.AgentUIDEnvVar, v)
	}
	return uint32(uid), nil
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

// pamLoadRefusal is AG191 when this helper's libpam failed to load on a host
// with a PAM configuration, and AG195 when that configuration cannot be read,
// so a libpam broken since the launcher started never skips the host's policy.
// It is nil without a PAM configuration or a libpam to load; the account
// checks then apply.
func pamLoadRefusal(hostHasPAM func(string) (bool, error)) error {
	loadErr := PAMLoadError()
	if loadErr == nil {
		return nil
	}
	ok, err := hostHasPAM("/")
	if err != nil || !ok {
		return err
	}
	return errcode.New(errcode.PAMUnavailable).With(loadErr, "")
}

// loginAccountChecks runs check on a login's account unless PAM is loaded,
// whose account stack decides instead (openPAM's pam_acct_mgmt).
func loginAccountChecks(a account, check func(account) error) error {
	if pamAvailable() {
		return nil
	}
	return check(a)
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
