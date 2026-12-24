//go:build cgo && (linux || darwin)

package sessionhelper

import (
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/testroot"
)

// constructorProbeEnv makes TestMain exit at once: the argv of
// TestHostSessionConstructorArgvBounds has no room for test flags.
const (
	constructorProbeEnv    = "LOCALPORT_TEST_CONSTRUCTOR_PROBE"
	constructorProbePassed = "constructor passed\n"
)

func init() {
	// As internal/sessionmain's init: PAM modules such as pam_loginuid write
	// /proc/self/loginuid, which the kernel accepts only from the thread-group
	// leader, so the helper must run on the main OS thread.
	runtime.LockOSThread()
}

// TestMain runs this test binary as the helper when started with the
// launcher's helper argv.
func TestMain(m *testing.M) {
	// As in internal/sessionmain's Run: TestLoadCheck needs the load check
	// answered, TestRootHostModeSession the host loader's program adopted.
	RunLoadCheck()
	AdoptHostProgram()
	if os.Getenv(fileLimitTestStage) != "" {
		os.Exit(runFileLimitStage())
	}
	if os.Getenv(shellExecChildEnv) != "" {
		os.Exit(runShellExecChild())
	}
	if os.Getenv(auditProbeEnv) != "" {
		os.Exit(runAuditProbe())
	}
	if os.Getenv(constructorProbeEnv) != "" {
		os.Stdout.WriteString(constructorProbePassed)
		os.Exit(0)
	}
	// A host-mode helper (TestRootHostModeSession) must replace itself with
	// the host build it was passed; reaching here means it served nothing.
	if os.Getenv(hostmode.HelperEnvVar) == "1" && len(os.Args) == 2 && os.Args[1] == launcher.HelperMode {
		log.Printf("host-mode helper did not execute a host build: %v", execHostBuild())
		os.Exit(97)
	}
	if len(os.Args) == 2 && os.Args[1] == launcher.HelperMode {
		os.Exit(Run(log.New(os.Stderr, "", 0).Printf))
	}
	if len(os.Args) > 1 && os.Args[1] == FilesServerMode {
		os.Exit(FilesServerMain(os.Args[2:], log.New(os.Stderr, "", 0).Printf))
	}
	if len(os.Args) > 2 && os.Args[1] == ownUIDTestCommand {
		os.Exit(runOwnUIDTestMode(os.Args[2:]))
	}
	if len(os.Args) >= 2 && os.Args[1] == ForwardServerMode {
		if err := RunForwardServer(os.Args[2:], log.New(os.Stderr, "", 0).Printf); err != nil {
			log.Print(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestRootHelperForwardsAsTheLogin starts a forward helper as the launcher
// does, as root, for LOCALPORT_TEST_LOGIN, then dials and listens through
// it: the listener's socket file belongs to the login, so the forward
// server runs with the login's credentials, not root's.
func TestRootHelperForwardsAsTheLogin(t *testing.T) {
	login := rootLogin(t)
	u, err := user.Lookup(login)
	if err != nil {
		t.Fatal(err)
	}
	// The forward server is this binary run as the login, which cannot
	// reach the go-build directory: run a copy the login can execute.
	dir, err := os.MkdirTemp("/tmp", "lpfwroot")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o1777); err != nil {
		t.Fatal(err)
	}
	copyExe := runnableCopy(t, dir)

	agentEnd, helperEnd, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	cmd := &exec.Cmd{Path: copyExe, Args: []string{"localport", launcher.HelperMode}, Env: []string{}, Dir: "/", Stderr: os.Stderr, ExtraFiles: []*os.File{helperEnd, theirs}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	helperEnd.Close()
	theirs.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	echo(t, ln)
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	// The device's permit_open reaches the forward server: the listed
	// destination connects, another port of the same host is prohibited.
	req := launcher.HelperRequest{Kind: launcher.KindForward, Login: login, PermitOpen: []string{"127.0.0.1:" + strconv.Itoa(int(port))}}
	if err := launcher.WriteHelperRequest(ours, req); err != nil {
		t.Fatal(err)
	}
	reply, err := launcher.ReadHelperReply(ours, launcher.KindForward, nil)
	if err != nil || !reply.Started {
		t.Fatalf("helper reply %+v, %v", reply, err)
	}
	client, err := launcher.NewForwardClient(agentEnd, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := client.Dial(ctx(t), launcher.FwdTCP, "127.0.0.1", port, "")
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, conn)
	_ = conn.Close()
	var refusal *launcher.ForwardRefusal
	if _, err := client.Dial(ctx(t), launcher.FwdTCP, "127.0.0.1", port+1, ""); !errors.As(err, &refusal) || refusal.Code != launcher.FwdCodeProhibited {
		t.Fatalf("dial outside permit_open: %v, want prohibited", err)
	}

	path := filepath.Join(dir, "r.sock")
	if _, _, err := client.Listen(ctx(t), launcher.FwdUnix, 0, false, path, func(a launcher.Accepted) { _ = a.Conn.Close() }, nil); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if owner := strconv.FormatUint(uint64(fi.Sys().(*syscall.Stat_t).Uid), 10); owner != u.Uid {
		t.Fatalf("socket owner uid %s, want the login's %s", owner, u.Uid)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode %o, want 600", perm)
	}

	_ = client.Close()
	<-client.Done()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exit: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket file after the helper's end: %v", err)
	}
}

// rootLogin returns LOCALPORT_TEST_LOGIN for a test that runs a session as
// root. Without root or the login it skips (fails under testroot's RequireEnv).
func rootLogin(t *testing.T) string {
	t.Helper()
	login := os.Getenv("LOCALPORT_TEST_LOGIN")
	switch {
	case os.Geteuid() != 0:
		testroot.Require(t, "needs root")
	case login == "":
		testroot.Require(t, "set LOCALPORT_TEST_LOGIN to a test account")
	}
	return login
}

// runRootTerminal starts the helper as the launcher does for req (a
// terminal), types script into the shell and returns its output up to the
// exit frame and the exit code.
func runRootTerminal(t *testing.T, req launcher.HelperRequest, script string) (string, int32) {
	t.Helper()
	agentEnd, helperEnd, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer agentEnd.Close()
	ours, theirs, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := &exec.Cmd{Path: exe, Args: []string{"localport", launcher.HelperMode}, Env: []string{}, Dir: "/", Stderr: os.Stderr, ExtraFiles: []*os.File{helperEnd, theirs}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	helperEnd.Close()
	theirs.Close()
	defer cmd.Wait()
	if err := launcher.WriteHelperRequest(ours, req); err != nil {
		t.Fatal(err)
	}
	if reply, err := launcher.ReadHelperReply(ours, req.Kind, nil); err != nil || !reply.Started {
		t.Fatalf("helper reply %+v, %v", reply, err)
	}
	_ = agentEnd.SetDeadline(time.Now().Add(20 * time.Second))
	if err := launcher.WriteFrame(agentEnd, launcher.Frame{Type: launcher.FrameData, Data: []byte(script)}); err != nil {
		t.Fatal(err)
	}
	fr := launcher.NewFrameReader(agentEnd)
	var out strings.Builder
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("channel ended: %v; output %q", err, out.String())
		}
		if f.Type == launcher.FrameExit {
			return out.String(), f.Code
		}
		out.Write(f.Data)
	}
}

// The session's PTY belongs to the login, group tty, mode 0620, and a
// known client origin reaches SSH_CLIENT and SSH_CONNECTION.
func TestRootHelperPTYOwnerAndOrigin(t *testing.T) {
	login := rootLogin(t)
	u, err := user.Lookup(login)
	if err != nil {
		t.Fatal(err)
	}
	req := launcher.HelperRequest{Kind: launcher.KindTerminal, Login: login, Cols: 80, Rows: 24, Term: "xterm", ClientAddr: "203.0.113.9:40022"}
	out, code := runRootTerminal(t, req, "echo TTY=$(ls -lnL $(tty) | awk '{print $1, $3}') END; echo C=$SSH_CLIENT/$SSH_CONNECTION END; exit 0\n")
	if code != 0 {
		t.Fatalf("exit %d; output %q", code, out)
	}
	m := regexp.MustCompile(`TTY=(\S+) (\d+) END`).FindStringSubmatch(out)
	if m == nil || !strings.HasPrefix(m[1], "crw--w----") || m[2] != u.Uid {
		t.Fatalf("output %q: want the PTY crw--w---- owned by uid %s", out, u.Uid)
	}
	if !strings.Contains(out, "C=203.0.113.9 40022 22/203.0.113.9 40022 127.0.0.1 22 END") {
		t.Fatalf("output %q: no client origin", out)
	}
}

// TestRootHelperRunsAPAMSession starts the helper as the launcher does, as
// root, for LOCALPORT_TEST_LOGIN (an account with /bin/sh), through the
// host's /etc/pam.d/localport, and runs a command in the login's shell. CI
// runs it under `make test-root` with the packaged PAM file installed.
func TestRootHelperRunsAPAMSession(t *testing.T) {
	login := rootLogin(t)
	if pamAvailable() {
		if _, err := os.Stat("/etc/pam.d/localport"); err != nil {
			t.Fatalf("the PAM service file: %v", err)
		}
	}
	agentEnd, helperEnd, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer agentEnd.Close()
	ours, theirs, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := &exec.Cmd{Path: exe, Args: []string{"localport", launcher.HelperMode}, Env: []string{}, Dir: "/", Stderr: os.Stderr, ExtraFiles: []*os.File{helperEnd, theirs}}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	helperEnd.Close()
	theirs.Close()
	defer cmd.Wait()

	if err := launcher.WriteHelperRequest(ours, launcher.HelperRequest{Kind: launcher.KindTerminal, Login: login, Cols: 80, Rows: 24, Term: "xterm"}); err != nil {
		t.Fatal(err)
	}
	reply, err := launcher.ReadHelperReply(ours, launcher.KindTerminal, nil)
	if err != nil || !reply.Started {
		t.Fatalf("helper reply %+v, %v", reply, err)
	}

	_ = agentEnd.SetDeadline(time.Now().Add(20 * time.Second))
	fdDir := "/dev/fd"
	if runtime.GOOS == "linux" {
		fdDir = "/proc/self/fd"
	}
	// The listing's own sh holds one descriptor beyond 0-2; the helper's
	// channel (3) and control (4) must not reach the shell.
	if err := launcher.WriteFrame(agentEnd, launcher.Frame{Type: launcher.FrameData, Data: []byte("echo WHO=$(id -un) PATH=$PATH; echo GROUPS=$(id -G) END; sh -c 'cd " + fdDir + " && echo FDS= * END'; exit 3\n")}); err != nil {
		t.Fatal(err)
	}
	fr := launcher.NewFrameReader(agentEnd)
	var out strings.Builder
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("channel ended: %v; output %q", err, out.String())
		}
		if f.Type == launcher.FrameExit {
			if f.Code != 3 {
				t.Fatalf("exit %d, want 3; output %q", f.Code, out.String())
			}
			break
		}
		out.Write(f.Data)
	}
	if !regexp.MustCompile(`WHO=` + regexp.QuoteMeta(login) + ` PATH=/`).MatchString(out.String()) {
		t.Fatalf("output %q: the shell did not run as %s with a PATH", out.String(), login)
	}
	// The shell holds the login's own groups, none of the helper's root groups.
	u, err := user.Lookup(login)
	if err != nil {
		t.Fatal(err)
	}
	want, err := u.GroupIds()
	if err != nil {
		t.Fatal(err)
	}
	g := regexp.MustCompile(`GROUPS=([0-9 ]*) END`).FindStringSubmatch(out.String())
	if g == nil {
		t.Fatalf("output %q: no group list", out.String())
	}
	got := strings.Fields(g[1])
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(slices.Compact(got), slices.Compact(want)) {
		t.Fatalf("the shell's groups are %v, want the login's %v", got, want)
	}
	m := regexp.MustCompile(`FDS= ([0-9 ]*) END`).FindStringSubmatch(out.String())
	if m == nil || len(strings.Fields(m[1])) != 4 {
		t.Fatalf("output %q: the shell holds descriptors beyond 0, 1, 2 and the listing's own", out.String())
	}
	agentEnd.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exit: %v", err)
	}
}

// sessionAccountTest returns the session account for a root test that runs
// sessions as it, when LOCALPORT_TEST_SESSION_ACCOUNT is set (CI creates the
// accounts first: the package's sysusers and postinstall on Linux,
// TestRootSystemLayout on macOS); else it skips.
func sessionAccountTest(t *testing.T) *user.User {
	t.Helper()
	if os.Geteuid() != 0 {
		testroot.Require(t, "needs root")
	}
	if os.Getenv("LOCALPORT_TEST_SESSION_ACCOUNT") == "" {
		t.Skip("set LOCALPORT_TEST_SESSION_ACCOUNT=1 after creating the localport accounts")
	}
	u, err := user.Lookup(launcher.SessionAccount)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A session_account session runs /bin/sh as the session account, with its
// own group and only the groups every account has, although the account's
// shell is nologin. The groups every account has are nobody's supplementary
// groups: none on Linux; on macOS the implicit Open Directory groups
// (everyone, localaccounts) and the groups that nest them.
func TestRootHelperRunsTheSessionAccount(t *testing.T) {
	u := sessionAccountTest(t)
	req := launcher.HelperRequest{Kind: launcher.KindTerminal, Login: launcher.SessionAccount, SessionAccount: true, Cols: 80, Rows: 24, Term: "xterm"}
	out, code := runRootTerminal(t, req, "echo WHO=$(id -u)/$(id -G) END; exit 0\n")
	if code != 0 {
		t.Fatalf("exit %d; output %q", code, out)
	}
	m := regexp.MustCompile(`WHO=(\d+)/([\d ]+) END`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("output %q: no WHO line", out)
	}
	groups := strings.Fields(m[2])
	if m[1] != u.Uid || groups[0] != u.Gid {
		t.Fatalf("output %q, want uid %s and primary group %s", out, u.Uid, u.Gid)
	}
	universal := everyAccountGroups(t)
	for _, g := range groups[1:] {
		if !slices.Contains(universal, g) {
			t.Errorf("output %q: group %s is not one every account has (%q)", out, g, universal)
		}
	}
}

// A session-account terminal and exec session run /bin/sh, never the
// account's own shell, which refuses every login (nologin or false).
func TestRootSessionAccountRunsBinShNotItsShell(t *testing.T) {
	sessionAccountTest(t)
	a, err := lookupAccount(launcher.SessionAccount)
	if err != nil {
		t.Fatal(err)
	}
	if base := filepath.Base(a.Shell); base != "nologin" && base != "false" {
		t.Fatalf("the session account's shell is %s, want nologin or false", a.Shell)
	}
	for _, req := range []launcher.HelperRequest{
		{Kind: launcher.KindTerminal, Login: launcher.SessionAccount, SessionAccount: true, Cols: 80, Rows: 24, Term: "xterm"},
		{Kind: launcher.KindExec, Login: launcher.SessionAccount, SessionAccount: true, Cols: 80, Rows: 24, Term: "xterm", Command: `echo "SH=$0 END"`},
	} {
		out, code := runRootTerminal(t, req, "echo \"SH=$0 END\"; exit 0\n")
		// A login shell's argv[0] is "-" and the shell's base name.
		if code != 0 || !regexp.MustCompile(`SH=-?(/bin/)?sh END`).MatchString(out) {
			t.Fatalf("%s: exit %d, output %q; want /bin/sh to run", req.Kind, code, out)
		}
	}
}

// everyAccountGroups are the supplementary groups NSS gives nobody, which
// every account has.
func everyAccountGroups(t *testing.T) []string {
	t.Helper()
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := nobody.GroupIds()
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(ids, func(g string) bool { return g == nobody.Gid })
}

// No session runs as the agent account, as a login of its own or through
// the session-account branch.
func TestRootHelperRefusesTheAgentAccount(t *testing.T) {
	sessionAccountTest(t)
	for _, req := range []launcher.HelperRequest{
		{Kind: launcher.KindTerminal, Login: launcher.AgentAccount, Cols: 80, Rows: 24, Term: "xterm"},
		{Kind: launcher.KindTerminal, Login: launcher.AgentAccount, SessionAccount: true, Cols: 80, Rows: 24, Term: "xterm"},
	} {
		if code := helperRefusal(t, req); code != launcher.CodeAccountRefused {
			t.Errorf("%+v: refusal %q, want %q", req, code, launcher.CodeAccountRefused)
		}
	}
}

// A login of uid 0 is refused for every session kind unless the device's
// admin_logins names it; once named, the refusal is not this one.
func TestRootHelperRefusesRootWithoutAllowRootLogin(t *testing.T) {
	rootLogin(t)
	root, err := user.LookupId("0")
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []launcher.HelperRequest{
		{Kind: launcher.KindTerminal, Login: root.Username, Cols: 80, Rows: 24, Term: "xterm"},
		{Kind: launcher.KindExec, Login: root.Username, Command: "true"},
		{Kind: launcher.KindSFTP, Login: root.Username, FilesDownload: true},
		{Kind: launcher.KindForward, Login: root.Username},
	} {
		if code := helperRefusal(t, req); code != launcher.CodeRootLoginNotAllowed {
			t.Errorf("%s: refusal %q, want %q", req.Kind, code, launcher.CodeRootLoginNotAllowed)
		}
	}
	allowed := launcher.HelperRequest{Kind: launcher.KindExec, Login: root.Username, Command: "true", AllowRootLogin: true}
	if reply := helperReply(t, allowed); reply.Refused == launcher.CodeRootLoginNotAllowed {
		t.Fatalf("as an admin login: refused %q", reply.Refused)
	}
}

// A session_account request for any other login is refused, although the
// launcher refuses it first.
func TestRootHelperSessionAccountTakesOnlyTheSessionAccount(t *testing.T) {
	sessionAccountTest(t)
	req := launcher.HelperRequest{Kind: launcher.KindTerminal, Login: rootLogin(t), SessionAccount: true, Cols: 80, Rows: 24, Term: "xterm"}
	if code := helperRefusal(t, req); code != launcher.CodeAccountRefused {
		t.Fatalf("refusal %q, want %q", code, launcher.CodeAccountRefused)
	}
}

// A files session on a session_account device starts without a files_root,
// although the session account has no home.
func TestRootHelperSessionAccountFilesStart(t *testing.T) {
	sessionAccountTest(t)
	req := launcher.HelperRequest{Kind: launcher.KindSFTP, Login: launcher.SessionAccount, SessionAccount: true, FilesDownload: true}
	if reply := helperReply(t, req); !reply.Started {
		t.Fatalf("files session refused: %q", reply.Refused)
	}
}

// helperRefusal starts the helper as the launcher does for req and returns
// its refusal code, failing the test when it starts the session.
func helperRefusal(t *testing.T, req launcher.HelperRequest) string {
	t.Helper()
	reply := helperReply(t, req)
	if reply.Started {
		t.Fatalf("helper started a session for %+v", req)
	}
	return reply.Refused
}

// helperReply starts the helper as the launcher does for req and returns
// its reply. On return it closes the session channel, which ends a started
// session, and waits for the helper, killing it after helperExitBound.
func helperReply(t *testing.T, req launcher.HelperRequest) launcher.HelperReply {
	t.Helper()
	agentEnd, helperEnd, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs, err := launcher.SocketPair()
	if err != nil {
		_ = agentEnd.Close()
		_ = helperEnd.Close()
		t.Fatal(err)
	}
	// The session may run this binary as its login (files sessions do).
	dir, err := os.MkdirTemp("/tmp", "lphelper")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := &exec.Cmd{Path: runnableCopy(t, dir), Args: []string{"localport", launcher.HelperMode}, Env: []string{}, Dir: "/", Stderr: os.Stderr, ExtraFiles: []*os.File{helperEnd, theirs}}
	err = cmd.Start()
	helperEnd.Close()
	theirs.Close()
	if err != nil {
		_ = agentEnd.Close()
		_ = ours.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = agentEnd.Close()
		_ = ours.Close()
		kill := time.AfterFunc(helperExitBound, func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		kill.Stop()
	}()
	if err := launcher.WriteHelperRequest(ours, req); err != nil {
		t.Fatal(err)
	}
	reply, err := launcher.ReadHelperReply(ours, req.Kind, nil)
	if err != nil {
		t.Fatalf("helper reply for %+v: %v", req, err)
	}
	return reply
}

// runnableCopy copies this test binary into dir as localport, mode
// 0755, so a login that cannot reach the go-build directory can run it.
func runnableCopy(t *testing.T, dir string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "localport")
	if err := os.WriteFile(path, bin, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// helperExitBound is how long helperReply waits for the helper to exit once
// the session channel is closed.
const helperExitBound = 20 * time.Second
