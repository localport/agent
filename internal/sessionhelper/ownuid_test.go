//go:build cgo && (linux || darwin)

package sessionhelper

import (
	"io"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/localport/agent/internal/launcher"
)

// ownUIDTestCommand is the argv[1] TestMain runs as the CLI's own-uid modes:
// `<binary> __session helper` and `<binary> __session files-server ...`.
const ownUIDTestCommand = "__session"

func runOwnUIDTestMode(args []string) int {
	logf := log.New(os.Stderr, "", 0).Printf
	switch {
	case len(args) == 1 && args[0] == "helper":
		return RunOwnUID([]string{"localport", ownUIDTestCommand}, logf)
	case args[0] == OwnUIDFilesServerMode:
		return FilesServerMain(args[1:], logf)
	}
	return 2
}

// ownUIDSession is an own-uid helper started as the in-process launcher
// starts it, with its reply read.
type ownUIDSession struct {
	reply launcher.HelperReply
	// channel is the agent's end of the session channel.
	channel *os.File
}

// startOwnUID starts this test binary as the own-uid helper for req and
// reads its reply. Cleanup closes the channel, which ends a started session,
// and waits for the helper.
func startOwnUID(t *testing.T, req launcher.HelperRequest) ownUIDSession {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return startOwnUIDFrom(t, exe, req, func() {})
}

// startOwnUIDFrom is startOwnUID for the binary at exe; started runs once the
// helper process is started, before it reads req.
func startOwnUIDFrom(t *testing.T, exe string, req launcher.HelperRequest, started func()) ownUIDSession {
	t.Helper()
	agentEnd, helperEnd, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	cmd := &exec.Cmd{Path: exe, Args: []string{"localport", ownUIDTestCommand, "helper"}, Env: []string{}, Dir: "/", Stderr: os.Stderr, ExtraFiles: []*os.File{helperEnd, theirs}}
	err = cmd.Start()
	helperEnd.Close()
	theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = agentEnd.Close()
		_ = ours.Close()
		kill := time.AfterFunc(helperExitBound, func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		kill.Stop()
	})
	started()
	if err := launcher.WriteHelperRequest(ours, req); err != nil {
		t.Fatal(err)
	}
	reply, err := launcher.ReadHelperReply(ours, req.Kind, nil)
	if err != nil {
		t.Fatalf("helper reply for %+v: %v", req, err)
	}
	_ = agentEnd.SetDeadline(time.Now().Add(20 * time.Second))
	return ownUIDSession{reply: reply, channel: agentEnd}
}

// asRoot is the allow_root_login the own-uid session tests ask for, so they
// also run as root (the Linux container); the uid 0 refusal has its own test.
var asRoot = os.Geteuid() == 0

func currentLogin(t *testing.T) *user.User {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// The own-uid helper refuses a login other than the running user, a session
// account request and every kind but terminal, exec and sftp.
func TestOwnUIDHelperRefuses(t *testing.T) {
	me := currentLogin(t).Username
	for _, tc := range []struct {
		name string
		req  launcher.HelperRequest
		want string
	}{
		{"other login", launcher.HelperRequest{Kind: launcher.KindExec, Login: me + "-other", Command: "true"}, launcher.CodeAccountRefused},
		{"session account", launcher.HelperRequest{Kind: launcher.KindExec, Login: me, Command: "true", SessionAccount: true}, launcher.CodeAccountRefused},
		{"forward", launcher.HelperRequest{Kind: launcher.KindForward, Login: me}, launcher.CodeUnsupportedKind},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startOwnUID(t, tc.req)
			if s.reply.Started || s.reply.Refused != tc.want {
				t.Fatalf("reply %+v; want refused %s", s.reply, tc.want)
			}
		})
	}
}

// An own-uid helper running as root refuses its own login, uid 0, unless the
// device sets allow_root_login.
func TestRootOwnUIDHelperRefusesRootWithoutAllowRootLogin(t *testing.T) {
	rootLogin(t)
	me := currentLogin(t).Username
	s := startOwnUID(t, launcher.HelperRequest{Kind: launcher.KindExec, Login: me, Command: "true"})
	if s.reply.Started || s.reply.Refused != launcher.CodeRootLoginNotAllowed {
		t.Fatalf("reply %+v; want refused %s", s.reply, launcher.CodeRootLoginNotAllowed)
	}
	s = startOwnUID(t, launcher.HelperRequest{Kind: launcher.KindExec, Login: me, Command: "true", AllowRootLogin: true})
	if !s.reply.Started {
		t.Fatalf("with allow_root_login: reply %+v", s.reply)
	}
}

// readUntilExit returns the output up to the exit frame and the exit code.
func readUntilExit(t *testing.T, channel io.Reader) (string, int32) {
	t.Helper()
	fr := launcher.NewFrameReader(channel)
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

// A terminal and an exec session run as the running user, with its name and
// home in the environment.
func TestOwnUIDHelperTerminalAndExec(t *testing.T) {
	u := currentLogin(t)
	const script = `echo "id=$(id -u) user=$USER home=$HOME"; exit 3`
	want := "id=" + u.Uid + " user=" + u.Username + " home=" + u.HomeDir

	term := startOwnUID(t, launcher.HelperRequest{Kind: launcher.KindTerminal, Login: u.Username, Cols: 80, Rows: 24, Term: "dumb", AllowRootLogin: asRoot})
	if !term.reply.Started {
		t.Fatalf("terminal reply %+v", term.reply)
	}
	if err := launcher.WriteFrame(term.channel, launcher.Frame{Type: launcher.FrameData, Data: []byte(script + "\n")}); err != nil {
		t.Fatal(err)
	}
	if out, code := readUntilExit(t, term.channel); !strings.Contains(out, want) || code != 3 {
		t.Fatalf("terminal output %q, code %d; want %q and 3", out, code, want)
	}

	exec := startOwnUID(t, launcher.HelperRequest{Kind: launcher.KindExec, Login: u.Username, Command: script, AllowRootLogin: asRoot})
	if !exec.reply.Started {
		t.Fatalf("exec reply %+v", exec.reply)
	}
	if out, code := readUntilExit(t, exec.channel); strings.TrimSpace(out) != want || code != 3 {
		t.Fatalf("exec output %q, code %d; want %q and 3", out, code, want)
	}
}

// frameConn carries a byte stream in data frames, as the agent relays SFTP.
type frameConn struct {
	ch *os.File
	fr *launcher.FrameReader
	// rest is the unread part of the last data frame.
	rest []byte
}

func (c *frameConn) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		f, err := c.fr.ReadFrame()
		if err != nil {
			return 0, err
		}
		if f.Type == launcher.FrameExit {
			return 0, io.EOF
		}
		if f.Type == launcher.FrameData {
			c.rest = f.Data
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *frameConn) Write(p []byte) (int, error) {
	if err := launcher.WriteFrame(c.ch, launcher.Frame{Type: launcher.FrameData, Data: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *frameConn) Close() error { return c.ch.Close() }

// An sftp session serves the running user's files under the device's root
// through this binary's file server mode.
func TestOwnUIDHelperSFTP(t *testing.T) {
	u := currentLogin(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "in.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := startOwnUID(t, launcher.HelperRequest{Kind: launcher.KindSFTP, Login: u.Username, Root: root, FilesDownload: true, FilesUpload: true, AllowRootLogin: asRoot})
	if !s.reply.Started || !s.reply.Confined {
		t.Fatalf("sftp reply %+v; want started and confined", s.reply)
	}
	conn := &frameConn{ch: s.channel, fr: launcher.NewFrameReader(s.channel)}
	client, err := sftp.NewClientPipe(conn, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	f, err := client.Open("/in.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v; want hello", got, err)
	}
	w, err := client.Create("/out.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("back")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "out.txt")); err != nil || string(b) != "back" {
		t.Fatalf("uploaded %q, %v; want back", b, err)
	}
}
