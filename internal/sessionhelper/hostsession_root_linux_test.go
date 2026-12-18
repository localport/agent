//go:build cgo && linux

package sessionhelper

import (
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/testroot"
)

// TestRootHostModeSession runs a terminal and a files session as the
// agent-host image does: PID 1's mount namespace is the host, a private mount
// namespace with the helper builds on a tmpfs is the container. The helper
// enters PID 1's namespaces in its constructor and runs the build passed on
// descriptor 5, whose path the host cannot see, through the host's loader;
// TestMain fails a helper that reaches Go code without that exec. The files
// server then re-executes the build as the login. The moved-loader layout
// gives the build a PT_INTERP in a directory the host lacks.
func TestRootHostModeSession(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	interp := interpreterOf(t, exe)
	for _, layout := range []struct {
		name  string
		build string
	}{
		{name: "standard", build: exe},
		{name: "moved loader", build: withInterpreter(t, exe, "/x/"+path.Base(interp))},
	} {
		t.Run(layout.name, func(t *testing.T) { testRootHostModeSession(t, layout.build) })
	}
}

// interpreterOf returns exe's PT_INTERP and skips the test when exe is static.
func interpreterOf(t *testing.T, exe string) string {
	t.Helper()
	f, err := elf.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	interp, err := interpreter(f)
	if err != nil {
		t.Skipf("the test binary is not dynamically linked: %v", err)
	}
	return interp
}

func testRootHostModeSession(t *testing.T, build string) {
	login := rootLogin(t)
	if !hasCapSysAdmin(t) {
		testroot.Require(t, "needs CAP_SYS_ADMIN (a host or a privileged container)")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		testroot.Require(t, "needs util-linux unshare")
	}
	if hostPAM, err := hostmode.HostHasPAM(hostmode.HostRoot); err != nil {
		t.Fatal(err)
	} else if !hostPAM {
		testroot.Require(t, "needs a PAM configuration on PID 1's root")
	}
	// The service the launcher would pass, from the host's chain.
	service, err := hostmode.PAMService()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("host PAM service %s", service)
	// The agent uid the launcher would state: the container's agent account.
	agentAccount, err := user.Lookup(launcher.AgentAccount)
	if err != nil {
		t.Fatal(err)
	}
	agentUID := agentAccount.Uid
	u, err := user.Lookup(login)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Paths in PID 1's view, written through /proc/1/root so the test holds
	// when its own mount namespace differs from PID 1's.
	dir, err := os.MkdirTemp("/proc/1/root/tmp", "lphost")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	hostDir := strings.TrimPrefix(dir, "/proc/1/root")
	container := filepath.Join(hostDir, "container")
	files := filepath.Join(hostDir, "files")
	for _, d := range []string{container, files} {
		mustMkdir(t, filepath.Join("/proc/1/root", d))
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join("/proc/1/root", files), uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("/proc/1/root", files, "in.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// startAs starts a host-mode helper whose launcher states agentUID.
	var startAs func(t *testing.T, req launcher.HelperRequest, agentUID string, wantStarted bool) (*os.File, launcher.HelperReply)
	start := func(t *testing.T, req launcher.HelperRequest) (*os.File, launcher.HelperReply) {
		t.Helper()
		return startAs(t, req, agentUID, true)
	}
	startAs = func(t *testing.T, req launcher.HelperRequest, agentUID string, wantStarted bool) (channel *os.File, reply launcher.HelperReply) {
		t.Helper()
		agentEnd, helperEnd, err := launcher.SocketPair()
		if err != nil {
			t.Fatal(err)
		}
		ours, theirs, err := launcher.SocketPair()
		if err != nil {
			t.Fatal(err)
		}
		// The container: a tmpfs over the container directory, holding the
		// stub and the host build, the build open on descriptor 5.
		script := `mount -t tmpfs -o mode=0755 lpcontainer "$1" && cp "$2" "$1/stub" && cp "$3" "$1/build" && exec 5<"$1/build" && exec env -i ` + hostmode.HelperEnvVar + `=1 ` + hostmode.HostBuildsEnvVar + `=1 ` + hostmode.AgentUIDEnvVar + `=` + agentUID + ` ` + hostmode.PAMServiceEnvVar + `=` + service + ` "$1/stub" ` + launcher.HelperMode
		cmd := exec.Command("unshare", "--mount", "--propagation", "private", "sh", "-c", script, "sh", container, exe, build)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		cmd.Dir = "/"
		cmd.Stderr = os.Stderr
		cmd.ExtraFiles = []*os.File{helperEnd, theirs}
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
			if err := cmd.Wait(); err != nil && wantStarted {
				t.Errorf("helper exit: %v", err)
			}
			kill.Stop()
		})
		if err := launcher.WriteHelperRequest(ours, req); err != nil {
			t.Fatal(err)
		}
		reply, err = launcher.ReadHelperReply(ours, req.Kind, nil)
		if !wantStarted {
			if err == nil && reply.Started {
				t.Fatalf("helper reply %+v, want a refusal", reply)
			}
			t.Logf("refused: %+v, %v", reply, err)
			return nil, reply
		}
		if err != nil || !reply.Started {
			t.Fatalf("helper reply %+v, %v", reply, err)
		}
		_ = agentEnd.SetDeadline(time.Now().Add(20 * time.Second))
		return agentEnd, reply
	}

	// The host build compares logins with the uid the launcher states, not
	// with a name lookup in the host's view: stating the login's own uid
	// refuses it, which a by-name lookup of the agent account would not.
	t.Run("stated agent uid", func(t *testing.T) {
		startAs(t, launcher.HelperRequest{Kind: launcher.KindTerminal, Login: login, Cols: 80, Rows: 24, Term: "xterm"}, u.Uid, false)
	})

	// Without allow_root_login the host's root account is refused.
	t.Run("root without allow_root_login", func(t *testing.T) {
		_, reply := startAs(t, launcher.HelperRequest{Kind: launcher.KindTerminal, Login: "root", Cols: 80, Rows: 24, Term: "xterm"}, agentUID, false)
		if reply.Refused != launcher.CodeRootLoginNotAllowed {
			t.Fatalf("refusal %q, want %q", reply.Refused, launcher.CodeRootLoginNotAllowed)
		}
	})

	t.Run("terminal", func(t *testing.T) {
		channel, _ := start(t, launcher.HelperRequest{Kind: launcher.KindTerminal, Login: login, Cols: 80, Rows: 24, Term: "xterm"})
		script := `echo WHO=$(id -un) END; if test -e ` + container + `/build; then echo VIEW=container; else echo VIEW=host; fi; exit 3` + "\n"
		if err := launcher.WriteFrame(channel, launcher.Frame{Type: launcher.FrameData, Data: []byte(script)}); err != nil {
			t.Fatal(err)
		}
		fr := launcher.NewFrameReader(channel)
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
		if !strings.Contains(out.String(), "WHO="+login+" END") || !strings.Contains(out.String(), "VIEW=host") {
			t.Fatalf("output %q: want the shell as %s in PID 1's mount namespace", out.String(), login)
		}
	})

	t.Run("files", func(t *testing.T) {
		channel, reply := start(t, launcher.HelperRequest{Kind: launcher.KindSFTP, Login: login, Root: files, FilesDownload: true, FilesUpload: true})
		if !reply.Confined {
			t.Fatalf("files reply %+v, want confined", reply)
		}
		conn := &frameConn{ch: channel, fr: launcher.NewFrameReader(channel)}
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
		if b, err := os.ReadFile(filepath.Join("/proc/1/root", files, "out.txt")); err != nil || string(b) != "back" {
			t.Fatalf("uploaded %q, %v; want back", b, err)
		}
	})
}
