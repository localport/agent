//go:build linux || darwin

package launcher

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/testroot"
)

// The reader TestRootStatusConnectionReachesTheAgentAccount starts as the
// agent account: statusHelperEnv is "dial" to open the endpoint itself or
// "fd" to read the connection at descriptor 3; statusPathEnv is the socket.
const (
	statusHelperEnv = "LOCALPORT_TEST_STATUS_HELPER"
	statusPathEnv   = "LOCALPORT_TEST_STATUS_PATH"
)

// With the real accounts, a status endpoint of root and the status group,
// mode 0660, refuses the agent account, and the connection root opened and
// handed over carries the document to it: root's status reads the states
// that way (cli runRootStatus).
func TestRootStatusConnectionReachesTheAgentAccount(t *testing.T) {
	if os.Getuid() != 0 {
		testroot.Require(t, "needs root")
	}
	agent, err := user.Lookup(agentaccount.Name)
	if err != nil {
		testroot.Require(t, "needs the agent account "+agentaccount.Name+" (TestRootSystemLayout creates it)")
	}
	statusGID, err := security.StatusGroupID()
	if err != nil {
		testroot.Require(t, "needs the status group "+security.StatusGroup)
	}
	uid, _ := strconv.Atoi(agent.Uid)
	gid, _ := strconv.Atoi(agent.Gid)

	dir, err := os.MkdirTemp("/tmp", "lp-rootstatus-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o755))
	path := filepath.Join(dir, "status.sock")
	ln, err := listenStatusForTest(path, statusGID)
	must(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			reply, _ := encodeStatusReply(nil, []byte("document"))
			_, _ = conn.Write(reply)
			conn.Close()
		}
	}()
	prev := statusSocket
	statusSocket = path
	t.Cleanup(func() { statusSocket = prev })

	// The agent account cannot open the endpoint itself.
	if got := runStatusHelper(t, dir, uid, gid, "dial", path, nil); got != "denied" {
		t.Fatalf("the agent account dialing the endpoint: %q, want denied", got)
	}
	// Root's connection, handed over, carries the document.
	f, err := DialStatus(ctx(t))
	must(t, err)
	if got := runStatusHelper(t, dir, uid, gid, "fd", path, f); got != "document" {
		t.Fatalf("the agent account reading root's connection: %q, want the document", got)
	}
}

// listenStatusForTest listens at path as the launcher's status endpoint:
// root and group gid, mode 0660.
func listenStatusForTest(path string, gid int) (*net.UnixListener, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chown(path, 0, gid); err != nil {
		ln.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// runStatusHelper runs TestRootStatusHelper from a copy of this test binary
// in dir as uid and gid (and no other group), with conn as descriptor 3, and
// returns what it printed.
func runStatusHelper(t *testing.T, dir string, uid, gid int, mode, path string, conn *os.File) string {
	t.Helper()
	bin := filepath.Join(dir, "status-helper.test")
	if _, err := os.Stat(bin); err != nil {
		self, err := os.ReadFile(os.Args[0])
		must(t, err)
		must(t, os.WriteFile(bin, self, 0o755))
	}
	cmd := exec.Command(bin, "-test.run", "^TestRootStatusHelper$", "-test.count", "1")
	cmd.Dir = dir
	cmd.Env = []string{statusHelperEnv + "=" + mode, statusPathEnv + "=" + path, "PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	if conn != nil {
		cmd.ExtraFiles = []*os.File{conn}
		defer conn.Close()
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("status helper (%s): %v\n%s", mode, err, out)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "result="); ok {
			return v
		}
	}
	t.Fatalf("status helper (%s) printed no result:\n%s", mode, out)
	return ""
}

// TestRootStatusHelper runs as the agent account for
// TestRootStatusConnectionReachesTheAgentAccount and skips otherwise.
func TestRootStatusHelper(t *testing.T) {
	mode := os.Getenv(statusHelperEnv)
	if mode == "" {
		t.Skip("started by TestRootStatusConnectionReachesTheAgentAccount")
	}
	statusSocket = os.Getenv(statusPathEnv)
	var reply StatusReply
	var err error
	switch mode {
	case "dial":
		reply, err = ReadStatus(ctx(t))
	case "fd":
		reply, err = ReadStatusFrom(os.NewFile(3, "status connection"))
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	switch {
	case errors.Is(err, ErrStatusDenied):
		fmt.Println("result=denied")
	case err != nil:
		fmt.Printf("result=error %v\n", err)
	default:
		fmt.Printf("result=%s\n", reply.Document)
	}
}
