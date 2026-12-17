//go:build !windows

package config

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/testroot"
)

// lockAttackEnv makes the test binary the attacker of
// TestRootStatusReaderCannotHoldTheRunLock: it locks the directory the
// variable names and holds the lock until stdin closes.
const lockAttackEnv = "LOCALPORT_TEST_LOCK_ATTACK"

func TestMain(m *testing.M) {
	if dir := os.Getenv(lockAttackEnv); dir != "" {
		os.Exit(lockAttack(dir))
	}
	os.Exit(m.Run())
}

// lockAttack is `flock -x <dir> sleep`: it prints "held" and keeps the lock
// until stdin closes, or prints why it could not take it. It first opens the
// parent directory, so a refusal is the config directory's own.
func lockAttack(dir string) int {
	parent, err := os.Open(filepath.Dir(dir))
	if err != nil {
		fmt.Println("unreachable:", err)
		return 0
	}
	_ = parent.Close()
	f, err := os.Open(dir)
	if err != nil {
		fmt.Println("refused:", err)
		return 0
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		fmt.Println("refused:", err)
		return 0
	}
	fmt.Println("held")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// A status-group member in no other group cannot hold the run lock against
// the device service.
func TestRootStatusReaderCannotHoldTheRunLock(t *testing.T) {
	if os.Geteuid() != 0 {
		testroot.Require(t, "needs root")
	}
	if os.Getenv("LOCALPORT_TEST_SESSION_ACCOUNT") == "" {
		t.Skip("set LOCALPORT_TEST_SESSION_ACCOUNT=1 after creating the localport accounts")
	}
	status, err := user.LookupGroup(security.StatusGroup)
	if err != nil {
		t.Fatal(err)
	}
	statusGID, err := strconv.ParseUint(status.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	// /tmp is searchable by every account on Linux and macOS, unlike root's
	// TMPDIR on macOS, so only the config directory's own mode stands
	// between the attacker and the lock.
	base, err := os.MkdirTemp("/tmp", "localport-lock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, security.DeviceDirName)
	file := LocalConfigFile{Path: filepath.Join(dir, "agent.yaml"), Base: dir, System: true}
	if err := EnsureSystemRunLock(file); err != nil {
		t.Fatal(err)
	}
	exe := attackerBinary(t, base)

	cmd := exec.Command(exe)
	cmd.Env = []string{lockAttackEnv + "=" + dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{uint32(statusGID)}}}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("attacker: %v", err)
	}
	if !strings.HasPrefix(line, "refused:") || !strings.Contains(line, "permission denied") {
		t.Errorf("attacker on %s: %q, want a permission refusal", dir, strings.TrimSpace(line))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, release, err := LockRunFile(ctx, file, 2*time.Second)
	if err != nil {
		t.Fatalf("the service cannot take the run lock: %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

// attackerBinary copies the test binary into a 0755 directory under base, so
// an unprivileged account can run it.
func attackerBinary(t *testing.T, base string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(base, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(bin, "attacker")
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(exe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	return exe
}
