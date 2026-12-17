//go:build !windows

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

func TestAgentChildCmdPassesNoEnvironment(t *testing.T) {
	t.Setenv("LOCALPORT_HOME", "/tmp/elsewhere")
	cmd := agentChildCmd("/usr/bin/localport", service.Account{UID: 990, GID: 991}, []string{"set-pins"})
	if cmd.Env == nil || len(cmd.Env) != 0 {
		t.Errorf("Env = %q, want an empty, non-nil environment", cmd.Env)
	}
	// In the agent-host image the child gets the host-mode variable and
	// nothing else, so its config load refuses what host mode refuses.
	t.Setenv(hostmode.EnvVar, "1")
	if env := agentChildCmd("/usr/bin/localport", service.Account{UID: 990, GID: 991}, nil).Env; !slices.Equal(env, []string{hostmode.EnvVar + "=1"}) {
		t.Errorf("host mode Env = %q, want only %s=1", env, hostmode.EnvVar)
	}
	if !slices.Equal(cmd.Args, []string{"/usr/bin/localport", agentChildCommand, "set-pins"}) {
		t.Errorf("Args = %q", cmd.Args)
	}
	if cmd.Dir != "/" {
		t.Errorf("Dir = %q, want /", cmd.Dir)
	}
	c := cmd.SysProcAttr.Credential
	if c == nil || c.Uid != 990 || c.Gid != 991 || !slices.Equal(c.Groups, []uint32{991}) {
		t.Errorf("Credential = %+v, want uid 990, gid 991, groups [991]", c)
	}
}

// --verbose reaches the child as a global flag before the child command,
// where App.Run parses it.
func TestAgentChildCmdCarriesVerbose(t *testing.T) {
	t.Cleanup(func() { verbose = false })
	if err := New("test", "", "").Run([]string{"--verbose", "version"}); err != nil || !verbose {
		t.Fatalf("Run(--verbose version) = %v, verbose %v; want parsed", err, verbose)
	}
	cmd := agentChildCmd("/usr/bin/localport", service.Account{UID: 990, GID: 991}, []string{"run"})
	if !slices.Equal(cmd.Args, []string{"/usr/bin/localport", "--verbose", agentChildCommand, "run"}) {
		t.Errorf("Args = %q", cmd.Args)
	}
}

// The hidden command runs only as the agent account, and never as root even
// when the agent account resolves to uid 0.
func TestAgentChildRefusesAnyOtherAccount(t *testing.T) {
	restoreLookup, restoreEUID := lookupAgentAccount, currentEUID
	t.Cleanup(func() { lookupAgentAccount, currentEUID = restoreLookup, restoreEUID; asAgentChild = false })
	as := func(euid, agentUID int) {
		currentEUID = func() int { return euid }
		lookupAgentAccount = func() (service.Account, error) { return service.Account{UID: agentUID}, nil }
	}
	for _, c := range []struct {
		name           string
		euid, agentUID int
	}{
		{"another account", 1001, 990},
		{"root with the agent account at uid 0", 0, 0},
	} {
		as(c.euid, c.agentUID)
		err := runAgentChild(New("test", "", ""), []string{"run"})
		if !errors.Is(err, errcode.New(errcode.AgentChildOnly)) || asAgentChild {
			t.Fatalf("runAgentChild as %s = %v (asAgentChild %v), want a refusal", c.name, err, asAgentChild)
		}
	}
	as(990, 990)
	// No command that reads or writes root's store runs as the agent account.
	for _, cmd := range []string{"up", "status", "identity", "login", "setup", "access", "enrol", "purge", "devices", "status-devices"} {
		if err := runAgentChild(New("test", "", ""), []string{cmd}); !errors.Is(err, errcode.New(errcode.AgentChildOnly)) || !strings.Contains(err.Error(), "unknown command") {
			t.Fatalf("runAgentChild %s = %v, want unknown command", cmd, err)
		}
	}
}

func TestRootRunsAsAgentOnlyOnTheSystemLayout(t *testing.T) {
	restoreRoot, restoreFile := agentChildRoot, systemLocalConfig
	t.Cleanup(func() { agentChildRoot, systemLocalConfig = restoreRoot, restoreFile })
	agentChildRoot = func() bool { return true }
	systemLocalConfig = func() (config.LocalConfigFile, error) {
		return config.LocalConfigFile{Path: "/etc/localport-device/agent.yaml", Base: "/etc/localport-device", System: true}, nil
	}
	for cmd, want := range map[string]bool{"run": true, "status": false, "identity": false, "login": false, "setup": false, "access": false, "up": false, "down": false, "set": false, "service": false, "set-pins": false} {
		if got := rootRunsAsAgent(cmd); got != want {
			t.Errorf("rootRunsAsAgent(%q) = %v, want %v", cmd, got, want)
		}
	}
	agentChildRoot = func() bool { return false }
	if rootRunsAsAgent("run") {
		t.Error("a process that is not root re-executes itself")
	}
}

func TestKeyFingerprint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "d"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	got, err := keyFingerprint(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil || got != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("keyFingerprint = %q, %v", got, err)
	}
	if _, err := keyFingerprint([]byte("not pem")); err == nil {
		t.Fatal("keyFingerprint accepted no certificate")
	}
}

func self() service.Account { return service.Account{UID: os.Getuid(), GID: os.Getgid()} }

// The identity directory is created owned by the system owner (root outside
// tests) with mode 0700. An existing one it owns is narrowed to 0700 unless
// group or others could write it and it holds entries; another owner, a link
// and a non-directory are refused, never adopted.
func TestEnsureIdentityDir(t *testing.T) {
	t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
	untrusted := errcode.New(errcode.UntrustedPath)
	mode := func(path string) fs.FileMode {
		t.Helper()
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	chmod := func(path string, m fs.FileMode) {
		t.Helper()
		if err := os.Chmod(path, m); err != nil {
			t.Fatal(err)
		}
	}

	dir := filepath.Join(t.TempDir(), "identity")
	if err := ensureIdentityDir(dir); err != nil {
		t.Fatalf("new dir: %v", err)
	}
	if m := mode(dir); m != 0o700 {
		t.Fatalf("new dir mode = %v, want 0700", m)
	}

	// A new container volume: owned by root, 0755, empty.
	chmod(dir, 0o755)
	if err := ensureIdentityDir(dir); err != nil {
		t.Fatalf("empty 0755 dir: %v", err)
	}
	if m := mode(dir); m != 0o700 {
		t.Fatalf("empty 0755 dir mode = %v, want 0700", m)
	}

	if err := os.WriteFile(filepath.Join(dir, "meta.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	chmod(dir, 0o755)
	if err := ensureIdentityDir(dir); err != nil {
		t.Fatalf("non-empty 0755 dir: %v", err)
	}
	if m := mode(dir); m != 0o700 {
		t.Fatalf("non-empty 0755 dir mode = %v, want 0700", m)
	}

	chmod(dir, 0o777)
	if err := ensureIdentityDir(dir); !errors.Is(err, untrusted) {
		t.Fatalf("non-empty writable dir = %v, want UntrustedPath", err)
	}
	if m := mode(dir); m != 0o777 {
		t.Fatalf("mode = %v after a refusal, want it unchanged", m)
	}

	empty := filepath.Join(t.TempDir(), "identity")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(empty, 0o777)
	if err := ensureIdentityDir(empty); err != nil {
		t.Fatalf("empty writable dir: %v", err)
	}
	if m := mode(empty); m != 0o700 {
		t.Fatalf("empty writable dir mode = %v, want 0700", m)
	}

	restore := security.OverrideSystemOwner(os.Getuid() + 1)
	err := ensureIdentityDir(empty)
	restore()
	if !errors.Is(err, untrusted) {
		t.Fatalf("foreign owner = %v, want UntrustedPath", err)
	}

	link := filepath.Join(t.TempDir(), "identity")
	if err := os.Symlink(empty, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureIdentityDir(link); !errors.Is(err, untrusted) {
		t.Fatalf("symlink = %v, want UntrustedPath", err)
	}

	file := filepath.Join(t.TempDir(), "identity")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureIdentityDir(file); !errors.Is(err, untrusted) {
		t.Fatalf("regular file = %v, want UntrustedPath", err)
	}
}

// The agent state directory is created owner-only; an existing one with
// group or other access, another owner or a link is refused, never narrowed.
func TestEnsureStateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := ensureStateDir(dir, self()); err != nil {
		t.Fatalf("new dir: %v", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v, want 0700", fi.Mode().Perm())
	}
	if err := ensureStateDir(dir, self()); err != nil {
		t.Fatalf("own dir: %v", err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := ensureStateDir(dir, self()); !errors.Is(err, errcode.New(errcode.UntrustedPath)) {
		t.Fatalf("group-readable dir = %v, want UntrustedPath", err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode = %v after a refusal, want it unchanged", fi.Mode().Perm())
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		other := service.Account{UID: os.Getuid() + 1, GID: os.Getgid()}
		if err := ensureStateDir(dir, other); !errors.Is(err, errcode.New(errcode.UntrustedPath)) {
			t.Fatalf("foreign owner = %v, want UntrustedPath", err)
		}
	}
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureStateDir(link, self()); !errors.Is(err, errcode.New(errcode.UntrustedPath)) {
		t.Fatalf("symlink = %v, want UntrustedPath", err)
	}

	// An existing empty directory of the system owner that group or others
	// may write is refused before any adoption, and left as it was.
	if os.Getuid() != 0 {
		t.Cleanup(security.OverrideSystemOwner(os.Getuid()))
		other := service.Account{UID: os.Getuid() + 1, GID: os.Getgid()}
		open := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(open, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(open, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := ensureStateDir(open, other); !errors.Is(err, errcode.New(errcode.UntrustedPath)) {
			t.Fatalf("root-owned 0777 dir = %v, want UntrustedPath", err)
		}
		if fi, _ := os.Stat(open); fi.Mode().Perm() != 0o777 {
			t.Fatalf("mode = %v after a refusal, want it unchanged", fi.Mode().Perm())
		}
	}
}

// The identity, state and log directories stay while the identity directory
// holds credentials, so they keep their owner's uid; an empty identity
// directory is removed with the emptied state and log directories.
func TestRemoveAgentDirsKeepsCredentials(t *testing.T) {
	prev := systemStateDir
	systemStateDir = func(deviceDir string) string { return filepath.Join(deviceDir, "state") }
	t.Cleanup(func() { systemStateDir = prev })
	newLogDir := func() string {
		logDir := filepath.Join(t.TempDir(), "log")
		if err := os.Mkdir(logDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(logDir, "agent.log"), nil, 0o640); err != nil {
			t.Fatal(err)
		}
		return logDir
	}

	dir := t.TempDir()
	for _, d := range []string{"identity/team/client-a", "state"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	logDir := newLogDir()
	if err := removeAgentDirs(config.LocalConfigFile{Path: filepath.Join(dir, "agent.yaml")}, logDir); err != nil {
		t.Fatalf("removeAgentDirs = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "identity", "team", "client-a")); err != nil {
		t.Fatalf("the credentials went: %v", err)
	}
	if _, err := os.Stat(filepath.Join(logDir, "agent.log")); err != nil {
		t.Fatalf("the log went while credentials remain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); err != nil {
		t.Fatalf("the state directory went while credentials remain: %v", err)
	}

	empty := t.TempDir()
	for _, d := range []string{"identity", "state"} {
		if err := os.Mkdir(filepath.Join(empty, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	logDir = newLogDir()
	if err := removeAgentDirs(config.LocalConfigFile{Path: filepath.Join(empty, "agent.yaml")}, logDir); err != nil {
		t.Fatalf("removeAgentDirs = %v", err)
	}
	if _, err := os.Stat(filepath.Join(empty, "identity")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty identity dir: %v, want it removed", err)
	}
	if _, err := os.Stat(filepath.Join(empty, "state")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("emptied state dir: %v, want it removed", err)
	}
	if _, err := os.Stat(logDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("log dir: %v, want it removed", err)
	}
}

// Purge keeps the accounts and the status group and names the host's
// commands that remove each.
func TestKeptAccountNoticeNamesTheRemoval(t *testing.T) {
	got := keptAccountNotice(service.Removal{Name: "localport", Commands: [][]string{{"/usr/sbin/userdel", "localport"}, {"/usr/sbin/groupdel", "localport"}}})
	if want := "kept localport (it may own files elsewhere); to remove it: sudo /usr/sbin/userdel localport, then sudo /usr/sbin/groupdel localport"; got != want {
		t.Fatalf("notice = %q, want %q", got, want)
	}
	if runtime.GOOS == "darwin" {
		removals := service.AccountRemoval()
		var names []string
		for _, r := range removals {
			names = append(names, r.Name)
		}
		if want := []string{service.AgentAccount, service.SessionAccount, service.StatusGroup}; !slices.Equal(names, want) {
			t.Fatalf("macOS removals name %q, want %q", names, want)
		}
		want := "kept _localport-status (it may own files elsewhere); to remove it: sudo /usr/bin/dscl . -delete /Groups/_localport-status"
		if got := keptAccountNotice(removals[2]); got != want {
			t.Fatalf("macOS notice = %q, want %q", got, want)
		}
	}
	if got := keptAccountNotice(service.Removal{Name: "localport"}); !strings.Contains(got, "package that created it owns it") {
		t.Fatalf("notice without a tool = %q", got)
	}
}

// Purge removes the device credentials, the team directories they leave empty
// and the lock files, so an identity directory of devices only ends empty and
// removeAgentDirs can remove it. Another credential keeps its team directory,
// its store lock and the store generation that counts the purge's write. The
// agent state directory (spool, device state) is emptied and kept.
func TestPurgeStoreLeavesNoEmptyTeamDirectory(t *testing.T) {
	for _, tc := range []struct {
		name string
		dirs []string
		want []string
	}{
		{"devices only", []string{"t1/device-a.gw", identity.LocksDir + "/0f"}, nil},
		{"a client credential", []string{"t1/device-a.gw", "t2/device-b.gw", "t2/client-c"}, []string{".generation", ".store.lock", "t2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "identity")
			for _, d := range tc.dirs {
				if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			home := testHome(t, &identity.Store{Root: root, Base: root})
			for _, d := range []string{"recordings/0b6f", "0f3a"} {
				if err := os.MkdirAll(filepath.Join(home.state.Root, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := purgeStore(home); err != nil {
				t.Fatalf("purgeStore = %v", err)
			}
			if names := dirNames(t, root); !slices.Equal(names, tc.want) {
				t.Fatalf("store left %q, want %q", names, tc.want)
			}
			if names := dirNames(t, home.state.Root); names != nil {
				t.Fatalf("state directory left %q, want it empty", names)
			}
		})
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}
