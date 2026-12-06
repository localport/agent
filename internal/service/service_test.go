package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/tunnel"
)

// recorder is a runner that records each command. It answers from next,
// one entry per call while any are left, then from fail and out.
type recorder struct {
	calls []string
	next  map[string][]error
	fail  map[string]error
	out   map[string]string
}

func (r *recorder) run(_ context.Context, name string, args ...string) (string, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	r.calls = append(r.calls, call)
	if queued := r.next[call]; len(queued) > 0 {
		r.next[call] = queued[1:]
		return "", queued[0]
	}
	return r.out[call], r.fail[call]
}

const exe = "/usr/local/bin/localport"

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func lines(b []byte) []string { return strings.Split(string(b), "\n") }

// unixInitOnly skips a test of a Unix init system's files or install
// sequence on Windows: they are generated and installed only on that system,
// with its path separator and executable checks.
func unixInitOnly(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix init system files are generated on Unix only")
	}
}

func TestSystemdUnits(t *testing.T) {
	unixInitOnly(t)
	const dir = "/usr/local/lib/systemd/system"
	units, err := systemdUnits(dir, exe, SessionExecutable(exe))
	if err != nil {
		t.Fatal(err)
	}
	// Every unit carries the marker and the directory it is written for.
	for _, name := range systemdUnitNames {
		for _, line := range []string{systemdMarker, unitDirLine(dir)} {
			if !slices.Contains(lines(units[name]), line) {
				t.Errorf("%s lacks the line %q", name, line)
			}
		}
	}
	for name, want := range map[string][]string{
		SystemdUnit: {
			"User=localport",
			"Group=localport",
			"ExecStart=" + exe + " run --service",
			"ExecReload=/bin/kill -HUP $MAINPID",
			"Restart=always",
			"LimitCORE=0",
			"LimitNOFILE=65536",
			"NoNewPrivileges=yes",
			"CapabilityBoundingSet=",
			"ProtectSystem=strict",
			"ReadWritePaths=-/etc/localport-device/run.lock",
			"StateDirectory=localport",
			"StateDirectoryMode=0700",
			"TimeoutStopSec=30",
			"ProtectHome=yes",
			"PrivateTmp=yes",
			"PrivateDevices=yes",
			"PrivateIPC=yes",
			"RemoveIPC=yes",
			"ProtectProc=invisible",
			"ProcSubset=pid",
			"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
			"SystemCallFilter=@system-service",
			"SystemCallFilter=~@privileged @resources",
			"SystemCallArchitectures=native",
			"Wants=network-online.target " + SystemdLauncherSocket,
			"WantedBy=multi-user.target",
		},
		SystemdLauncherSocket: {
			"ListenStream=" + launcher.LinuxSocketPath,
			"FileDescriptorName=session",
			"SocketUser=root",
			"SocketGroup=localport",
			"SocketMode=0660",
			"WantedBy=sockets.target",
		},
		SystemdStatusSocket: {
			"ListenStream=" + launcher.LinuxStatusSocketPath,
			"FileDescriptorName=status",
			"SocketUser=root",
			"SocketGroup=localport-status",
			"SocketMode=0660",
			"Service=" + SystemdLauncherService,
			"WantedBy=sockets.target",
		},
		SystemdLauncherService: {
			"ExecStart=/usr/local/bin/localport-session launcher",
			"KillMode=process",
			"Requires=" + SystemdLauncherSocket + " " + SystemdStatusSocket,
			"Sockets=" + SystemdLauncherSocket + " " + SystemdStatusSocket,
		},
	} {
		got := lines(units[name])
		for _, line := range want {
			if !slices.Contains(got, line) {
				t.Errorf("%s lacks the line %q", name, line)
			}
		}
	}
	// The identity directory is root's; the agent unit never makes it writable.
	for _, line := range lines(units[SystemdUnit]) {
		if strings.HasPrefix(line, "ReadWritePaths=") && strings.Contains(line, "identity") {
			t.Errorf("%s makes the identity directory writable: %q", SystemdUnit, line)
		}
	}
	// Every session inherits the launcher's sandbox, so its unit sets none.
	for _, line := range lines(units[SystemdLauncherService]) {
		for _, banned := range []string{"User=", "ProtectSystem=", "ProtectHome=", "PrivateTmp=", "PrivateDevices=", "NoNewPrivileges=", "CapabilityBoundingSet=", "SystemCallFilter=", "RestrictAddressFamilies="} {
			if strings.HasPrefix(line, banned) {
				t.Errorf("launcher unit sets %q, which confines the sessions it starts", line)
			}
		}
	}
}

var updateGolden = flag.Bool("update", false, "rewrite packaging/systemd from the generator")

// Both socket units have systemd remove their socket file on stop, so an
// uninstall or an upgrade's restart leaves no stale socket in /run/localport.
func TestSystemdSocketsAreRemovedOnStop(t *testing.T) {
	unixInitOnly(t)
	units, err := systemdUnits(systemdVendorDir, PackageExecutable, SessionExecutable(PackageExecutable))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{SystemdLauncherSocket, SystemdStatusSocket} {
		if !bytes.Contains(units[name], []byte("\nRemoveOnStop=yes\n")) {
			t.Errorf("%s has no RemoveOnStop=yes:\n%s", name, units[name])
		}
	}
}

// packaging/systemd holds the generator's output for the package binaries, the
// four units the deb and rpm ship. CI scores the agent unit with systemd-analyze security.
func TestPackagedSystemdUnitsMatchTheGenerator(t *testing.T) {
	unixInitOnly(t)
	units, err := systemdUnits(systemdVendorDir, PackageExecutable, SessionExecutable(PackageExecutable))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("..", "..", "packaging", "systemd")
	for _, name := range systemdUnitNames {
		golden := filepath.Join(dir, name)
		if *updateGolden {
			if err := os.WriteFile(golden, units[name], 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(units[name], want) {
			t.Errorf("generated %s differs from %s; rerun with -update and review the diff", name, golden)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(systemdUnitNames) {
		t.Errorf("%s holds %d files, want the %d units", dir, len(entries), len(systemdUnitNames))
	}
}

// Every service manager waits longer than the agent's longest graceful stop
// before it kills the agent, and the launchd bootout wait outlasts that.
func TestStopBudgetCoversTheAgentStop(t *testing.T) {
	if StopBudget <= tunnel.StopBound {
		t.Fatalf("StopBudget %v does not exceed tunnel.StopBound %v", StopBudget, tunnel.StopBound)
	}
	if bootoutWait <= StopBudget {
		t.Fatalf("bootoutWait %v does not outlast StopBudget %v", bootoutWait, StopBudget)
	}
}

func TestSystemdUnitsRefuseUnsafeExecutable(t *testing.T) {
	for _, bad := range []string{"localport", "/opt/my tools/localport", "/opt/%h/localport", "/opt/$HOME/localport", "/opt/\"x\"/localport", "/opt/x\n/localport"} {
		if _, err := systemdUnits("/usr/local/lib/systemd/system", bad, "/usr/bin/localport-session"); !errors.Is(err, ErrUnsafeExecutable) {
			t.Errorf("systemdUnits(%q) = %v, want ErrUnsafeExecutable", bad, err)
		}
	}
}

// The refusal shows the path and the characters each manager allows.
func TestUnsafeExecutableRefusalsNameThePath(t *testing.T) {
	const bad = "/opt/my tools/localport"
	systemdAt := func(exe, session string) (map[string][]byte, error) {
		return systemdUnits("/usr/local/lib/systemd/system", exe, session)
	}
	for name, generate := range map[string]func(string, string) (map[string][]byte, error){"systemd": systemdAt, "openrc": openrcScripts, "procd": procdScripts} {
		for _, paths := range [][2]string{{bad, "/usr/bin/localport-session"}, {"/usr/bin/localport", bad}} {
			_, err := generate(paths[0], paths[1])
			if text, _ := errcode.Render(err); !errors.Is(err, ErrUnsafeExecutable) || !strings.Contains(text, bad) || !strings.Contains(text, "._+@/-") {
				t.Errorf("%s %q: Render = %q, want the path and the allowed characters", name, paths, text)
			}
		}
	}
}

// testSystemdDirs are empty unit directories in a temporary root.
func testSystemdDirs(t *testing.T) systemdDirs {
	root := t.TempDir()
	return systemdDirs{
		etc:    filepath.Join(root, "etc", "systemd", "system"),
		local:  filepath.Join(root, "usr", "local", "lib", "systemd", "system"),
		vendor: filepath.Join(root, "usr", "lib", "systemd", "system"),
	}
}

// newSystemd is a tarball-mode manager running exe over empty unit directories.
func newSystemd(t *testing.T, r *recorder) systemd {
	return systemd{dirs: testSystemdDirs(t), executable: func() (string, error) { return exe, nil }, systemctl: "systemctl", run: r.run, deviceDir: t.TempDir()}
}

// agentUnit is the agent unit a tarball install writes to dirs.local.
func (s systemd) agentUnit() string { return filepath.Join(s.dirs.local, SystemdUnit) }

func TestSystemdInstallSequence(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{out: map[string]string{systemdStateQuery: systemdIdle, systemdSocketCat: socketText}}
	s := newSystemd(t, r)
	if err := s.Install(context.Background(), exe); err != nil {
		t.Fatal(err)
	}
	want := []string{
		systemdStateQuery,
		"systemctl daemon-reload",
		"systemctl enable --now " + SystemdLauncherSocket + " " + SystemdStatusSocket,
		"systemctl try-restart " + SystemdLauncherService,
		"systemctl enable " + SystemdUnit,
		"systemctl restart " + SystemdUnit,
		systemdSocketCat,
	}
	if !slices.Equal(r.calls, want) {
		t.Fatalf("commands = %q, want %q", r.calls, want)
	}
	// Install records the sockets it started, root:root 0600.
	if got := recordedDigest(t, s); got != digestOf(socketText) {
		t.Fatalf("socket digest record = %q, want %q", got, digestOf(socketText))
	}
	if fi, err := os.Stat(s.socketDigestPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket digest record mode = %v, %v, want 0600", fi, err)
	}
	for _, path := range unitPaths(s.dirs.local) {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %v, %v, want 0644", path, fi, err)
		}
	}
	if fi, err := os.Stat(s.dirs.local); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("created unit directory mode = %v, %v, want 0755", fi, err)
	}
	if installed, err := s.Installed(); err != nil || !installed {
		t.Fatalf("Installed = %v, %v after Install", installed, err)
	}

	// A repeat install overwrites its own files and restarts the agent.
	r.calls = nil
	if err := s.Install(context.Background(), "/usr/bin/localport"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(t, s.agentUnit()), "ExecStart=/usr/bin/localport run") {
		t.Fatal("a repeat install did not rewrite the unit")
	}
	if !slices.Equal(r.calls, want) {
		t.Fatalf("repeat commands = %q, want %q", r.calls, want)
	}

	r.calls = nil
	if err := s.Reload(context.Background()); err != nil || !slices.Equal(r.calls, []string{"systemctl reload " + SystemdUnit}) {
		t.Fatalf("Reload = %v, commands %q", err, r.calls)
	}
}

func TestSystemdCommandFailureIsSurfaced(t *testing.T) {
	failure := &CommandError{Command: "systemctl enable " + SystemdUnit, ExitCode: 1, Err: errors.New("exit status 1")}
	r := &recorder{out: map[string]string{systemdStateQuery: systemdIdle}, fail: map[string]error{"systemctl enable " + SystemdUnit: failure}}
	s := newSystemd(t, r)
	err := s.Install(context.Background(), exe)
	var cmdErr *CommandError
	if !errors.As(err, &cmdErr) || cmdErr.ExitCode != 1 {
		t.Fatalf("Install = %v, want the enable CommandError", err)
	}
	if slices.Contains(r.calls, "systemctl restart "+SystemdUnit) {
		t.Fatal("Install went on after a failed command")
	}
}

// A definition is ours only when the marker is a whole line of it.
func TestOwnedMatchesTheWholeMarkerLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), SystemdUnit)
	for content, mine := range map[string]bool{
		"[Unit]\n" + systemdMarker + "\n":        true,
		"[Unit]\r\n" + systemdMarker + "\r\n":    true,
		"[Unit]\n" + systemdMarker:               true,
		"# " + systemdMarker + "\n":              false,
		"[Unit]\n" + systemdMarker + "-fork\n":   false,
		"[Unit]\nX-Managed-By=localport-other\n": false,
	} {
		writeFile(t, path, content)
		if _, err := owned(path, systemdMarker); mine != (err == nil) || (!mine && !errors.Is(err, ErrForeignUnit)) {
			t.Errorf("owned(%q) = %v, want ours %v", content, err, mine)
		}
	}
}

// A foreign launcher unit stops the install before any unit is written.
func TestSystemdInstallRefusesAForeignLauncherUnitFirst(t *testing.T) {
	r := &recorder{}
	s := newSystemd(t, r)
	foreign := filepath.Join(s.dirs.local, SystemdLauncherService)
	writeFile(t, foreign, "[Service]\nExecStart=/usr/bin/someone-else\n")
	if err := s.Install(context.Background(), exe); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("Install = %v, want ErrForeignUnit", err)
	}
	if _, err := os.Stat(s.agentUnit()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the agent unit was written before the refusal: %v", err)
	}
	if len(r.calls) > 0 {
		t.Fatalf("commands ran: %q", r.calls)
	}
}

// shortSocketPaths names sockets in a short temporary directory: a Unix
// socket path is limited to 104 bytes on macOS, which t.TempDir can exceed.
func shortSocketPaths(t *testing.T, names ...string) []string {
	t.Helper()
	dir, err := os.MkdirTemp("", "lps-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths := make([]string, len(names))
	for i, n := range names {
		paths[i] = filepath.Join(dir, n)
	}
	return paths
}

// leaveSocket binds a Unix socket at path and closes it without unlinking,
// as launchd leaves a job's socket after bootout.
func leaveSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

func newLaunchd(t *testing.T, r *recorder) launchd {
	dir := t.TempDir()
	return launchd{
		plistPath:   filepath.Join(dir, LaunchdLabel+".plist"),
		logDir:      filepath.Join(dir, "log"),
		pamDir:      t.TempDir(),
		sockets:     shortSocketPaths(t, "session.sock", "status.sock"),
		account:     func() (Account, error) { return Account{UID: os.Getuid(), GID: os.Getgid()}, nil },
		statusGroup: func() (int, error) { return 402, nil },
		run:         r.run,
		app:         testApp(t, nil),
	}
}

// The marker guards a file localport did not write: install, check and
// uninstall refuse it, leave it unchanged and run no service command.
func TestForeignDefinitionIsRefused(t *testing.T) {
	// Each definition file of each manager in turn is the foreign one.
	for name, build := range map[string]func(*testing.T, *recorder, int) (Manager, string){
		"systemd": func(t *testing.T, r *recorder, i int) (Manager, string) {
			s := newSystemd(t, r)
			return s, unitPaths(s.dirs.local)[i]
		},
		"launchd": func(t *testing.T, r *recorder, i int) (Manager, string) {
			l := newLaunchd(t, r)
			files := append(l.plists(), pamServicePaths(l.pamDir)...)
			return l, files[i%len(files)]
		},
	} {
		for i := range 4 {
			t.Run(fmt.Sprintf("%s/%d", name, i), func(t *testing.T) {
				r := &recorder{}
				m, path := build(t, r, i)
				const foreign = "[Service]\nExecStart=/usr/bin/someone-else\n"
				writeFile(t, path, foreign)

				if _, err := m.Check(); !errors.Is(err, ErrForeignUnit) {
					t.Errorf("Check = %v, want ErrForeignUnit", err)
				}
				// Installed judges the agent's definition only.
				_, err := m.Installed()
				if agent := filepath.Base(path) == SystemdUnit || filepath.Base(path) == LaunchdLabel+".plist"; agent != errors.Is(err, ErrForeignUnit) {
					t.Errorf("Installed = %v with %s foreign", err, filepath.Base(path))
				}
				if err := m.Install(context.Background(), exe); !errors.Is(err, ErrForeignUnit) {
					t.Errorf("Install = %v, want ErrForeignUnit", err)
				}
				if err := m.Uninstall(context.Background()); !errors.Is(err, ErrForeignUnit) {
					t.Errorf("Uninstall = %v, want ErrForeignUnit", err)
				}
				if got := readFile(t, path); got != foreign {
					t.Errorf("the foreign file changed to %q", got)
				}
				if len(r.calls) > 0 {
					t.Errorf("commands ran against a foreign definition: %q", r.calls)
				}
			})
		}
	}
}

func TestSystemdUninstall(t *testing.T) {
	r := &recorder{out: map[string]string{systemdStateQuery: systemdIdle}}
	s := newSystemd(t, r)
	if err := s.Uninstall(context.Background()); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Uninstall with nothing installed = %v, want ErrNotInstalled", err)
	}
	if len(r.calls) > 0 {
		t.Fatalf("commands ran with nothing installed: %q", r.calls)
	}
	if err := s.Install(context.Background(), exe); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if err := s.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"systemctl disable --now " + SystemdUnit,
		"systemctl disable --now " + SystemdLauncherSocket + " " + SystemdStatusSocket,
		"systemctl stop " + SystemdLauncherService,
		"systemctl daemon-reload",
	}
	if !slices.Equal(r.calls, want) {
		t.Fatalf("commands = %q, want %q", r.calls, want)
	}
	for _, path := range unitPaths(s.dirs.local) {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still there: %v", path, err)
		}
	}
	if _, err := os.Stat(s.socketDigestPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket digest record after Uninstall: %v, want it removed", err)
	}
}

// plistStrings returns a plist's character data, refusing XML that is not well-formed.
func plistStrings(t *testing.T, plist []byte) []string {
	t.Helper()
	var strs []string
	dec := xml.NewDecoder(bytes.NewReader(plist))
	dec.Strict = true
	dec.Entity = xml.HTMLEntity
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return strs
		}
		if err != nil {
			t.Fatalf("plist is not well-formed XML: %v", err)
		}
		if cd, ok := tok.(xml.CharData); ok && strings.TrimSpace(string(cd)) != "" {
			strs = append(strs, strings.TrimSpace(string(cd)))
		}
	}
}

func TestLaunchdPlists(t *testing.T) {
	unixInitOnly(t)
	agent, err := launchdAgentPlist("/opt/a&b/localport")
	if err != nil {
		t.Fatal(err)
	}
	if !hasLine(agent, plistMarker) {
		t.Error("agent plist lacks the marker")
	}
	if !bytes.Contains(agent, []byte("<string>run</string>\n    <string>--service</string>\n    <string>--log-file</string>")) {
		t.Error("agent plist does not run localport run --service --log-file")
	}
	strs := plistStrings(t, agent)
	for _, want := range []string{LaunchdLabel, "/opt/a&b/localport", launchdAgentLog} {
		if !slices.Contains(strs, want) {
			t.Errorf("agent plist lacks %q in %q", want, strs)
		}
	}
	for _, want := range []string{
		"<key>UserName</key>\n  <string>_localport</string>",
		"<key>GroupName</key>\n  <string>_localport</string>",
	} {
		if !bytes.Contains(agent, []byte(want)) {
			t.Errorf("agent plist lacks %q", want)
		}
	}
	if bytes.Contains(agent, []byte("StandardOutPath")) {
		t.Error("agent plist sets StandardOutPath; the agent opens its own log")
	}
	for _, want := range []string{
		"<key>ExitTimeOut</key>\n  <integer>30</integer>",
		"<key>SoftResourceLimits</key>\n  <dict>\n    <key>Core</key>\n    <integer>0</integer>",
		"<key>HardResourceLimits</key>\n  <dict>\n    <key>Core</key>\n    <integer>0</integer>",
	} {
		if !bytes.Contains(agent, []byte(want)) {
			t.Errorf("agent plist lacks %q", want)
		}
	}

	session, err := launchdLauncherPlist("/opt/a&b/localport-session", 401, 402)
	if err != nil {
		t.Fatal(err)
	}
	strs = plistStrings(t, session)
	for _, want := range []string{LaunchdLauncherLabel, "/opt/a&b/localport-session", "launcher", launchdLauncherLog, launchdSocketName, launcher.DarwinSocketPath, launchdStatusSocketName, launcher.DarwinStatusSocketPath, "401", "402", "432"} {
		if !slices.Contains(strs, want) {
			t.Errorf("launcher plist lacks %q in %q", want, strs)
		}
	}
	if bytes.Contains(session, []byte("UserName")) {
		t.Error("launcher plist sets UserName; it runs as root")
	}

	if _, err := launchdAgentPlist("bin/localport"); !errors.Is(err, ErrUnsafeExecutable) {
		t.Errorf("relative executable = %v, want ErrUnsafeExecutable", err)
	}
	if _, err := launchdLauncherPlist("bin/localport-session", 401, 402); !errors.Is(err, ErrUnsafeExecutable) {
		t.Errorf("relative launcher = %v, want ErrUnsafeExecutable", err)
	}
}

func printCmd(label string) string { return launchctlPath + " print " + target(label) }

func notLoaded(labels ...string) map[string]error {
	m := map[string]error{}
	for _, l := range labels {
		m[printCmd(l)] = &CommandError{ExitCode: 113, Err: errors.New("exit status 113")}
	}
	return m
}

func TestLaunchdInstallSequence(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
	l := newLaunchd(t, r)
	launcherPlist := filepath.Join(filepath.Dir(l.plistPath), LaunchdLauncherLabel+".plist")
	exe := testAppExe(t)
	if err := l.Install(context.Background(), exe); err != nil {
		t.Fatal(err)
	}
	want := []string{
		printCmd(LaunchdLauncherLabel),
		launchctlPath + " enable " + target(LaunchdLauncherLabel),
		launchctlPath + " bootstrap system " + launcherPlist,
		printCmd(LaunchdLabel),
		launchctlPath + " enable " + target(LaunchdLabel),
		launchctlPath + " bootstrap system " + l.plistPath,
	}
	if !slices.Equal(r.calls, want) {
		t.Fatalf("first install commands = %q, want %q", r.calls, want)
	}
	fi, err := os.Lstat(l.logDir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o750 {
		t.Fatalf("log dir = %v, %v, want a 0750 directory", fi, err)
	}
	// The PAM services are the setup step's (WritePAMServices), not Install's.
	for _, path := range pamServicePaths(l.pamDir) {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Install wrote %s: %v", path, err)
		}
	}

	// Loaded: booted out first, then bootstrapped once launchd has dropped the
	// label, so the new definition loads.
	r.calls = nil
	r.next = map[string][]error{printCmd(LaunchdLabel): {nil, nil}}
	if err := l.Install(context.Background(), exe); err != nil {
		t.Fatal(err)
	}
	want = slices.Insert(want, 4, launchctlPath+" bootout "+target(LaunchdLabel), printCmd(LaunchdLabel), printCmd(LaunchdLabel))
	if !slices.Equal(r.calls, want) {
		t.Fatalf("repeat install commands = %q, want %q", r.calls, want)
	}

	r.calls, r.fail = nil, nil
	if err := l.Restart(context.Background()); err != nil || !slices.Equal(r.calls, []string{launchctlPath + " kickstart -k " + target(LaunchdLabel)}) {
		t.Fatalf("Restart = %v, commands %q", err, r.calls)
	}
	r.calls = nil
	if err := l.Reload(context.Background()); err != nil || !slices.Equal(r.calls, []string{launchctlPath + " kill HUP " + target(LaunchdLabel)}) {
		t.Fatalf("Reload = %v, commands %q", err, r.calls)
	}
}

// The log directory is taken over only as a directory: a symlink in its
// place stops the install before any daemon is touched.
func TestLaunchdInstallRefusesASymlinkedLogDir(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
	l := newLaunchd(t, r)
	if err := os.Symlink(t.TempDir(), l.logDir); err != nil {
		t.Fatal(err)
	}
	if err := l.Install(context.Background(), exe); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("Install over a symlinked log dir = %v, want a refusal", err)
	}
	if len(r.calls) > 0 {
		t.Fatalf("commands ran: %q", r.calls)
	}
}

func TestLaunchdPrintFailureThatIsNotAnExitIsSurfaced(t *testing.T) {
	unixInitOnly(t)
	timedOut := &CommandError{ExitCode: -1, Err: context.DeadlineExceeded}
	r := &recorder{fail: map[string]error{printCmd(LaunchdLauncherLabel): timedOut}}
	l := newLaunchd(t, r)
	if err := l.Install(context.Background(), testAppExe(t)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Install = %v, want the print timeout", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("Install went on after print failed: %q", r.calls)
	}
}

func TestLaunchdUninstall(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
	l := newLaunchd(t, r)
	if err := l.Uninstall(context.Background()); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Uninstall with nothing installed = %v, want ErrNotInstalled", err)
	}
	if err := l.Install(context.Background(), testAppExe(t)); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	r.next = map[string][]error{printCmd(LaunchdLabel): {nil}, printCmd(LaunchdLauncherLabel): {nil}}
	// The sockets launchd bound for the launcher job, which it leaves on
	// bootout; a file of another kind at a socket path stays.
	leaveSocket(t, l.sockets[0])
	if err := os.WriteFile(l.sockets[1], nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(l.sockets[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the launcher socket %s is still there: %v", l.sockets[0], err)
	}
	if _, err := os.Lstat(l.sockets[1]); err != nil {
		t.Fatalf("a regular file at a socket path was removed: %v", err)
	}
	want := []string{
		printCmd(LaunchdLauncherLabel), launchctlPath + " bootout " + target(LaunchdLauncherLabel), printCmd(LaunchdLauncherLabel),
		printCmd(LaunchdLabel), launchctlPath + " bootout " + target(LaunchdLabel), printCmd(LaunchdLabel),
	}
	if !slices.Equal(r.calls, want) {
		t.Fatalf("commands = %q, want %q", r.calls, want)
	}
	for _, p := range append(l.plists(), pamServicePaths(l.pamDir)...) {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still there: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Dir(l.app.path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the app directory is still there: %v", err)
	}
}

// launchd serves the status path while the launcher's plist is ours, with or
// without the agent's plist; the per-run launcher decides from
// StatusPathOwned whether to bind it.
func TestLaunchdStatusPathOwnedByTheLauncherPlist(t *testing.T) {
	unixInitOnly(t)
	for _, tc := range []struct {
		name   string
		remove string
		want   bool
	}{
		{"launcher plist alone", LaunchdLabel, true},
		{"agent plist alone", LaunchdLauncherLabel, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
			l := newLaunchd(t, r)
			if err := l.Install(context.Background(), testAppExe(t)); err != nil {
				t.Fatal(err)
			}
			for _, j := range l.jobs() {
				if j.label == tc.remove {
					if err := os.Remove(j.plist); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got, err := l.StatusPathOwned(); err != nil || got != tc.want {
				t.Fatalf("StatusPathOwned = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// Whatever a partial removal left (the launcher bundle, the launcher plist)
// is still uninstalled; a second Uninstall finds nothing. A socket at the
// launcher's paths is removed only when the launcher job was there (its plist
// or its loaded job): without it, a foreground run's per-run launcher may
// serve the status path.
func TestLaunchdUninstallRemovesWhatIsLeft(t *testing.T) {
	unixInitOnly(t)
	for _, tc := range []struct {
		name       string
		remove     func(l launchd) error
		loaded     bool
		socketKept bool
	}{
		{"bundle without the plists", func(l launchd) error {
			for _, j := range l.jobs() {
				if err := os.Remove(j.plist); err != nil {
					return err
				}
			}
			return nil
		}, false, true},
		{"launcher job loaded without its plist", func(l launchd) error {
			for _, j := range l.jobs() {
				if err := os.Remove(j.plist); err != nil {
					return err
				}
			}
			return nil
		}, true, false},
		{"launcher plist alone", func(l launchd) error {
			if err := os.Remove(l.plistPath); err != nil {
				return err
			}
			return os.RemoveAll(filepath.Dir(l.app.path))
		}, false, false},
		{"PAM services alone", func(l launchd) error {
			for _, j := range l.jobs() {
				if err := os.Remove(j.plist); err != nil {
					return err
				}
			}
			return os.RemoveAll(filepath.Dir(l.app.path))
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
			l := newLaunchd(t, r)
			// As the setup step before Install.
			if err := WritePAMServices(l.pamDir); err != nil {
				t.Fatal(err)
			}
			if err := l.Install(context.Background(), testAppExe(t)); err != nil {
				t.Fatal(err)
			}
			if err := tc.remove(l); err != nil {
				t.Fatal(err)
			}
			leaveSocket(t, l.sockets[1])
			if tc.loaded {
				r.next = map[string][]error{printCmd(LaunchdLauncherLabel): {nil}}
			}
			if err := l.Uninstall(context.Background()); err != nil {
				t.Fatalf("Uninstall = %v", err)
			}
			if _, err := os.Lstat(l.sockets[1]); (err == nil) != tc.socketKept {
				t.Fatalf("status socket after Uninstall: %v; want kept %v", err, tc.socketKept)
			}
			for _, p := range append(l.plists(), pamServicePaths(l.pamDir)...) {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s still there: %v", p, err)
				}
			}
			if _, err := os.Stat(filepath.Dir(l.app.path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the app directory is still there: %v", err)
			}
			if err := l.Uninstall(context.Background()); !errors.Is(err, ErrNotInstalled) {
				t.Fatalf("second Uninstall = %v, want ErrNotInstalled", err)
			}
		})
	}
}

// An Uninstall that fails after booting out the launcher leaves its plist,
// so the retry removes the sockets launchd left.
func TestLaunchdRetriedUninstallRemovesTheSockets(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{fail: notLoaded(LaunchdLabel, LaunchdLauncherLabel)}
	l := newLaunchd(t, r)
	if err := l.Install(context.Background(), testAppExe(t)); err != nil {
		t.Fatal(err)
	}
	leaveSocket(t, l.sockets[1])
	failure := errors.New("bootout failed")
	r.next = map[string][]error{
		printCmd(LaunchdLauncherLabel):                     {nil},
		printCmd(LaunchdLabel):                             {nil},
		launchctlPath + " bootout " + target(LaunchdLabel): {failure},
	}
	if err := l.Uninstall(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("first Uninstall = %v, want the bootout failure", err)
	}
	if err := l.Uninstall(context.Background()); err != nil {
		t.Fatalf("retried Uninstall = %v", err)
	}
	if _, err := os.Lstat(l.sockets[1]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status socket after the retried Uninstall: %v, want removed", err)
	}
}

func TestExecRunReturnsTypedErrors(t *testing.T) {
	_, err := execRun(context.Background(), "localport-no-such-command")
	var cmdErr *CommandError
	if !errors.As(err, &cmdErr) || cmdErr.ExitCode != -1 {
		t.Fatalf("missing command = %v, want a CommandError with ExitCode -1", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	_, err = execRun(context.Background(), "false")
	if !errors.As(err, &cmdErr) || cmdErr.ExitCode != 1 {
		t.Fatalf("false = %v, want a CommandError with ExitCode 1", err)
	}
}

// Check refuses a fragment other than ours, a mask included, and
// accepts and returns drop-ins: a type-level service.d/ file and a
// systemctl edit override in the unit's own .d/ directory.
func TestSystemdCheckRefusesAForeignFragmentAndListsDropIns(t *testing.T) {
	installed := newSystemd(t, &recorder{})
	writeMarkedUnits(t, installed.dirs.local, exe)
	unitPath := installed.agentUnit()
	show := "systemctl show -p LoadState,FragmentPath,DropInPaths " + SystemdUnit
	typeLevel := "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
	own := "/etc/systemd/system/" + SystemdUnit + ".d/override.conf"
	// systemctl show of a masked unit, as systemd 257 prints it: LoadState
	// marks the mask and FragmentPath is the /etc link to /dev/null.
	masked := func(name string) string {
		return "LoadState=masked\nFragmentPath=" + filepath.Join(installed.dirs.etc, name) + "\n"
	}
	for _, c := range []struct {
		name, out       string
		foreign, masked bool
		dropIns         []string
	}{
		{name: "unknown unit", out: "FragmentPath=\nDropInPaths=\n"},
		{name: "our unit", out: "FragmentPath=" + unitPath + "\nDropInPaths=\n"},
		{name: "another fragment", out: "FragmentPath=/lib/systemd/system/" + SystemdUnit + "\nDropInPaths=\n", foreign: true},
		{name: "masked", out: masked(SystemdUnit) + "DropInPaths=" + own + "\n", foreign: true, masked: true, dropIns: []string{own}},
		{name: "a type-level drop-in", out: "FragmentPath=" + unitPath + "\nDropInPaths=" + typeLevel + "\n", dropIns: []string{typeLevel}},
		{name: "an own-directory drop-in", out: "FragmentPath=\nDropInPaths=" + typeLevel + " " + own + "\n", dropIns: []string{typeLevel, own}},
	} {
		r := &recorder{out: map[string]string{show: c.out}}
		s := installed
		s.run = r.run
		dropIns, err := s.Check()
		if c.foreign != errors.Is(err, ErrForeignUnit) || (!c.foreign && err != nil) || c.masked != errors.Is(err, ErrMaskedUnit) {
			t.Errorf("%s: Check = %v, want foreign %v, masked %v", c.name, err, c.foreign, c.masked)
		}
		if !slices.Equal(dropIns, c.dropIns) {
			t.Errorf("%s: drop-ins = %q, want %q", c.name, dropIns, c.dropIns)
		}
	}
	// The launcher units are checked the same way.
	r := &recorder{out: map[string]string{"systemctl show -p LoadState,FragmentPath,DropInPaths " + SystemdLauncherSocket: masked(SystemdLauncherSocket)}}
	installed.run = r.run
	if _, err := installed.Check(); !errors.Is(err, ErrForeignUnit) || !errors.Is(err, ErrMaskedUnit) {
		t.Errorf("masked launcher socket: Check = %v, want ErrForeignUnit caused by ErrMaskedUnit", err)
	}
	// A foreign fragment is refused as foreign, not as masked, even after a masked unit.
	r = &recorder{out: map[string]string{
		"systemctl show -p LoadState,FragmentPath,DropInPaths " + SystemdUnit:           masked(SystemdUnit),
		"systemctl show -p LoadState,FragmentPath,DropInPaths " + SystemdLauncherSocket: "FragmentPath=/lib/systemd/system/" + SystemdLauncherSocket + "\n",
	}}
	installed.run = r.run
	if _, err := installed.Check(); !errors.Is(err, ErrForeignUnit) || errors.Is(err, ErrMaskedUnit) {
		t.Errorf("masked agent and foreign socket: Check = %v, want ErrForeignUnit without ErrMaskedUnit", err)
	}
}

func TestLaunchdCheckRefusesALoadedLabelWithoutOurPlist(t *testing.T) {
	r := &recorder{}
	l := newLaunchd(t, r)
	if _, err := l.Check(); !errors.Is(err, ErrForeignUnit) {
		t.Fatalf("Check with the label loaded and no plist = %v, want ErrForeignUnit", err)
	}
	r.fail = notLoaded(LaunchdLabel, LaunchdLauncherLabel)
	if _, err := l.Check(); err != nil {
		t.Fatalf("Check with nothing loaded = %v", err)
	}
}

func TestLaunchdBootoutWaitIsBounded(t *testing.T) {
	r := &recorder{}
	l := newLaunchd(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := l.bootoutIfLoaded(ctx, LaunchdLabel); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bootout that never finishes = %v, want a deadline error", err)
	}
}

// MainPID reports the main process only while the manager calls the service
// running; every transient or stopped state reports 0.
func TestSystemdMainPID(t *testing.T) {
	show := "/bin/systemctl show -p MainPID,ActiveState " + SystemdUnit
	for _, c := range []struct {
		out  string
		want int
	}{
		{"MainPID=4242\nActiveState=active\n", 4242},
		{"MainPID=4242\nActiveState=activating\n", 0},
		{"MainPID=4242\nActiveState=deactivating\n", 0},
		{"MainPID=0\nActiveState=inactive\n", 0},
	} {
		r := &recorder{out: map[string]string{show: c.out}}
		s := systemd{systemctl: "/bin/systemctl", run: r.run}
		if pid, err := s.MainPID(context.Background()); err != nil || pid != c.want {
			t.Fatalf("MainPID for %q = %d, %v, want %d", c.out, pid, err, c.want)
		}
	}
}

func TestLaunchdMainPID(t *testing.T) {
	p := printCmd(LaunchdLabel)
	for _, c := range []struct {
		out  string
		err  error
		want int
	}{
		{out: "system/io.localport.device = {\n\tactive count = 1\n\tstate = running\n\tpid = 4242\n\tendpoints = {\n\t\tpid = 1\n\t}\n}\n", want: 4242},
		{out: "system/io.localport.device = {\n\tstate = spawn scheduled\n}\n", want: 0},
		{err: &CommandError{ExitCode: 113, Err: errors.New("exit status 113")}, want: 0},
	} {
		r := &recorder{out: map[string]string{p: c.out}, fail: map[string]error{p: c.err}}
		if pid, err := newLaunchd(t, r).MainPID(context.Background()); err != nil || pid != c.want {
			t.Fatalf("MainPID for %q = %d, %v, want %d", c.out, pid, err, c.want)
		}
	}
}

// Only launchctl print's not-found exit (113) means an unloaded label; any
// other failure is an error, for MainPID and for loaded.
func TestLaunchdPrintFailuresOtherThanNotFoundAreErrors(t *testing.T) {
	p := printCmd(LaunchdLabel)
	failed := &CommandError{ExitCode: 5, Err: errors.New("exit status 5")}
	r := &recorder{fail: map[string]error{p: failed}}
	if _, err := newLaunchd(t, r).MainPID(context.Background()); !errors.Is(err, failed) {
		t.Fatalf("MainPID on exit 5 = %v, want the failure", err)
	}
	if _, err := newLaunchd(t, r).loaded(context.Background(), LaunchdLabel); !errors.Is(err, failed) {
		t.Fatalf("loaded on exit 5 = %v, want the failure", err)
	}
	r = &recorder{fail: map[string]error{p: &CommandError{ExitCode: 113, Err: errors.New("exit status 113")}}}
	if ok, err := newLaunchd(t, r).loaded(context.Background(), LaunchdLabel); err != nil || ok {
		t.Fatalf("loaded on exit 113 = %v, %v; want not loaded", ok, err)
	}
}

// Removing only a leftover launcher service is an uninstall, not "no device
// service is installed" (the Windows uninstall walks both services).
func TestRemoveEachReportsNotInstalledOnlyWhenNothingWasFound(t *testing.T) {
	names := []string{"device", "launcher"}
	failure := errors.New("delete failed")
	for _, tc := range []struct {
		name  string
		found map[string]bool
		fail  string
		want  error
	}{
		{"both", map[string]bool{"device": true, "launcher": true}, "", nil},
		{"only the launcher left", map[string]bool{"launcher": true}, "", nil},
		{"only the device", map[string]bool{"device": true}, "", nil},
		{"neither", nil, "", ErrNotInstalled},
		{"a failure stops the walk", map[string]bool{"device": true, "launcher": true}, "device", failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var visited []string
			err := removeEach(names, func(name string) (bool, error) {
				visited = append(visited, name)
				if name == tc.fail {
					return false, failure
				}
				return tc.found[name], nil
			})
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("removeEach = %v, want %v", err, tc.want)
			}
			if tc.fail != "" && !slices.Equal(visited, []string{tc.fail}) {
				t.Fatalf("visited %v after a failure on %q", visited, tc.fail)
			}
		})
	}
}
