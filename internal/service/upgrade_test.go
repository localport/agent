package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// systemdShow is the output of Upgrade's state query for the given
// ActiveState of the agent, the two sockets and the launcher service, each
// loaded from its unit file unless named in masked.
func systemdShow(agent, launcherSocket, statusSocket, launcher string, masked ...string) string {
	var b strings.Builder
	for i, u := range [][2]string{{SystemdUnit, agent}, {SystemdLauncherSocket, launcherSocket}, {SystemdStatusSocket, statusSocket}, {SystemdLauncherService, launcher}} {
		if i > 0 {
			b.WriteString("\n")
		}
		load := "loaded"
		if slices.Contains(masked, u[0]) {
			load = "masked"
		}
		fmt.Fprintf(&b, "Id=%s\nActiveState=%s\nLoadState=%s\n", u[0], u[1], load)
	}
	return b.String()
}

// systemdIdle is the state query's answer when no unit runs.
var systemdIdle = systemdShow("inactive", "inactive", "inactive", "inactive")

// systemdStateQuery is Upgrade's state query command.
var systemdStateQuery = "systemctl show -p Id,ActiveState,LoadState " + strings.Join([]string{SystemdUnit, SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService}, " ")

// systemdSocketCat is the socket definitions query; socketText its answer
// in these tests.
var systemdSocketCat = "systemctl cat " + SystemdLauncherSocket + " " + SystemdStatusSocket

const socketText = "# /usr/lib/systemd/system/localport-session.socket\n[Socket]\nListenStream=/run/localport/session.sock\n"

// digestOf is the record socketDigest makes of the definitions text.
func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// recordedDigest is s's record, "" when there is none.
func recordedDigest(t *testing.T, s systemd) string {
	t.Helper()
	b, err := os.ReadFile(s.socketDigestPath())
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Upgrade rewrites the units and restarts only what ran before: the agent
// stops first and starts last, the launcher starts at most once. With the
// sockets' definitions as recorded only the launcher service restarts; changed
// or unrecorded, the running sockets stop and one start brings them back with
// the launcher. A masked unit is never started or restarted, even if masked
// while running, and a masked launcher unit leaves nothing recorded.
func TestSystemdUpgradeRestartsOnlyWhatRan(t *testing.T) {
	unixInitOnly(t)
	show := systemdStateQuery
	stopAgent, startAgent := "systemctl stop "+SystemdUnit, "systemctl start "+SystemdUnit
	call := func(verb string, units ...string) string { return "systemctl " + verb + " " + strings.Join(units, " ") }
	sockets := []string{SystemdLauncherSocket, SystemdStatusSocket}
	stopSockets, startAll := call("stop", sockets...), call("start", SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService)
	restartService := call("restart", SystemdLauncherService)
	for _, c := range []struct {
		name  string
		state string
		// changed is the commands with the definitions changed or not
		// recorded, same with them as recorded; nil masked records nothing.
		changed, same []string
		masked        bool
	}{
		{"running", systemdShow("active", "active", "active", "active"),
			[]string{stopAgent, systemdSocketCat, stopSockets, startAll, startAgent},
			[]string{stopAgent, systemdSocketCat, restartService, startAgent}, false},
		{"restarting after a crash", systemdShow("activating", "active", "active", "active"),
			[]string{stopAgent, systemdSocketCat, stopSockets, startAll, startAgent},
			[]string{stopAgent, systemdSocketCat, restartService, startAgent}, false},
		{"agent stopped", systemdShow("inactive", "active", "active", "active"),
			[]string{systemdSocketCat, stopSockets, startAll},
			[]string{systemdSocketCat, restartService}, false},
		{"socket-activated launcher not started", systemdShow("active", "active", "active", "inactive"),
			[]string{stopAgent, systemdSocketCat, stopSockets, call("start", sockets...), startAgent},
			[]string{stopAgent, systemdSocketCat, startAgent}, false},
		{"only the launcher socket", systemdShow("inactive", "active", "inactive", "inactive"),
			[]string{systemdSocketCat, call("stop", SystemdLauncherSocket), call("start", SystemdLauncherSocket)},
			[]string{systemdSocketCat}, false},
		{"launcher running without its sockets", systemdShow("inactive", "inactive", "inactive", "active"),
			[]string{systemdSocketCat, restartService},
			[]string{systemdSocketCat, restartService}, false},
		{"disabled", systemdShow("inactive", "inactive", "inactive", "inactive"),
			[]string{systemdSocketCat}, []string{systemdSocketCat}, false},
		{"agent stopping", systemdShow("deactivating", "active", "active", "active"),
			[]string{systemdSocketCat, stopSockets, startAll},
			[]string{systemdSocketCat, restartService}, false},
		// The launcher Requires both sockets: with one masked, no launcher unit
		// restarts, so a running launcher is not stopped for a start that fails.
		{"masked launcher socket", systemdShow("active", "inactive", "active", "inactive", SystemdLauncherSocket),
			[]string{stopAgent, startAgent}, []string{stopAgent, startAgent}, true},
		{"launcher socket masked while the launcher runs", systemdShow("active", "active", "active", "active", SystemdLauncherSocket),
			[]string{stopAgent, startAgent}, []string{stopAgent, startAgent}, true},
		{"masked status socket", systemdShow("inactive", "active", "inactive", "active", SystemdStatusSocket), nil, nil, true},
		{"masked agent", systemdShow("active", "active", "active", "active", SystemdUnit),
			[]string{systemdSocketCat, stopSockets, startAll},
			[]string{systemdSocketCat, restartService}, false},
	} {
		for _, record := range []struct {
			name, digest string
			same         bool
		}{{"unrecorded", "", false}, {"changed", digestOf("an older definition"), false}, {"unchanged", digestOf(socketText), true}} {
			want := c.changed
			if record.same {
				want = c.same
			}
			check := func(t *testing.T, s systemd, r *recorder) {
				t.Helper()
				if record.digest != "" {
					if err := s.recordSocketDigest(record.digest); err != nil {
						t.Fatal(err)
					}
				}
				exe := "/usr/bin/localport"
				if s.pkg {
					exe = PackageExecutable
				}
				if err := upgradeRunning(s, exe); err != nil {
					t.Fatal(err)
				}
				if want := append([]string{show, show, "systemctl daemon-reload"}, want...); !slices.Equal(r.calls, want) {
					t.Fatalf("commands = %q, want %q", r.calls, want)
				}
				wantRecord := digestOf(socketText)
				if c.masked {
					wantRecord = record.digest
				}
				if got := recordedDigest(t, s); got != wantRecord {
					t.Fatalf("record after the upgrade = %q, want %q", got, wantRecord)
				}
			}
			// Tarball mode rewrites its units; package mode runs the same
			// commands and leaves the package's units as they are.
			t.Run("tarball/"+c.name+"/"+record.name, func(t *testing.T) {
				r := &recorder{out: map[string]string{show: c.state, systemdSocketCat: socketText}}
				s := newSystemd(t, r)
				check(t, s, r)
				if !strings.Contains(readFile(t, s.agentUnit()), "ExecStart=/usr/bin/localport run") {
					t.Fatal("the agent unit was not rewritten for the new binary")
				}
			})
			t.Run("package/"+c.name+"/"+record.name, func(t *testing.T) {
				r := &recorder{out: map[string]string{show: c.state, systemdSocketCat: socketText}}
				s := newPackageSystemd(t, r)
				before := readFile(t, filepath.Join(s.dirs.vendor, SystemdUnit))
				check(t, s, r)
				if readFile(t, filepath.Join(s.dirs.vendor, SystemdUnit)) != before {
					t.Fatal("package-mode upgrade changed the package's agent unit")
				}
			})
		}
	}
}

// A failed launcher restart records nothing, so the next upgrade restarts
// the sockets again.
func TestSystemdUpgradeRecordsNothingAfterAFailedRestart(t *testing.T) {
	unixInitOnly(t)
	stopSockets := "systemctl stop " + SystemdLauncherSocket + " " + SystemdStatusSocket
	r := &recorder{
		out:  map[string]string{systemdStateQuery: systemdShow("active", "active", "active", "active"), systemdSocketCat: socketText},
		fail: map[string]error{stopSockets: statusExit(1)},
	}
	s := newSystemd(t, r)
	if err := upgradeRunning(s, exe); !errors.Is(err, r.fail[stopSockets]) {
		t.Fatalf("Upgrade = %v, want the socket stop failure", err)
	}
	if got := recordedDigest(t, s); got != "" {
		t.Fatalf("record after a failed restart = %q, want none", got)
	}
	if last := r.calls[len(r.calls)-1]; last != "systemctl start "+SystemdUnit {
		t.Fatalf("last command %q, want the agent started after the failed restart; commands %q", last, r.calls)
	}
}

// OpenRC and procd start the agent they stopped whatever the launcher
// restart returned, and report both failures when the start fails too.
func TestUpgradeStartsTheAgentAfterAFailedLauncherRestart(t *testing.T) {
	unixInitOnly(t)
	restartErr, startErr := statusExit(1), statusExit(2)
	type manager struct {
		upgrade func() error
		r       *recorder
		restart string
		start   string
	}
	openrcManager := func(t *testing.T) manager {
		r := &recorder{fail: map[string]error{}}
		o := newOpenRC(t, r)
		if err := os.Mkdir(o.initDir, 0o755); err != nil {
			t.Fatal(err)
		}
		return manager{func() error { return upgradeRunning(o, exe) }, r,
			"rc-service " + OpenRCLauncherService + " restart", "rc-service " + OpenRCService + " start"}
	}
	procdManager := func(t *testing.T) manager {
		list := func(name string) string { return `ubus call service list {"name":"` + name + `"}` }
		r := &recorder{fail: map[string]error{}, out: map[string]string{
			list(ProcdService):         fmt.Sprintf(`{%q:{"instances":{"instance1":{"running":true,"pid":42}}}}`, ProcdService),
			list(ProcdLauncherService): fmt.Sprintf(`{%q:{"instances":{"instance1":{"running":true,"pid":43}}}}`, ProcdLauncherService),
		}}
		p := newProcd(t, r)
		return manager{func() error { return upgradeRunning(p, exe) }, r,
			p.script(ProcdLauncherService) + " restart", p.script(ProcdService) + " start"}
	}
	for name, build := range map[string]func(*testing.T) manager{"openrc": openrcManager, "procd": procdManager} {
		for _, startFails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s start fails %v", name, startFails), func(t *testing.T) {
				m := build(t)
				m.r.fail[m.restart] = restartErr
				if startFails {
					m.r.fail[m.start] = startErr
				}
				err := m.upgrade()
				if !errors.Is(err, restartErr) || startFails != errors.Is(err, startErr) {
					t.Fatalf("Upgrade = %v, want the restart failure (and the start failure: %v)", err, startFails)
				}
				if last := m.r.calls[len(m.r.calls)-1]; last != m.start {
					t.Fatalf("last command %q, want %q; commands %q", last, m.start, m.r.calls)
				}
			})
		}
	}
}

// Install applies a changed socket definition: with a launcher socket active
// and its definition differing from the record or never recorded, the agent
// and the active sockets stop, one start brings back both sockets and the
// launcher, the agent starts, and the digest is recorded. With the record
// equal, or no socket active, `enable --now` starts what is inactive and the
// launcher only try-restarts. While a launcher unit is masked that sequence
// runs, and a differing record beside an active socket is removed.
func TestSystemdInstallAppliesChangedSockets(t *testing.T) {
	unixInitOnly(t)
	call := func(verb string, units ...string) string { return "systemctl " + verb + " " + strings.Join(units, " ") }
	reload := "systemctl daemon-reload"
	usual := []string{
		call("enable", "--now", SystemdLauncherSocket, SystemdStatusSocket),
		call("try-restart", SystemdLauncherService),
		call("enable", SystemdUnit),
		call("restart", SystemdUnit),
	}
	restartSockets := func(agentRan bool, stopped ...string) []string {
		var calls []string
		if agentRan {
			calls = append(calls, call("stop", SystemdUnit))
		}
		return append(calls,
			call("stop", stopped...),
			call("enable", SystemdLauncherSocket, SystemdStatusSocket),
			call("start", SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService),
			call("enable", SystemdUnit),
			call("start", SystemdUnit))
	}
	join := func(parts ...[]string) []string { return slices.Concat(parts...) }
	pre := []string{systemdStateQuery, reload}
	cat := []string{systemdSocketCat}
	for _, c := range []struct {
		name, state, record string
		calls               []string
		want                string
	}{
		{"inactive, no record", systemdShow("inactive", "inactive", "inactive", "inactive"), "",
			join(pre, usual, cat), digestOf(socketText)},
		{"inactive, other record", systemdShow("inactive", "inactive", "inactive", "inactive"), "old",
			join(pre, usual, cat), digestOf(socketText)},
		{"active, other record", systemdShow("active", "active", "active", "active"), "old",
			join(pre, cat, restartSockets(true, SystemdLauncherSocket, SystemdStatusSocket)), digestOf(socketText)},
		{"status socket active, no record, agent stopped", systemdShow("inactive", "inactive", "active", "inactive"), "",
			join(pre, cat, restartSockets(false, SystemdStatusSocket)), digestOf(socketText)},
		{"active, equal record", systemdShow("active", "active", "active", "active"), digestOf(socketText),
			join(pre, cat, usual), digestOf(socketText)},
		{"one socket active, equal record", systemdShow("active", "active", "inactive", "active"), digestOf(socketText),
			join(pre, cat, usual), digestOf(socketText)},
		{"launcher masked, other record", systemdShow("active", "active", "active", "inactive", SystemdLauncherService), "old",
			join(pre, usual, cat), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{out: map[string]string{systemdStateQuery: c.state, systemdSocketCat: socketText}}
			s := newSystemd(t, r)
			if c.record != "" {
				if err := s.recordSocketDigest(c.record); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Install(context.Background(), exe); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.calls, c.calls) {
				t.Fatalf("commands = %q\nwant %q", r.calls, c.calls)
			}
			if got := recordedDigest(t, s); got != c.want {
				t.Fatalf("record = %q, want %q", got, c.want)
			}
		})
	}
}

// An Install that cannot read the socket digest beside an active socket
// restarts the sockets as for a changed definition, starts the agent, then
// reports the failure and records nothing.
func TestSystemdInstallReportsAnUnreadableDigestAfterTheAgentStart(t *testing.T) {
	unixInitOnly(t)
	failure := errors.New("systemctl cat failed")
	r := &recorder{
		out:  map[string]string{systemdStateQuery: systemdShow("active", "active", "active", "active")},
		fail: map[string]error{systemdSocketCat: failure},
	}
	s := newSystemd(t, r)
	if err := s.recordSocketDigest("old"); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(context.Background(), exe); !errors.Is(err, failure) {
		t.Fatalf("Install = %v, want the digest failure", err)
	}
	if last := r.calls[len(r.calls)-1]; last != "systemctl start "+SystemdUnit {
		t.Fatalf("last command = %q, want the agent start; commands %q", last, r.calls)
	}
	if !slices.Contains(r.calls, "systemctl stop "+SystemdLauncherSocket+" "+SystemdStatusSocket) {
		t.Fatalf("commands %q do not stop the active sockets", r.calls)
	}
	if got := recordedDigest(t, s); got != "old" {
		t.Fatalf("record = %q, want the old one kept", got)
	}
}

// An Upgrade whose record write or socket digest fails starts the agent it
// stopped, then reports the failure; an unreadable digest restarts the
// sockets as a missing record does and records nothing. When the agent
// start fails too, both errors are reported.
func TestSystemdUpgradeStartsTheAgentWhenTheRecordFails(t *testing.T) {
	unixInitOnly(t)
	startAgent := "systemctl start " + SystemdUnit
	stopSockets := "systemctl stop " + SystemdLauncherSocket + " " + SystemdStatusSocket
	for _, c := range []struct {
		name                 string
		catFails, startFails bool
	}{
		{name: "record write fails"},
		{name: "digest fails", catFails: true},
		{name: "record write and agent start fail", startFails: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{
				out:  map[string]string{systemdStateQuery: systemdShow("active", "active", "active", "active"), systemdSocketCat: socketText},
				fail: map[string]error{},
			}
			catErr, startErr := statusExit(1), statusExit(2)
			if c.catFails {
				r.fail[systemdSocketCat] = catErr
			}
			if c.startFails {
				r.fail[startAgent] = startErr
			}
			s := newSystemd(t, r)
			if !c.catFails {
				// A directory at the record's path fails its atomic replace.
				if err := os.Mkdir(s.socketDigestPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if err := s.recordSocketDigest(digestOf(socketText)); err != nil {
				t.Fatal(err)
			}
			err := upgradeRunning(s, exe)
			if err == nil {
				t.Fatal("Upgrade succeeded")
			}
			if last := r.calls[len(r.calls)-1]; last != startAgent {
				t.Fatalf("last command %q, want the agent started", last)
			}
			if c.catFails && !errors.Is(err, catErr) {
				t.Fatalf("Upgrade = %v, want the digest failure", err)
			}
			// No readable record or no digest: the sockets restart.
			if !slices.Contains(r.calls, stopSockets) {
				t.Fatalf("commands %q, want the sockets stopped and started", r.calls)
			}
			if c.catFails && recordedDigest(t, s) != digestOf(socketText) {
				t.Fatal("an unreadable digest changed the record")
			}
			if joined, ok := err.(interface{ Unwrap() []error }); c.startFails && (!ok || len(joined.Unwrap()) != 2 || !errors.Is(err, startErr)) {
				t.Fatalf("Upgrade = %v, want the agent start and the record failure", err)
			}
		})
	}
}

// A drop-in added to a socket changes what systemctl cat prints, so the
// digest differs from the record and the sockets restart.
func TestSystemdSocketDropInChangesTheDigest(t *testing.T) {
	unixInitOnly(t)
	r := &recorder{out: map[string]string{systemdSocketCat: socketText}}
	s := newSystemd(t, r)
	before, err := s.socketDigest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r.out[systemdSocketCat] = socketText + "\n# /etc/systemd/system/localport-session.socket.d/backlog.conf\n[Socket]\nBacklog=8\n"
	after, err := s.socketDigest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("a drop-in left the socket digest unchanged")
	}
}

// statusExit is a status query's CommandError with an exit status.
func statusExit(code int) error {
	return &CommandError{ExitCode: code, Err: fmt.Errorf("exit status %d", code)}
}

// OpenRC: the status of each service decides; a stopped service stays
// stopped and the runlevels are not touched.
func TestOpenRCUpgradeRestartsOnlyWhatRan(t *testing.T) {
	unixInitOnly(t)
	agentStatus, launcherStatus := "rc-service "+OpenRCService+" status", "rc-service "+OpenRCLauncherService+" status"
	stopAgent, startAgent := "rc-service "+OpenRCService+" stop", "rc-service "+OpenRCService+" start"
	restartLauncher := "rc-service " + OpenRCLauncherService + " restart"
	for _, c := range []struct {
		name            string
		agent, launcher error
		want            []string
	}{
		{"running", nil, nil, []string{stopAgent, restartLauncher, startAgent}},
		{"agent stopped", statusExit(3), nil, []string{restartLauncher}},
		{"both stopped", statusExit(3), statusExit(3), nil},
		{"agent crashed", statusExit(32), nil, []string{restartLauncher}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{fail: map[string]error{agentStatus: c.agent, launcherStatus: c.launcher}}
			o := newOpenRC(t, r)
			if err := os.Mkdir(o.initDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := upgradeRunning(o, exe); err != nil {
				t.Fatal(err)
			}
			want := append([]string{agentStatus, launcherStatus}, c.want...)
			if !slices.Equal(r.calls, want) {
				t.Fatalf("commands = %q, want %q", r.calls, want)
			}
		})
	}
}

// procd: a running instance decides; enablement is not touched.
func TestProcdUpgradeRestartsOnlyWhatRan(t *testing.T) {
	unixInitOnly(t)
	list := func(name string) string { return `ubus call service list {"name":"` + name + `"}` }
	instance := func(name string, running bool) string {
		return fmt.Sprintf(`{%q:{"instances":{"instance1":{"running":%t,"pid":42}}}}`, name, running)
	}
	for _, c := range []struct {
		name                    string
		agentRuns, launcherRuns bool
		want                    func(agent, session string) []string
	}{
		{"running", true, true, func(a, s string) []string { return []string{a + " stop", s + " restart", a + " start"} }},
		{"agent stopped", false, true, func(_, s string) []string { return []string{s + " restart"} }},
		{"both stopped", false, false, func(string, string) []string { return nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &recorder{out: map[string]string{
				list(ProcdService):         instance(ProcdService, c.agentRuns),
				list(ProcdLauncherService): instance(ProcdLauncherService, c.launcherRuns),
			}}
			p := newProcd(t, r)
			if err := upgradeRunning(p, exe); err != nil {
				t.Fatal(err)
			}
			want := append([]string{list(ProcdService), list(ProcdLauncherService)}, c.want(p.script(ProcdService), p.script(ProcdLauncherService))...)
			if !slices.Equal(r.calls, want) {
				t.Fatalf("commands = %q, want %q", r.calls, want)
			}
		})
	}
}

// fakeLaunchctl keeps which labels are loaded and, at each bootout and
// bootstrap, what the installed launcher in the bundle held.
type fakeLaunchctl struct {
	l      *launchd
	loaded map[string]bool
	events []string
	// fail is the error of an event ("bootstrap <label>"). A failing event
	// changes nothing.
	fail map[string]error
}

func (f *fakeLaunchctl) run(_ context.Context, name string, args ...string) (string, error) {
	if name != launchctlPath || len(args) < 2 {
		return "", fmt.Errorf("unexpected command %s %q", name, args)
	}
	installed := func() string {
		b, err := os.ReadFile(filepath.Join(f.l.app.path, appExecutable))
		if err != nil {
			return "none"
		}
		return string(b)
	}
	switch args[0] {
	case "print":
		if f.loaded[strings.TrimPrefix(args[1], "system/")] {
			return "", nil
		}
		return "", &CommandError{ExitCode: launchctlNotFound, Err: errors.New("exit status 113")}
	case "bootout":
		label := strings.TrimPrefix(args[1], "system/")
		f.loaded[label] = false
		f.events = append(f.events, "bootout "+label+" with "+installed())
	case "bootstrap":
		label := strings.TrimSuffix(filepath.Base(args[2]), ".plist")
		if err := f.fail["bootstrap "+label]; err != nil {
			f.events = append(f.events, "failed bootstrap "+label)
			return "", err
		}
		f.loaded[label] = true
		f.events = append(f.events, "bootstrap "+label+" with "+installed())
	case "enable":
	default:
		return "", fmt.Errorf("unexpected launchctl %q", args)
	}
	return "", nil
}

// launchd stops, swaps and starts: every loaded daemon is booted out (the
// agent first) while the old bundle is installed, and only those are
// bootstrapped again (the launcher first) once the new one is.
func TestLaunchdUpgradeStopsSwapsAndStarts(t *testing.T) {
	unixInitOnly(t)
	for _, c := range []struct {
		name   string
		loaded map[string]bool
		want   []string
	}{
		{"both loaded", map[string]bool{LaunchdLabel: true, LaunchdLauncherLabel: true}, []string{
			"bootout " + LaunchdLabel + " with v1", "bootout " + LaunchdLauncherLabel + " with v1",
			"bootstrap " + LaunchdLauncherLabel + " with v2", "bootstrap " + LaunchdLabel + " with v2"}},
		{"agent unloaded", map[string]bool{LaunchdLauncherLabel: true}, []string{
			"bootout " + LaunchdLauncherLabel + " with v1", "bootstrap " + LaunchdLauncherLabel + " with v2"}},
		{"none loaded", map[string]bool{}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeLaunchctl{loaded: map[string]bool{}}
			l := newLaunchd(t, nil)
			l.run = f.run
			f.l = &l
			if err := l.Install(context.Background(), testAppExe(t)); err != nil {
				t.Fatal(err)
			}
			f.loaded, f.events = c.loaded, nil
			l.app.archive = testArchive(t, "v2")
			if err := upgradeRunning(l, testAppExe(t)); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.events, c.want) {
				t.Fatalf("launchctl events = %q, want %q", f.events, c.want)
			}
			for _, label := range []string{LaunchdLabel, LaunchdLauncherLabel} {
				if f.loaded[label] != c.loaded[label] {
					t.Errorf("%s loaded = %v after the upgrade, want %v as before", label, f.loaded[label], c.loaded[label])
				}
			}
		})
	}
}

// A launcher bootstrap that fails still bootstraps the agent Upgrade booted
// out, and the error reports the launcher failure.
func TestLaunchdUpgradeStartsTheAgentAfterAFailedLauncherBootstrap(t *testing.T) {
	unixInitOnly(t)
	failure := errors.New("bootstrap failed")
	f := &fakeLaunchctl{loaded: map[string]bool{}}
	l := newLaunchd(t, nil)
	l.run = f.run
	f.l = &l
	if err := l.Install(context.Background(), testAppExe(t)); err != nil {
		t.Fatal(err)
	}
	f.loaded = map[string]bool{LaunchdLabel: true, LaunchdLauncherLabel: true}
	f.events, f.fail = nil, map[string]error{"bootstrap " + LaunchdLauncherLabel: failure}
	l.app.archive = testArchive(t, "v2")
	if err := upgradeRunning(l, testAppExe(t)); !errors.Is(err, failure) {
		t.Fatalf("Upgrade = %v, want the launcher bootstrap failure", err)
	}
	want := []string{"bootout " + LaunchdLabel + " with v1", "bootout " + LaunchdLauncherLabel + " with v1",
		"failed bootstrap " + LaunchdLauncherLabel, "bootstrap " + LaunchdLabel + " with v2"}
	if !slices.Equal(f.events, want) {
		t.Fatalf("launchctl events = %q, want %q", f.events, want)
	}
}

// upgradeRunning upgrades the running jobs of m, like `service upgrade`.
func upgradeRunning(m Manager, exe string) error {
	running, err := m.Running(context.Background())
	if err != nil {
		return err
	}
	return m.Upgrade(context.Background(), exe, running)
}

// Upgrade starts every job in running, also those stopped by now, as after an
// upgrade killed between stop and start.
func TestUpgradeStartsAJobThatStoppedSince(t *testing.T) {
	unixInitOnly(t)
	t.Run("systemd", func(t *testing.T) {
		r := &recorder{out: map[string]string{systemdStateQuery: systemdShow("inactive", "active", "active", "active"), systemdSocketCat: socketText}}
		if err := newSystemd(t, r).Upgrade(context.Background(), exe, []string{SystemdUnit, SystemdLauncherService}); err != nil {
			t.Fatal(err)
		}
		if last := r.calls[len(r.calls)-1]; last != "systemctl start "+SystemdUnit {
			t.Fatalf("commands = %q, want the agent started last", r.calls)
		}
	})
	t.Run("openrc", func(t *testing.T) {
		r := &recorder{}
		o := newOpenRC(t, r)
		if err := os.Mkdir(o.initDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := o.Upgrade(context.Background(), exe, []string{OpenRCService}); err != nil {
			t.Fatal(err)
		}
		if want := []string{"rc-service " + OpenRCService + " stop", "rc-service " + OpenRCService + " start"}; !slices.Equal(r.calls, want) {
			t.Fatalf("commands = %q, want %q", r.calls, want)
		}
	})
	t.Run("launchd", func(t *testing.T) {
		f := &fakeLaunchctl{loaded: map[string]bool{}}
		l := newLaunchd(t, nil)
		l.run = f.run
		f.l = &l
		if err := l.Install(context.Background(), testAppExe(t)); err != nil {
			t.Fatal(err)
		}
		f.loaded = map[string]bool{}
		if err := l.Upgrade(context.Background(), testAppExe(t), []string{LaunchdLabel}); err != nil {
			t.Fatal(err)
		}
		if !f.loaded[LaunchdLabel] || f.loaded[LaunchdLauncherLabel] {
			t.Fatalf("loaded after the upgrade = %v, want only the agent", f.loaded)
		}
	})
}
