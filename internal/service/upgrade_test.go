package service

import (
	"context"
	"errors"
	"fmt"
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

// systemdStateQuery is Upgrade's state query command.
var systemdStateQuery = "systemctl show -p Id,ActiveState,LoadState " + strings.Join([]string{SystemdUnit, SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService}, " ")

// Upgrade rewrites the units and restarts only what ran before it, the agent
// stopped first and started last. A masked unit is never started or
// restarted, even one masked while it runs.
func TestSystemdUpgradeRestartsOnlyWhatRan(t *testing.T) {
	unixInitOnly(t)
	show := systemdStateQuery
	stopAgent, startAgent := "systemctl stop "+SystemdUnit, "systemctl start "+SystemdUnit
	// The launcher units restart in one call, so systemd starts the launcher
	// once per upgrade.
	restart := func(units ...string) string { return "systemctl restart " + strings.Join(units, " ") }
	allLauncher := restart(SystemdLauncherSocket, SystemdStatusSocket, SystemdLauncherService)
	for _, c := range []struct {
		name  string
		state string
		want  []string
	}{
		{"running", systemdShow("active", "active", "active", "active"),
			[]string{stopAgent, allLauncher, startAgent}},
		{"restarting after a crash", systemdShow("activating", "active", "active", "active"),
			[]string{stopAgent, allLauncher, startAgent}},
		{"agent stopped", systemdShow("inactive", "active", "active", "active"),
			[]string{allLauncher}},
		{"socket-activated launcher not started", systemdShow("active", "active", "active", "inactive"),
			[]string{stopAgent, restart(SystemdLauncherSocket, SystemdStatusSocket), startAgent}},
		{"only the launcher socket", systemdShow("inactive", "active", "inactive", "inactive"),
			[]string{restart(SystemdLauncherSocket)}},
		{"disabled", systemdShow("inactive", "inactive", "inactive", "inactive"), nil},
		{"agent stopping", systemdShow("deactivating", "active", "active", "active"),
			[]string{allLauncher}},
		// The launcher Requires both sockets: with one masked, no launcher unit
		// restarts, so a running launcher is not stopped for a start that fails.
		{"masked launcher socket", systemdShow("active", "inactive", "active", "inactive", SystemdLauncherSocket),
			[]string{stopAgent, startAgent}},
		{"launcher socket masked while the launcher runs", systemdShow("active", "active", "active", "active", SystemdLauncherSocket),
			[]string{stopAgent, startAgent}},
		{"masked status socket", systemdShow("inactive", "active", "inactive", "active", SystemdStatusSocket), nil},
		{"masked agent", systemdShow("active", "active", "active", "active", SystemdUnit),
			[]string{allLauncher}},
	} {
		// Tarball mode rewrites its units; package mode runs the same commands
		// and leaves the package's units as they are.
		t.Run("tarball/"+c.name, func(t *testing.T) {
			r := &recorder{out: map[string]string{show: c.state}}
			s := newSystemd(t, r)
			if err := s.Upgrade(context.Background(), "/usr/bin/localport"); err != nil {
				t.Fatal(err)
			}
			want := append([]string{show, "systemctl daemon-reload"}, c.want...)
			if !slices.Equal(r.calls, want) {
				t.Fatalf("commands = %q, want %q", r.calls, want)
			}
			if !strings.Contains(readFile(t, s.agentUnit()), "ExecStart=/usr/bin/localport run") {
				t.Fatal("the agent unit was not rewritten for the new binary")
			}
		})
		t.Run("package/"+c.name, func(t *testing.T) {
			r := &recorder{out: map[string]string{show: c.state}}
			s := newPackageSystemd(t, r)
			before := readFile(t, filepath.Join(s.dirs.vendor, SystemdUnit))
			if err := s.Upgrade(context.Background(), PackageExecutable); err != nil {
				t.Fatal(err)
			}
			want := append([]string{show, "systemctl daemon-reload"}, c.want...)
			if !slices.Equal(r.calls, want) {
				t.Fatalf("commands = %q, want %q", r.calls, want)
			}
			if readFile(t, filepath.Join(s.dirs.vendor, SystemdUnit)) != before {
				t.Fatal("package-mode upgrade changed the package's agent unit")
			}
		})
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
			if err := o.Upgrade(context.Background(), exe); err != nil {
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
			if err := p.Upgrade(context.Background(), exe); err != nil {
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
			if err := l.Upgrade(context.Background(), writeTestApp(t, t.TempDir(), "v2")); err != nil {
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
