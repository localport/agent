package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Only the policy tools run without commandTimeout: a rebuild can outlast it.
func TestPolicyCommandsOutlastTheCommandTimeout(t *testing.T) {
	prev := commandTimeout
	t.Cleanup(func() { commandTimeout = prev })
	commandTimeout = 50 * time.Millisecond

	if reflect.ValueOf(selinuxTools.run).Pointer() != reflect.ValueOf(policyRun).Pointer() {
		t.Fatal("the SELinux policy tools do not run through policyRun")
	}
	if _, err := policyRun(context.Background(), "sleep", "0.5"); err != nil {
		t.Fatalf("a policy command longer than commandTimeout = %v, want it to finish", err)
	}
	_, err := managerRun(context.Background(), "sleep", "0.5")
	if cmdErr, ok := errors.AsType[*CommandError](err); !ok || cmdErr.ExitCode != -1 {
		t.Fatalf("a manager command longer than commandTimeout = %v, want it killed at the bound", err)
	}
}

// selinuxFake records the commands of the policy steps. The command named fail
// fails, and selinuxenabled reports enabled.
type selinuxFake struct {
	calls   []string
	enabled bool
	fail    string
}

func (f *selinuxFake) run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(append([]string{name}, args...), " "))
	if name == f.fail {
		return "", errors.New(name + " failed")
	}
	if name == "selinuxenabled" && !f.enabled {
		return "", &CommandError{Command: name, ExitCode: 1}
	}
	return "", nil
}

// useSELinuxFake makes selinuxTools run f and returns the policy store's path.
// store creates the store, and tools makes semodule available.
func useSELinuxFake(t *testing.T, f *selinuxFake, store, tools bool) string {
	t.Helper()
	prev := selinuxTools
	t.Cleanup(func() { selinuxTools = prev })
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "targeted")
	if store {
		if err := os.MkdirAll(storeDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	selinuxTools.run = f.run
	selinuxTools.lookPath = func(name string) (string, error) {
		if !tools {
			return "", errors.New("not found")
		}
		return "/usr/sbin/" + name, nil
	}
	selinuxTools.store = storeDir
	selinuxTools.tempDir = t.TempDir()
	return storeDir
}

func TestInstallSELinuxPolicy(t *testing.T) {
	for _, c := range []struct {
		name         string
		store, tools bool
		enabled      bool
		want         []string
	}{
		{"no semodule", true, false, true, nil},
		{"no targeted store", false, true, true, nil},
		{"SELinux disabled", true, true, false, []string{"semodule -i", "selinuxenabled"}},
		{"SELinux enabled", true, true, true, []string{"semodule -i", "selinuxenabled", "load_policy", "restorecon"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &selinuxFake{enabled: c.enabled}
			useSELinuxFake(t, f, c.store, c.tools)
			if err := InstallSELinuxPolicy(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := summarize(f.calls); !slices.Equal(got, c.want) {
				t.Fatalf("commands %q, want %q", f.calls, c.want)
			}
			for _, call := range f.calls {
				if strings.HasPrefix(call, "semodule") && !strings.Contains(call, "-s targeted -X 200 -i ") {
					t.Errorf("semodule call %q", call)
				}
				if strings.HasPrefix(call, "restorecon") {
					for _, p := range selinuxLabelled {
						if !strings.Contains(call, " "+p) {
							t.Errorf("restorecon skips %s: %q", p, call)
						}
					}
				}
			}
			if entries, _ := os.ReadDir(selinuxTools.tempDir); len(entries) != 0 {
				t.Errorf("the staged module stays: %v", entries)
			}
		})
	}
}

// A failed module install stops before the policy loads.
func TestInstallSELinuxPolicyStopsOnAFailedInstall(t *testing.T) {
	f := &selinuxFake{enabled: true, fail: "semodule"}
	useSELinuxFake(t, f, true, true)
	if err := InstallSELinuxPolicy(context.Background()); err == nil {
		t.Fatal("InstallSELinuxPolicy succeeded with semodule failing")
	}
	if slices.Contains(summarize(f.calls), "load_policy") {
		t.Fatalf("the policy loaded after a failed install: %q", f.calls)
	}
}

// Removal runs only when the store holds the module at our priority.
func TestRemoveSELinuxPolicy(t *testing.T) {
	f := &selinuxFake{enabled: true}
	store := useSELinuxFake(t, f, true, true)
	if err := RemoveSELinuxPolicy(context.Background()); err != nil || len(f.calls) != 0 {
		t.Fatalf("remove without the module = %v, commands %q", err, f.calls)
	}
	if err := os.MkdirAll(filepath.Join(store, "active", "modules", selinuxModulePriority, "localport"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSELinuxPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := summarize(f.calls), []string{"semodule -r", "selinuxenabled", "load_policy", "restorecon"}; !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", f.calls, want)
	}
}

// The embedded module gives the binary one exec type at every install path.
func TestSELinuxModuleLabelsTheInstallPaths(t *testing.T) {
	m := string(selinuxModule)
	for _, p := range []string{"/usr/bin/localport", "/usr/local/bin/localport", "/opt/bin/localport"} {
		if !strings.Contains(m, `(filecon "`+p+`" file (system_u object_r localport_exec_t`) {
			t.Errorf("no localport_exec_t file context for %s", p)
		}
	}
	if strings.Contains(m, "localport_session_exec_t") || strings.Contains(m, "localport-session\"") {
		t.Error("the module names a separate launcher file")
	}
}

// summarize keeps each command's name and, for semodule, its action.
func summarize(calls []string) []string {
	var out []string
	for _, c := range calls {
		f := strings.Fields(c)
		if f[0] == "semodule" {
			out = append(out, "semodule "+f[len(f)-2])
			continue
		}
		out = append(out, f[0])
	}
	return out
}
