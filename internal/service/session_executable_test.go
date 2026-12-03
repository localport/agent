//go:build !windows

package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// The manager tests name binaries that do not exist; CheckedSessionExecutable
// has its own tests below.
func init() {
	sessionExecutable = func(exe string) (string, error) { return SessionExecutable(exe), nil }
}

// The launcher runs as root, so CheckedSessionExecutable resolves every link
// and refuses a missing launcher and one security.CheckServiceBinary refuses;
// it returns the real path the definitions run.
func TestCheckedSessionExecutable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "localport")
	if _, err := CheckedSessionExecutable(exe); !errors.Is(err, errcode.New(errcode.SessionLauncherMissing)) {
		t.Fatalf("missing launcher = %v, want AG167", err)
	}
	real := filepath.Join(dir, "real-session")
	if err := os.WriteFile(real, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, SessionExecutable(exe)); err != nil {
		t.Fatal(err)
	}
	// A test-owned file: the real check refuses it as replaceable by a non-root account.
	if _, err := CheckedSessionExecutable(exe); !errors.Is(err, security.ErrUnsafeExecutable) {
		t.Fatalf("launcher not owned by root = %v, want ErrUnsafeExecutable", err)
	}
	prev := checkSessionBinary
	t.Cleanup(func() { checkSessionBinary = prev })
	var checked string
	checkSessionBinary = func(p string) error { checked = p; return nil }
	got, err := CheckedSessionExecutable(exe)
	wantReal, _ := filepath.EvalSymlinks(real)
	if err != nil || got != wantReal || checked != wantReal {
		t.Fatalf("CheckedSessionExecutable = %q, %v (checked %q); want the resolved %q", got, err, checked, wantReal)
	}
}

// Each Linux manager checks the launcher before it writes or starts a unit
// that runs it as root.
func TestInstallChecksTheSessionLauncher(t *testing.T) {
	refusal := errcode.New(errcode.SessionLauncherMissing)
	saved := sessionExecutable
	sessionExecutable = func(string) (string, error) { return "", refusal }
	t.Cleanup(func() { sessionExecutable = saved })
	for name, install := range map[string]func(*recorder) (string, error){
		"systemd": func(r *recorder) (string, error) {
			s := newSystemd(t, r)
			return s.agentUnit(), s.Install(context.Background(), exe)
		},
		"openrc": func(r *recorder) (string, error) {
			o := newOpenRC(t, r)
			return o.script(OpenRCService), o.Install(context.Background(), exe)
		},
		"procd": func(r *recorder) (string, error) {
			p := newProcd(t, r)
			return p.script(ProcdService), p.Install(context.Background(), exe)
		},
	} {
		r := &recorder{}
		unit, err := install(r)
		if !errors.Is(err, refusal) {
			t.Errorf("%s: Install = %v, want the launcher refusal", name, err)
		}
		if _, statErr := os.Stat(unit); !errors.Is(statErr, fs.ErrNotExist) || len(r.calls) > 0 {
			t.Errorf("%s: refused Install wrote %s (%v) or ran %q", name, unit, statErr, r.calls)
		}
	}
}
