//go:build unix

package sessionhelper

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/launcher"
)

// forwardPairGuarded is forwardPair with the server behind guard.
func forwardPairGuarded(t *testing.T, guard *privacyGuard) *launcher.ForwardClient {
	t.Helper()
	ours, theirs, err := launcher.SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	nc, err := net.FileConn(theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serveForwards(&unixForwardPeer{conn: nc.(*net.UnixConn)}, nil, guard, t.Logf) }()
	client, err := launcher.NewForwardClient(ours, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		if err := <-done; err != nil {
			t.Errorf("forward server: %v", err)
		}
		_ = nc.Close()
	})
	return client
}

// Without Full Disk Access a unix socket dial or listen inside a protected
// folder is refused permission_denied before the socket is touched; the
// same requests outside one are served.
func TestForwardServerGuardsProtectedFolders(t *testing.T) {
	top := shortTempDir(t)
	home := filepath.Join(top, "Users", "u")
	protected := filepath.Join(home, "Documents")
	if err := os.MkdirAll(protected, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := newPrivacyGuard(top, home)
	if err != nil {
		t.Fatal(err)
	}
	inside, outside := filepath.Join(protected, "d.sock"), filepath.Join(home, "d.sock")
	for _, p := range []string{inside, outside} {
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		echo(t, ln)
	}
	client := forwardPairGuarded(t, &guard)
	wantDenied := func(err error, what string) {
		t.Helper()
		var r *launcher.ForwardRefusal
		if !errors.As(err, &r) || r.Code != launcher.FwdCodePermissionDenied {
			t.Fatalf("%s: %v, want permission_denied", what, err)
		}
	}
	_, err = client.Dial(ctx(t), launcher.FwdUnix, "", 0, inside)
	wantDenied(err, "dial inside Documents")
	// A relative step out of a safe folder into a protected one is resolved.
	_, err = client.Dial(ctx(t), launcher.FwdUnix, "", 0, filepath.Join(home, "x", "..", "Documents", "d.sock"))
	wantDenied(err, "dial through ..")
	conn, err := client.Dial(ctx(t), launcher.FwdUnix, "", 0, outside)
	if err != nil {
		t.Fatalf("dial outside: %v", err)
	}
	roundTrip(t, conn)
	_ = conn.Close()

	listened := filepath.Join(protected, "l.sock")
	_, _, err = client.Listen(ctx(t), launcher.FwdUnix, 0, false, listened, func(launcher.Accepted) {}, func() {})
	wantDenied(err, "listen inside Documents")
	if _, err := os.Lstat(listened); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused listen created %s: %v", listened, err)
	}
}

// The guard is on unless the helper passed a granted reading: an empty,
// unknown or denied reading turns it on.
func TestForwardServerGuardFollowsTheReading(t *testing.T) {
	prev := forwardPrivacy
	forwardPrivacy = true
	t.Cleanup(func() { forwardPrivacy = prev })
	for reading, want := range map[string]bool{
		launcher.FullDiskAccessGranted: false,
		launcher.FullDiskAccessDenied:  true,
		launcher.FullDiskAccessUnknown: true,
		"":                             true,
	} {
		t.Setenv(FullDiskAccessEnvVar, reading)
		guard, err := forwardServerGuard()
		if err != nil {
			t.Fatalf("reading %q: %v", reading, err)
		}
		if (guard != nil) != want {
			t.Errorf("reading %q: guard %v, want on=%t", reading, guard != nil, want)
		}
	}
	forwardPrivacy = false
	t.Setenv(FullDiskAccessEnvVar, launcher.FullDiskAccessDenied)
	if guard, err := forwardServerGuard(); err != nil || guard != nil {
		t.Fatalf("without forwardPrivacy: guard %v, %v; want none", guard != nil, err)
	}
}
