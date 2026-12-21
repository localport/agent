package elevate

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/launcher"
)

// openOwn opens the elevation pipe name from this process, as its own user.
func openOwn(t *testing.T, name string) *os.File {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f, err := launcher.OpenElevationPipe(ctx, name, u.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The parent refuses any client but the process UAC started.
func TestAcceptProcessChecksTheClientPID(t *testing.T) {
	for _, tc := range []struct {
		name string
		pid  uint32
		ok   bool
	}{
		{"this process", uint32(os.Getpid()), true},
		{"another process", uint32(os.Getpid()) + 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, name, err := launcher.ListenElevationPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			client := make(chan *os.File, 1)
			go func() { client <- openOwn(t, name) }()
			conn, err := acceptProcess(ln, tc.pid)
			defer (<-client).Close()
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
				return
			}
			if !errors.Is(err, errChannel) {
				t.Fatalf("client of another PID = %v; want AG200", err)
			}
		})
	}
}

// The child opens only a pipe its parent's user owns.
func TestOpenElevationPipeChecksTheOwner(t *testing.T) {
	ln, name, err := launcher.ListenElevationPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if f, err := launcher.OpenElevationPipe(ctx, name, system); err == nil {
		f.Close()
		t.Fatal("opened an elevation pipe not owned by the expected user")
	}
	if _, err := launcher.OpenElevationPipe(ctx, `\\.\pipe\localport-elevate-x`, system); err == nil {
		t.Fatal("opened a pipe outside the elevation name pattern")
	}
}
