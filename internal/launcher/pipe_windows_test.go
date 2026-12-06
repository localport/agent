//go:build windows

package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/netdeadline"
)

func testPipeName(t *testing.T) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return `\\.\pipe\localport-test-` + hex.EncodeToString(b[:])
}

func currentSID(t *testing.T) *windows.SID {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := u.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// listen serves name owned by this test's user, the stand-in for SYSTEM.
func listen(t *testing.T, name string, me *windows.SID) *PipeListener {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	l := &PipeListener{name: name, sddl: "O:" + me.String() + "D:P(A;;GA;;;" + me.String() + ")", first: true, stop: stop}
	t.Cleanup(func() { _ = l.Close() })
	// As ListenPipe does: the first instance exists before any Accept.
	if err := l.prepare(); err != nil {
		t.Fatal(err)
	}
	return l
}

var procGetProcessHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func processHandleCount(t *testing.T) int {
	t.Helper()
	var n uint32
	if r, _, err := procGetProcessHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n))); r == 0 {
		t.Fatal(err)
	}
	return int(n)
}

// Close releases the stop event and the waiting instance, with an Accept
// blocked or none. Many rounds make a leak of one handle stand out from the
// runtime's own handle use.
func TestPipeListenerCloseReleasesItsHandles(t *testing.T) {
	const rounds = 64
	me := currentSID(t)
	before := processHandleCount(t)
	for i := range rounds {
		l := listen(t, testPipeName(t), me)
		if err := l.prepare(); err != nil {
			t.Fatal(err)
		}
		accepted := make(chan error, 1)
		if i%2 == 0 {
			go func() {
				_, err := l.Accept()
				accepted <- err
			}()
		} else {
			accepted <- net.ErrClosed
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-accepted; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept = %v, want net.ErrClosed", err)
		}
		if err := l.Close(); err != nil {
			t.Fatalf("second Close = %v", err)
		}
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
		}
	}
	if grew := processHandleCount(t) - before; grew >= rounds {
		t.Fatalf("%d handles survived %d listeners", grew, rounds)
	}
}

// The server reads the client's token; the client checks the pipe's owner.
// A client that connects and closes before Accept's connect leaves the
// instance with ERROR_NO_DATA: Accept resets it and serves the next client.
func TestPipeAcceptSurvivesAClientGoneBeforeTheConnect(t *testing.T) {
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// listen created the waiting instance: this client takes it and leaves
	// before any Accept.
	gone, err := dialPipe(ctx, name, me)
	if err != nil {
		t.Fatal(err)
	}
	_ = gone.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err == nil {
			_ = conn.Close()
		}
		accepted <- err
	}()
	for {
		c, err := dialPipe(ctx, name, me)
		if err == nil {
			_ = c.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("Accept after a client gone before the connect: %v", err)
	}
}

func TestPipeClientAndOwnerChecks(t *testing.T) {
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	accepted := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer conn.Close()
		sid, err := pipeClientSID(conn)
		if err == nil && !sid.Equals(me) {
			err = errors.New("client SID " + sid.String())
		}
		accepted <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// The first dial waits until Accept created the instance.
	var conn interface{ Close() error }
	for {
		c, err := dialPipe(ctx, name, me)
		if err == nil {
			conn = c
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer conn.Close()
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}

	// A pipe owned by anyone but the expected server is refused.
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
	}()
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	for {
		_, err := dialPipe(ctx, name, system)
		if errors.Is(err, errPipeOwner) {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("dial expecting SYSTEM = %v, want errPipeOwner", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A client granted only pipeClientAccess, as the agent and the helper are,
// can open and use the pipe.
func TestDialNeedsOnlyTheGrantedRights(t *testing.T) {
	me := currentSID(t)
	name := SessionPipePrefix + strings.Repeat("cd", 16)
	server, err := createPipeInstance(name, "O:"+me.String()+"D:P(A;;"+pipeClientAccess+";;;"+me.String()+")", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(server)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialPipe(ctx, name, me)
	if err != nil {
		t.Fatalf("dial with only %s granted: %v", pipeClientAccess, err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
}

// The session channel pipe is owned by its creator, opens once, and refuses
// a name outside the session pattern.
func TestSessionChannel(t *testing.T) {
	ours, pipe, err := NewSessionChannel()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	if !pipePattern.MatchString(pipe) {
		t.Fatalf("pipe %q does not match the session pattern", pipe)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	theirs, err := OpenSessionChannel(ctx, pipe, currentSID(t))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	if _, err := theirs.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := ours.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("read %q, %v", buf, err)
	}
	if _, err := OpenSessionChannel(ctx, `\\.\pipe\other`, currentSID(t)); err == nil {
		t.Fatal("a name outside the session pattern must be refused")
	}
	// A second creator of the same name fails: the name is the first one's.
	if _, err := createPipeInstance(pipe, "D:P(A;;GA;;;WD)", true, 1); err == nil {
		t.Fatal("a second first instance of the session pipe must fail")
	}
}

// A watch answers after readDuringWatch's stop, which interrupts the read
// pending on the accepted pipe with a read deadline of now. On a real pipe the
// read ends at once whether stop comes before or during it, also after
// Server.handle's identity check (pipeClientSID) and bounded first read. The
// connection then serves the next request.
func TestWatchReadStopsOnAnAcceptedPipe(t *testing.T) {
	for _, tc := range []struct {
		name          string
		firstRequest  bool
		pendingBefore time.Duration
	}{
		{"stop while the read waits", false, 200 * time.Millisecond},
		{"stop at once", false, 0},
		{"after the client check and a request read under a deadline, stop while the read waits", true, 200 * time.Millisecond},
		{"after the client check and a request read under a deadline, stop at once", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			me := currentSID(t)
			name := testPipeName(t)
			l := listen(t, name, me)
			accepted := make(chan *os.File, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					t.Error(err)
				}
				accepted <- conn
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := dialPipe(ctx, name, me)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server := <-accepted
			if server == nil {
				t.FailNow()
			}
			defer server.Close()

			var b [1]byte
			if tc.firstRequest {
				// As Server.handle does: the client's identity, then its request.
				if sid, err := pipeClientSID(server); err != nil || !sid.Equals(me) {
					t.Fatalf("pipeClientSID = %v, %v; want %v", sid, err, me)
				}
				if _, err := client.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				if err := readWithin(server, time.Second, func() error { _, err := io.ReadFull(server, b[:]); return err }); err != nil {
					t.Fatal(err)
				}
				if err := netdeadline.Set(server, server.SetDeadline, time.Time{}); err != nil {
					t.Fatal(err)
				}
			}
			c := &monitorConn{conn: server}
			watchCtx, watchCancel := context.WithCancel(context.Background())
			defer watchCancel()
			stop := c.readDuringWatch(watchCancel)
			time.Sleep(tc.pendingBefore)
			stopped := make(chan error, 1)
			go func() { stopped <- stop() }()
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatalf("stop = %v, want nil (the read only interrupted)", err)
				}
			case <-time.After(3 * time.Second):
				_ = server.Close() // ends the read so the goroutine returns
				t.Fatal("stop did not return within 3 s: the read deadline did not interrupt the pipe read")
			}
			if watchCtx.Err() != nil {
				t.Fatal("an interrupted read cancelled the watch")
			}
			if _, err := client.Write([]byte{7}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(server, b[:]); err != nil || b[0] != 7 {
				t.Fatalf("read after the watch = %v, %v", b, err)
			}
		})
	}
}

// The agent's watch, over an accepted pipe as the device service makes it, is
// answered: at once for a version that differs, empty after the watch timeout
// for the current one.
func TestWatchIsAnsweredOverAPipe(t *testing.T) {
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	accepted := make(chan *os.File, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			t.Error(err)
		}
		accepted <- conn
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := dialPipe(ctx, name, me)
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	if server == nil {
		t.FailNow()
	}

	h, keys := newStoreHolder(t)
	h.watchWait = 300 * time.Millisecond
	ref := anyKey(keys).Ref
	svc := &monitorService{keys: h, store: h, clock: newFakeClock(), log: t.Logf}
	served := make(chan struct{})
	go func() {
		defer close(served)
		defer server.Close()
		svc.serve(context.Background(), server)
	}()
	m := newMonitor(client)
	defer func() {
		_ = m.Close()
		<-served
	}()

	watch := func(what string, version []byte) []WatchedMaterial {
		t.Helper()
		type result struct {
			got []WatchedMaterial
			err error
		}
		done := make(chan result, 1)
		go func() {
			got, err := m.Watch([]WatchedDevice{{Device: ref.String(), Version: version}})
			done <- result{got, err}
		}()
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("%s: Watch = %v", what, r.err)
			}
			return r.got
		case <-time.After(5 * time.Second):
			_ = client.Close()
			t.Fatalf("%s: no answer within 5 s (the watch waits %v)", what, h.watchWait)
			return nil
		}
	}
	if got := watch("a stale version", make([]byte, 32)); len(got) != 1 {
		t.Fatalf("a stale version: %d changes, want 1", len(got))
	}
	if got := watch("the current version", currentVersion(t, h, ref)); len(got) != 0 {
		t.Fatalf("the current version: %d changes, want an empty answer", len(got))
	}
}
