//go:build linux || darwin

package launcher

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// serveStatus runs s.ServeStatus on a socket in a short temporary directory
// and returns its path.
func serveStatus(t *testing.T, s *Server) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lp-status-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "status.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeStatus(c, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServeStatus: %v", err)
		}
	})
	return path
}

// readRaw reads what the status endpoint at path writes, without the client's
// ownership check (the test's socket is not root's).
func readRaw(t *testing.T, path string) []byte {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// readReply is readRaw decoded.
func readReply(t *testing.T, path string) StatusReply {
	t.Helper()
	reply, err := decodeStatusReply(readRaw(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func waitFrame(t *testing.T, path string, want []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := readReply(t, path).Document
		if bytes.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("status endpoint = %q, want %q", got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The agent account publishes frames; the status endpoint serves the latest
// whole; a second publisher is refused while one is open; the frame is gone
// once the publisher closes; publishing takes no helper slot.
func TestStatusRelay(t *testing.T) {
	client, s := serve(t, uint32(os.Getuid()), nil)
	path := serveStatus(t, s)

	pub, err := client.OpenStatus(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteStatusFrame(pub, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	waitFrame(t, path, []byte(`{"v":1}`))
	if err := WriteStatusFrame(pub, []byte(`{"v":2}`)); err != nil {
		t.Fatal(err)
	}
	waitFrame(t, path, []byte(`{"v":2}`))
	if n := len(s.slots); n != 0 {
		t.Fatalf("a publisher holds %d helper slots, want 0", n)
	}

	var refused *RefusalError
	second, err := client.OpenStatus(ctx(t))
	if err == nil {
		_ = second.Close()
	}
	if !errors.As(err, &refused) || refused.Code != CodeBusy {
		_ = pub.Close()
		t.Fatalf("second publisher = %v, want %s", err, CodeBusy)
	}

	_ = pub.Close()
	waitFrame(t, path, nil)
	again, err := client.OpenStatus(ctx(t))
	if err != nil {
		t.Fatalf("a publisher after the first closed: %v", err)
	}
	_ = again.Close()
}

// A frame over MaxStatusFrame disconnects the publisher and drops its frame.
func TestStatusRelayRefusesAnOversizedFrame(t *testing.T) {
	client, s := serve(t, uint32(os.Getuid()), nil)
	path := serveStatus(t, s)
	pub, err := client.OpenStatus(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	if err := WriteStatusFrame(pub, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	waitFrame(t, path, []byte("ok"))
	hdr := []byte{0, 1, 0, 1} // 65537 bytes
	if _, err := pub.Write(hdr); err != nil {
		t.Fatal(err)
	}
	waitFrame(t, path, nil)
	if err := WriteStatusFrame(io.Discard, make([]byte, MaxStatusFrame+1)); !errors.Is(err, ErrStatusFrame) {
		t.Fatalf("WriteStatusFrame over the cap = %v, want ErrStatusFrame", err)
	}
}

// Only the agent account publishes.
func TestStatusPublisherMustBeTheAgent(t *testing.T) {
	client, _ := serve(t, uint32(os.Getuid())+1, nil)
	if _, err := client.OpenStatus(ctx(t)); err == nil {
		t.Fatal("a peer other than the agent account opened the status publication")
	}
}

// testProbe is the Probe of the status tests' servers.
func testProbe() Probe { return Probe{PAM: true, FullDiskAccess: FullDiskAccessGranted} }

// waitFacts waits until s has taken its first facts.
func waitFacts(t *testing.T, s *Server) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); s.status.currentFacts().CheckedAt.IsZero(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the launcher never took its facts")
		}
	}
}

// Root, the agent account and status group members read the document; only
// root and the agent account get the launcher's facts. Anyone else, an agent
// group member included, is closed without a byte.
func TestStatusReaderAuthorization(t *testing.T) {
	const agentUID, agentGID, statusGID = 450, 450, 452
	for _, c := range []struct {
		name         string
		uid          uint32
		gids         []uint32
		reads, facts bool
	}{
		{"root", 0, []uint32{0}, true, true},
		// Outside the status group, so only the uid admits it.
		{"agent account", agentUID, []uint32{20}, true, true},
		{"status group member", 501, []uint32{20, statusGID}, true, false},
		{"agent group member", 501, []uint32{20, agentGID}, false, false},
		{"other account", 501, []uint32{20, 12}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &Server{AgentUID: agentUID, StatusGID: statusGID, Probe: testProbe, Log: t.Logf}
			s.peerGroups = func(*net.UnixConn) (uint32, []uint32, error) { return c.uid, c.gids, nil }
			s.status.claim()
			s.status.set([]byte("doc"))
			path := serveStatus(t, s)
			waitFacts(t, s)
			raw := readRaw(t, path)
			if (len(raw) > 0) != c.reads {
				t.Fatalf("read %q, want a reply: %v", raw, c.reads)
			}
			reply, err := decodeStatusReply(raw)
			if err != nil {
				t.Fatal(err)
			}
			if c.reads && string(reply.Document) != "doc" {
				t.Fatalf("document %q, want doc", reply.Document)
			}
			if (reply.Facts != nil) != c.facts {
				t.Fatalf("facts %+v, want facts: %v", reply.Facts, c.facts)
			}
			if c.facts && (!reflect.DeepEqual(reply.Facts.Probe, testProbe()) || reply.Facts.CheckedAt.IsZero()) {
				t.Fatalf("facts %+v, want the probe with its time", reply.Facts)
			}
		})
	}
}

// An authorized reader gets the facts while no document is published.
func TestStatusReplyFactsWithoutADocument(t *testing.T) {
	s := &Server{AgentUID: 450, StatusGID: 452, Probe: testProbe, Log: t.Logf}
	s.peerGroups = func(*net.UnixConn) (uint32, []uint32, error) { return 0, []uint32{0}, nil }
	path := serveStatus(t, s)
	waitFacts(t, s)
	reply := readReply(t, path)
	if reply.Document != nil || reply.Facts == nil || !reflect.DeepEqual(reply.Facts.Probe, testProbe()) {
		t.Fatalf("reply %+v, want the facts and no document", reply)
	}
}

// The facts are taken at start, on each refresh tick and when marked stale,
// never by a read.
func TestStatusFactsRefresh(t *testing.T) {
	var probes atomic.Int32
	ticks := make(chan time.Time)
	s := &Server{AgentUID: 450, StatusGID: 452, Log: t.Logf, Probe: func() Probe {
		probes.Add(1)
		return testProbe()
	}}
	s.peerGroups = func(*net.UnixConn) (uint32, []uint32, error) { return 0, []uint32{0}, nil }
	s.status.ticker = func(d time.Duration) (<-chan time.Time, func()) {
		if d != FactsRefresh {
			t.Errorf("refresh interval %v, want %v", d, FactsRefresh)
		}
		return ticks, func() {}
	}
	var clock atomic.Int64
	s.status.now = func() time.Time { return time.Unix(clock.Add(1), 0) }
	path := serveStatus(t, s)
	waitProbes := func(want int32) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); probes.Load() < want || s.status.currentFacts().CheckedAt.Unix() < int64(want); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d probes, want %d", probes.Load(), want)
			}
		}
	}
	waitProbes(1)
	for range 3 {
		if got := readReply(t, path).Facts.CheckedAt; !got.Equal(time.Unix(1, 0)) {
			t.Fatalf("a read got facts of %v, want those of the first probe", got)
		}
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("%d probes after three reads, want 1", n)
	}
	ticks <- time.Now()
	waitProbes(2)
	s.status.markStale()
	waitProbes(3)
	if got := readReply(t, path).Facts.CheckedAt; !got.Equal(time.Unix(3, 0)) {
		t.Fatalf("facts of %v after the stale mark, want %v", got, time.Unix(3, 0))
	}
}

// Each reply with facts reads Full Disk Access once, so a grant or a
// revocation shows at the next read without waiting for a refresh.
func TestStatusReadsFullDiskAccessPerReply(t *testing.T) {
	var reads atomic.Int32
	var fda atomic.Value
	fda.Store(FullDiskAccessDenied)
	s := &Server{AgentUID: 450, StatusGID: 452, Probe: testProbe, Log: t.Logf,
		FullDiskAccess: func() string { reads.Add(1); return fda.Load().(string) }}
	s.peerGroups = func(*net.UnixConn) (uint32, []uint32, error) { return 0, []uint32{0}, nil }
	path := serveStatus(t, s)
	waitFacts(t, s)
	for i, want := range []string{FullDiskAccessDenied, FullDiskAccessGranted} {
		fda.Store(want)
		if got := readReply(t, path).Facts.Probe.FullDiskAccess; got != want {
			t.Fatalf("read %d: Full Disk Access %q, want %q", i, got, want)
		}
		if n := reads.Load(); n != int32(i+1) {
			t.Fatalf("%d Full Disk Access reads after %d replies, want one each", n, i+1)
		}
	}
}

// A reply of another version is ErrStatusVersion; a truncated or oversized
// one is refused; an empty one is a refused reader's.
func TestDecodeStatusReply(t *testing.T) {
	facts := &StatusFacts{Probe: testProbe(), CheckedAt: time.Unix(7, 0).UTC()}
	raw, err := encodeStatusReply(facts, []byte("doc"))
	must(t, err)
	reply, err := decodeStatusReply(raw)
	if err != nil || string(reply.Document) != "doc" || !reflect.DeepEqual(*reply.Facts, *facts) {
		t.Fatalf("round trip = %+v, %v", reply, err)
	}
	other := bytes.Clone(raw)
	other[1] = StatusReplyVersion + 1
	if _, err := decodeStatusReply(other); !errors.Is(err, ErrStatusVersion) {
		t.Fatalf("another version = %v, want ErrStatusVersion", err)
	}
	// Every unreadable reply carries AG190 for the status output.
	for name, bad := range map[string][]byte{"truncated header": raw[:3], "truncated facts": raw[:statusReplyHeader+2], "one byte": raw[:1]} {
		_, err := decodeStatusReply(bad)
		if c, ok := errors.AsType[*errcode.Error](err); !ok || c.Code != errcode.StatusFrame {
			t.Fatalf("%s = %v, want AG190", name, err)
		}
	}
	if reply, err := decodeStatusReply(nil); err != nil || reply.Facts != nil || reply.Document != nil {
		t.Fatalf("empty reply = %+v, %v; want nothing", reply, err)
	}
	if _, err := encodeStatusReply(&StatusFacts{Probe: Probe{FullDiskAccess: string(make([]byte, maxStatusFacts))}}, nil); err == nil {
		t.Fatal("facts over the cap were encoded")
	}
	if _, err := encodeStatusReply(nil, make([]byte, MaxStatusFrame+1)); err == nil {
		t.Fatal("a document over the cap was encoded")
	}
}

// A peer credential cut at peerGroupsMax without the status group is decided
// by GroupMember; a shorter one is complete and GroupMember is not asked.
func TestStatusReaderBeyondTheCredentialGroups(t *testing.T) {
	const agentUID, agentGID = 450, 450
	full := make([]uint32, min(peerGroupsMax, 64))
	for i := range full {
		full[i] = uint32(1000 + i)
	}
	for _, c := range []struct {
		name   string
		gids   []uint32
		member bool
		reads  bool
		asked  bool
	}{
		{"listed beyond a full credential", full, true, true, true},
		{"not listed beyond a full credential", full, false, false, true},
		{"short credential", []uint32{20, 12}, true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if len(c.gids) < peerGroupsMax && c.asked {
				t.Skip("this platform's credential lists every group")
			}
			var asked atomic.Bool
			s := &Server{AgentUID: agentUID, StatusGID: agentGID, Probe: testProbe, Log: t.Logf,
				GroupMember: func(uid, gid uint32) (bool, error) {
					asked.Store(true)
					return uid == 501 && gid == agentGID && c.member, nil
				}}
			s.peerGroups = func(*net.UnixConn) (uint32, []uint32, error) { return 501, c.gids, nil }
			s.status.claim()
			s.status.set([]byte("doc"))
			got := readRaw(t, serveStatus(t, s))
			if (len(got) > 0) != c.reads || asked.Load() != c.asked {
				t.Fatalf("read %q, asked %v; want a document %v, asked %v", got, asked.Load(), c.reads, c.asked)
			}
		})
	}
}

// At most maxStatusReaders are served at once.
func TestStatusReaderCap(t *testing.T) {
	var r statusRelay
	for range maxStatusReaders {
		if !r.enterReader() {
			t.Fatal("a reader under the cap was refused")
		}
	}
	if r.enterReader() {
		t.Fatal("a reader over the cap was admitted")
	}
	r.leaveReader()
	if !r.enterReader() {
		t.Fatal("a reader after one left was refused")
	}
}

// A reader over the cap is closed at accept without a byte, though it is
// authorized and a document is held.
func TestStatusReaderCapAtAccept(t *testing.T) {
	s := &Server{AgentUID: 450, StatusGID: 450, Probe: testProbe, Log: t.Logf}
	s.peerGroups = func(*net.UnixConn) (uint32, []uint32, error) { return 0, []uint32{0}, nil }
	s.status.claim()
	s.status.set([]byte("doc"))
	path := serveStatus(t, s)
	if got := readReply(t, path).Document; string(got) != "doc" {
		t.Fatalf("under the cap read %q, want doc", got)
	}
	// The first reader's slot is released after its connection closes; set
	// the cap only once it has been, or the release lowers it again.
	for deadline := time.Now().Add(5 * time.Second); s.status.readers.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first reader's slot was never released")
		}
	}
	s.status.readers.Store(maxStatusReaders)
	if got := readRaw(t, path); len(got) != 0 {
		t.Fatalf("over the cap read %q, want nothing", got)
	}
}

// A reader that never reads cannot hold its writer past statusWriteTimeout.
func TestStatusWriteDeadline(t *testing.T) {
	var r statusRelay
	r.claim()
	r.set(bytes.Repeat([]byte("x"), MaxStatusFrame))
	server, client := net.Pipe() // nobody reads client
	defer client.Close()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- r.writeTo(server, true) }()
	select {
	case err := <-done:
		if err == nil || time.Since(start) < statusWriteTimeout {
			t.Fatalf("writeTo = %v after %v, want a deadline error after %v", err, time.Since(start), statusWriteTimeout)
		}
	case <-time.After(statusWriteTimeout + 5*time.Second):
		t.Fatal("writeTo blocked past its deadline")
	}
}

// ReadStatus refuses an answer over MaxStatusFrame.
func TestReadStatusRefusesAnOversizedAnswer(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lp-big-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "status.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	must(t, os.Chmod(path, 0o660))
	prevPath, prevIDs := statusSocket, statusTrustedIDs
	gid := socketGroup(t)
	statusSocket = path
	statusTrustedIDs = func() (uint32, uint32, error) { return uint32(os.Getuid()), gid, nil }
	t.Cleanup(func() { statusSocket, statusTrustedIDs = prevPath, prevIDs })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write(make([]byte, MaxStatusReply+1))
	}()
	if _, err := ReadStatus(ctx(t)); !errors.Is(err, ErrStatusFrame) {
		t.Fatalf("ReadStatus of %d bytes = %v, want ErrStatusFrame", MaxStatusReply+1, err)
	}
}

// checkStatusSocket accepts only a socket, not a link, of the trusted owner
// and status group with mode 0660 or narrower, in a directory of the trusted
// owner that group and others cannot write.
func TestStatusClientTrust(t *testing.T) {
	// A socket takes its directory's group on macOS, so the trusted group is
	// read from one made the same way.
	uid, gid := uint32(os.Getuid()), socketGroup(t)
	prev := statusTrustedIDs
	statusTrustedIDs = func() (uint32, uint32, error) { return uid, gid, nil }
	t.Cleanup(func() { statusTrustedIDs = prev })

	setup := func(t *testing.T) (dir, path string) {
		dir, err := os.MkdirTemp("/tmp", "lp-trust-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(dir, "status.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		ln.SetUnlinkOnClose(false)
		t.Cleanup(func() { ln.Close() })
		if err := os.Chmod(path, 0o660); err != nil {
			t.Fatal(err)
		}
		return dir, path
	}

	_, path := setup(t)
	if err := checkStatusSocket(path); err != nil {
		t.Fatalf("a trusted socket was refused: %v", err)
	}
	for name, spoil := range map[string]func(t *testing.T, dir, path string) string{
		"mode wider than 0660": func(t *testing.T, _, path string) string { must(t, os.Chmod(path, 0o666)); return path },
		"another group": func(t *testing.T, _, path string) string {
			statusTrustedIDs = func() (uint32, uint32, error) { return uid, gid + 1, nil }
			t.Cleanup(func() { statusTrustedIDs = func() (uint32, uint32, error) { return uid, gid, nil } })
			return path
		},
		"another owner": func(t *testing.T, _, path string) string {
			statusTrustedIDs = func() (uint32, uint32, error) { return uid + 1, gid, nil }
			t.Cleanup(func() { statusTrustedIDs = func() (uint32, uint32, error) { return uid, gid, nil } })
			return path
		},
		"a link": func(t *testing.T, dir, path string) string {
			link := filepath.Join(dir, "link.sock")
			must(t, os.Symlink(path, link))
			return link
		},
		"not a socket": func(t *testing.T, dir, _ string) string {
			file := filepath.Join(dir, "file.sock")
			must(t, os.WriteFile(file, nil, 0o660))
			return file
		},
		"group-writable directory": func(t *testing.T, dir, path string) string { must(t, os.Chmod(dir, 0o775)); return path },
	} {
		t.Run(name, func(t *testing.T) {
			dir, path := setup(t)
			if err := checkStatusSocket(spoil(t, dir, path)); !errors.Is(err, ErrStatusUntrusted) {
				t.Fatalf("checkStatusSocket = %v, want ErrStatusUntrusted", err)
			}
		})
	}

	// A reader that may not search the endpoint's directory, as a non-member
	// under a 0750 root:localport directory, is denied rather than told the
	// launcher is down.
	t.Run("directory not searchable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root searches any directory")
		}
		dir, path := setup(t)
		must(t, os.Chmod(dir, 0))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		if err := checkStatusSocket(path); !errors.Is(err, ErrStatusDenied) {
			t.Fatalf("checkStatusSocket = %v, want ErrStatusDenied", err)
		}
	})

	// With no agent group the service was never installed: unavailable.
	t.Run("no agent group", func(t *testing.T) {
		_, path := setup(t)
		statusTrustedIDs = func() (uint32, uint32, error) { return 0, 0, security.ErrGroupMissing }
		t.Cleanup(func() { statusTrustedIDs = func() (uint32, uint32, error) { return uid, gid, nil } })
		if err := checkStatusSocket(path); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("checkStatusSocket = %v, want ErrUnavailable", err)
		}
	})
}

// A reader the socket's mode shuts out is denied rather than told the
// launcher is down.
func TestReadStatusDeniedBySocketMode(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects to any socket")
	}
	dir, err := os.MkdirTemp("/tmp", "lp-deny-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o755))
	path := filepath.Join(dir, "status.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	must(t, err)
	defer ln.Close()
	// Mode 0 passes the trust check (no wider than 0660) and refuses connect
	// to this owner as 0660 refuses a non-member.
	must(t, os.Chmod(path, 0))
	prevPath, prevIDs := statusSocket, statusTrustedIDs
	gid := socketGroup(t)
	statusSocket = path
	statusTrustedIDs = func() (uint32, uint32, error) { return uint32(os.Getuid()), gid, nil }
	t.Cleanup(func() { statusSocket, statusTrustedIDs = prevPath, prevIDs })
	if _, err := ReadStatus(ctx(t)); !errors.Is(err, ErrStatusDenied) {
		t.Fatalf("ReadStatus = %v, want ErrStatusDenied", err)
	}
}

// socketGroup is the group a socket made under /tmp gets.
func socketGroup(t *testing.T) uint32 {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lp-gid-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Gid
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// fakeStatusEndpoint serves answer to each reader of a socket at a fresh
// path that checkStatusSocket trusts, and returns the path.
func fakeStatusEndpoint(t *testing.T, answer []byte) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lp-hand-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o755))
	path := filepath.Join(dir, "status.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	must(t, err)
	t.Cleanup(func() { ln.Close() })
	must(t, os.Chmod(path, 0o660))
	prevPath, prevIDs := statusSocket, statusTrustedIDs
	gid := socketGroup(t)
	statusSocket = path
	statusTrustedIDs = func() (uint32, uint32, error) { return uint32(os.Getuid()), gid, nil }
	t.Cleanup(func() { statusSocket, statusTrustedIDs = prevPath, prevIDs })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write(answer)
			conn.Close()
		}
	}()
	return path
}

// A connection DialStatus opened carries the document to whoever holds the
// descriptor, after the socket's mode has shut every new reader out: root
// hands it to the agent account, which the mode refuses.
func TestDialStatusHandsTheDocumentOver(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects to any socket")
	}
	answer, err := encodeStatusReply(nil, []byte("document"))
	must(t, err)
	path := fakeStatusEndpoint(t, answer)
	f, err := DialStatus(ctx(t))
	must(t, err)
	must(t, os.Chmod(path, 0))
	if _, err := ReadStatus(ctx(t)); !errors.Is(err, ErrStatusDenied) {
		t.Fatalf("a new reader after the mode changed: %v, want ErrStatusDenied", err)
	}
	reply, err := ReadStatusFrom(f)
	if err != nil || string(reply.Document) != "document" {
		t.Fatalf("ReadStatusFrom = %+v, %v; want the document", reply, err)
	}
}

// ReadStatusFrom keeps ReadStatus's size limit.
func TestReadStatusFromRefusesAnOversizedAnswer(t *testing.T) {
	fakeStatusEndpoint(t, make([]byte, MaxStatusReply+1))
	f, err := DialStatus(ctx(t))
	must(t, err)
	if _, err := ReadStatusFrom(f); !errors.Is(err, ErrStatusFrame) {
		t.Fatalf("ReadStatusFrom of %d bytes = %v, want ErrStatusFrame", MaxStatusReply+1, err)
	}
}

// ReadStatus reports a reply of another version as ErrStatusVersion.
func TestReadStatusRefusesAnotherVersion(t *testing.T) {
	fakeStatusEndpoint(t, []byte{0, StatusReplyVersion + 1, 0, 0})
	if _, err := ReadStatus(ctx(t)); !errors.Is(err, ErrStatusVersion) {
		t.Fatalf("ReadStatus of another version = %v, want ErrStatusVersion", err)
	}
}
