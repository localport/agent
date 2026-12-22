//go:build linux || darwin

package launcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/ports"
	"github.com/localport/agent/internal/sessioncert"
)

// TestMain runs this test binary as a fake helper when the launcher starts it
// with the helper's argv: it answers started, writes one data frame and an
// exit frame on the channel, and exits.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == HelperMode {
		os.Exit(fakeHelper())
	}
	// The argv an unprivileged run's in-process launcher gives its helper.
	if len(os.Args) == 3 && os.Args[1] == "__session" && os.Args[2] == "helper" {
		os.Exit(fakeHelper())
	}
	os.Exit(m.Run())
}

func fakeHelper() int {
	channel, control := os.NewFile(3, "channel"), os.NewFile(4, "control")
	req, err := ReadHelperRequest(control)
	if err != nil {
		return 1
	}
	switch req.Login {
	case "refuse":
		_ = WriteHelperReply(control, HelperReply{Refused: CodeAccountRefused})
		return 1
	case "slow-refuse":
		// A lookup or PAM account step slower than the request read bound
		// its test sets (300 ms).
		time.Sleep(time.Second)
		_ = WriteHelperReply(control, HelperReply{Refused: CodeAccountRefused})
		return 1
	case "granted":
		// A granted session runs until the launcher's End, then reports it
		// as the real helper does: an end frame as its last frame.
		if req.FullDiskAccess != FullDiskAccessGranted || WriteHelperReply(control, HelperReply{Started: true}) != nil {
			return 1
		}
		// The peer's close ends it, as the real helper's hang-up path does,
		// so a test that fails before the End does not hang in cleanup.
		go func() {
			_, _ = io.Copy(io.Discard, channel)
			os.Exit(1)
		}()
		reason, err := ReadHelperEnd(control)
		if err != nil {
			return 1
		}
		_ = WriteFrame(channel, Frame{Type: FrameEnd, Data: []byte(reason)})
		return 0
	}
	if err := WriteHelperReply(control, HelperReply{Started: true}); err != nil {
		return 1
	}
	_ = WriteFrame(channel, Frame{Type: FrameData, Data: []byte(req.Login + " " + req.Term)})
	_ = WriteFrame(channel, Frame{Type: FrameExit, Code: 7})
	return 0
}

const testDevice = "01kpq7x2abcd34/device/tun12345.gw-01"

func testConfig(t *testing.T, d config.LocalDevice) func() (*config.LocalConfig, error) {
	t.Helper()
	ref, err := identity.ParseDeviceRef(testDevice)
	if err != nil {
		t.Fatal(err)
	}
	d.Identity = ref
	return func() (*config.LocalConfig, error) { return &config.LocalConfig{Devices: []config.LocalDevice{d}}, nil }
}

// serve runs a launcher for uid on a fresh socket and returns its client;
// each edit adjusts the server before it serves.
func serve(t *testing.T, uid uint32, load func() (*config.LocalConfig, error), edits ...func(*Server)) (Client, *Server) {
	t.Helper()
	// macOS bounds a socket path at 104 bytes; t.TempDir is too deep.
	dir, err := os.MkdirTemp("/tmp", "lp-launcher-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		AgentUID: uid, SessionAccount: SessionAccount, LoadConfig: load, HelperPath: exe,
		Probe: func() Probe { return Probe{PAM: true, FullDiskAccess: FullDiskAccessDenied} },
		Log:   t.Logf,
	}
	for _, edit := range edits {
		edit(s)
	}
	// Set before Serve, which keeps it, so admitted can register admissions
	// without racing the serving goroutine. A start needs one: give such a
	// server keys (withKeys).
	s.monitor = serverMonitor(s.Keys, s.Holder, s.requestTimeout, s.Log)
	// Likewise the pending slots, which the pending cap tests count.
	s.pending = newPendingSlots()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		s.wg.Wait()
	})
	return Client{Path: path}, s
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func terminalRequest(login string) Request {
	return Request{Kind: KindTerminal, Device: testDevice, Login: login, Cols: 80, Rows: 24, Term: "xterm-256color", Context: testContextName}
}

// admitted registers an admission on s's monitor for req's login that allows
// every helper kind, and returns req naming it.
func admitted(s *Server, req Request) Request {
	req.Context = s.monitor.admit(&sessioncert.Admission{Kind: "ssh", Login: req.Login,
		Files: sessioncert.FilesAccess{Download: true, Upload: true}, ForwardLocal: true}, req.Device)
	return req
}

func TestProbeAnswersTheAgentAccount(t *testing.T) {
	c, _ := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{}))
	p, err := c.Probe(ctx(t))
	if err != nil || !p.PAM || p.FullDiskAccess != FullDiskAccessDenied {
		t.Fatalf("Probe = %+v, %v", p, err)
	}
}

// A peer whose uid is not the agent account gets no answer at all.
func TestPeerOtherThanTheAgentAccountIsRefused(t *testing.T) {
	c, _ := serve(t, uint32(os.Getuid())+1, testConfig(t, config.LocalDevice{}))
	if _, err := c.Probe(ctx(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Probe from another uid = %v, want ErrUnavailable", err)
	}
}

// openFDs counts this process's open descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// A request with more than one descriptor is refused as a bad request before
// the config is read or anything starts; every received descriptor is closed.
func TestRequestWithTwoDescriptorsIsRefused(t *testing.T) {
	c, _ := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}}))
	conn, err := c.dial(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	a, b, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	req := terminalRequest("pi")
	req.V = Version
	msg, err := encode(req)
	if err != nil {
		t.Fatal(err)
	}
	before := openFDs(t)
	if _, _, err := conn.WriteMsgUnix(msg, unix.UnixRights(int(a.Fd()), int(b.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	resp, err := readResponse(conn)
	if err != nil || resp.Refused == nil || resp.Refused.Code != CodeBadRequest {
		t.Fatalf("response %+v, %v; want refused %s", resp, err, CodeBadRequest)
	}
	// The server shares this process: descriptors it received and kept
	// would show here.
	if after := openFDs(t); after > before {
		t.Fatalf("open descriptors %d after the refusal, %d before: the received ones leaked", after, before)
	}
}

func TestStartRelaysTheHelpersChannel(t *testing.T) {
	c, s := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}}), withKeys(&testKeys{}))
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	sess, err := c.Start(ctx(t), admitted(s, terminalRequest("pi")), theirs)
	theirs.Close()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer sess.Close()
	if len(sess.ID) != 32 {
		t.Fatalf("session id %q", sess.ID)
	}
	_ = ours.SetDeadline(time.Now().Add(10 * time.Second))
	fr := NewFrameReader(ours)
	f, err := fr.ReadFrame()
	if err != nil || f.Type != FrameData || string(f.Data) != "pi xterm-256color" {
		t.Fatalf("first frame %+v, %v", f, err)
	}
	if f, err = fr.ReadFrame(); err != nil || f.Type != FrameExit || f.Code != 7 {
		t.Fatalf("second frame %+v, %v", f, err)
	}
	if resp, err := readResponse(sess.conn); err != nil || resp.Exit == nil || resp.Exit.Status != 0 {
		t.Fatalf("exit report = %+v, %v", resp, err)
	}
}

// startOn starts req on a fresh session channel and returns the agent's end.
func startOn(t *testing.T, c Client, req Request) (*Session, *os.File) {
	t.Helper()
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ours.Close() })
	sess, err := c.Start(ctx(t), req, theirs)
	theirs.Close()
	if err != nil {
		t.Fatalf("Start %s: %v", req.Kind, err)
	}
	t.Cleanup(func() { sess.Close() })
	return sess, ours
}

// fakeTicks makes a revocation whose interval ticks the test sends.
func fakeTicks(s *Server, ticks chan time.Time) *revocation {
	r := newRevocation(s.FullDiskAccess, s.Log)
	r.ticker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} }
	s.revoke = r
	return r
}

// The launcher re-reads Full Disk Access while granted sessions run: granted
// and unknown readings end nothing, a denied reading ends every granted
// session with full_disk_access_revoked, and the watcher stops once they are
// gone. Each response carries the reading taken for its request. A forward
// session is never enrolled: a denied reading does not end it.
func TestRevocationEndsGrantedSessions(t *testing.T) {
	var reading atomic.Value
	reading.Store(FullDiskAccessGranted)
	var watching atomic.Bool
	reads := make(chan string, 1)
	ticks := make(chan time.Time)
	var r *revocation
	var ends atomic.Int32
	c, srv := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal, config.CapabilityFiles, config.CapabilityForwarding}, Logins: []string{"granted"}}),
		func(s *Server) {
			s.FullDiskAccess = func() string {
				v := reading.Load().(string)
				if watching.Load() {
					reads <- v
				}
				return v
			}
			r = fakeTicks(s, ticks)
			end := r.end
			r.end = func() { ends.Add(1); end() }
		}, withKeys(&testKeys{}))
	exec := Request{Kind: KindExec, Device: testDevice, Login: "granted", Command: "id"}
	var channels []*os.File
	sftp := Request{Kind: KindSFTP, Device: testDevice, Login: "granted"}
	for _, req := range []Request{terminalRequest("granted"), exec, sftp} {
		sess, ch := startOn(t, c, admitted(srv, req))
		if sess.FullDiskAccess != FullDiskAccessGranted {
			t.Fatalf("%s started with reading %q", req.Kind, sess.FullDiskAccess)
		}
		channels = append(channels, ch)
	}
	forward, forwardCh := startOn(t, c, admitted(srv, Request{Kind: KindForward, Device: testDevice, Login: "granted"}))
	if forward.FullDiskAccess != FullDiskAccessGranted {
		t.Fatalf("forward started with reading %q", forward.FullDiskAccess)
	}
	watching.Store(true)
	// A tick is handled once the next one is taken: the ticks are unbuffered.
	tick := func(want string) {
		t.Helper()
		select {
		case ticks <- time.Now():
		case <-time.After(10 * time.Second):
			t.Fatal("the watcher took no tick")
		}
		if got := <-reads; got != want {
			t.Fatalf("watcher read %q, want %q", got, want)
		}
	}
	tick(FullDiskAccessGranted)
	reading.Store(FullDiskAccessUnknown)
	tick(FullDiskAccessUnknown)
	tick(FullDiskAccessUnknown)
	if n := ends.Load(); n != 0 {
		t.Fatalf("granted and unknown readings ended sessions %d times", n)
	}
	reading.Store(FullDiskAccessDenied)
	tick(FullDiskAccessDenied)
	for i, ch := range channels {
		_ = ch.SetDeadline(time.Now().Add(10 * time.Second))
		fr := NewFrameReader(ch)
		if f, err := fr.ReadFrame(); err != nil || f.Type != FrameEnd || string(f.Data) != EndFullDiskAccessRevoked {
			t.Fatalf("session %d: first frame %+v, %v; want the revoked end", i, f, err)
		}
		if f, err := fr.ReadFrame(); !errors.Is(err, io.EOF) {
			t.Fatalf("session %d: frame %+v, %v after the end; want the channel's EOF", i, f, err)
		}
	}
	_ = forwardCh.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if f, err := NewFrameReader(forwardCh).ReadFrame(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("forward session after the denied reading: frame %+v, %v; want no frame", f, err)
	}
	stopped := make(chan struct{})
	go func() { r.watchers.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the watcher still runs with no granted session")
	}
}

// Every config refusal comes before a helper starts, with its typed code.
func TestStartRefusesWhatTheConfigDoesNotEnable(t *testing.T) {
	terminal := []config.Capability{config.CapabilityTerminal}
	for _, tc := range []struct {
		name   string
		device config.LocalDevice
		req    Request
		code   string
	}{
		{"login not listed", config.LocalDevice{Enable: terminal, Logins: []string{"pi"}}, terminalRequest("root"), CodeLoginNotEnabled},
		{"kind not enabled", config.LocalDevice{Enable: []config.Capability{config.CapabilityFiles}, Logins: []string{"pi"}}, terminalRequest("pi"), CodeKindNotEnabled},
		{"unknown device", config.LocalDevice{Enable: terminal, Logins: []string{"pi"}}, func() Request {
			r := terminalRequest("pi")
			r.Device = "01kpq7x2abcd34/device/tun12345.other"
			return r
		}(), CodeDeviceUnknown},
		{"session_account takes only the session account", config.LocalDevice{Enable: terminal, SessionAccount: true}, terminalRequest("pi"), CodeLoginNotEnabled},
		{"session_account refuses the agent account", config.LocalDevice{Enable: terminal, SessionAccount: true}, terminalRequest(AgentAccount), CodeLoginNotEnabled},
		{"the session account is no device's own login", config.LocalDevice{Enable: terminal, Logins: []string{SessionAccount}}, terminalRequest(SessionAccount), CodeLoginNotEnabled},
		{"helper refusal", config.LocalDevice{Enable: terminal, Logins: []string{"refuse"}}, terminalRequest("refuse"), CodeAccountRefused},
		{"helper refusal after the request read bound", config.LocalDevice{Enable: terminal, Logins: []string{"slow-refuse"}}, terminalRequest("slow-refuse"), CodeAccountRefused},
		// The admission checks come first: these devices allow the start.
		{"no admission of that name", config.LocalDevice{Enable: terminal, Logins: []string{"pi"}}, terminalRequest("pi"), CodeContextUnknown},
		{"admitted for another login", config.LocalDevice{Enable: terminal, Logins: []string{"pi"}}, terminalRequest("pi"), CodeNotAdmitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The slow helper (fakeHelper) answers 1 s after the request,
			// past this request read bound.
			c, s := serve(t, uint32(os.Getuid()), testConfig(t, tc.device), withKeys(&testKeys{}),
				func(s *Server) { s.requestTimeout = 300 * time.Millisecond })
			ours, theirs, err := SocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer ours.Close()
			req := tc.req
			switch tc.code {
			case CodeContextUnknown:
			case CodeNotAdmitted:
				req.Context = admitted(s, terminalRequest("bob")).Context
			default:
				req = admitted(s, req)
			}
			_, err = c.Start(ctx(t), req, theirs)
			theirs.Close()
			if got := CodeOf(err); got != tc.code {
				t.Fatalf("Start = %v, want code %s", err, tc.code)
			}
		})
	}
}

func TestSessionAccountDeviceStartsTheSessionAccount(t *testing.T) {
	s := &Server{SessionAccount: SessionAccount, LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, SessionAccount: true})}
	h, err := s.authorize(terminalRequest(SessionAccount), "")
	if err != nil || !h.SessionAccount || h.Login != SessionAccount {
		t.Fatalf("authorize = %+v, %v", h, err)
	}
}

// The agent-host launcher has no session account (newServer sets it to ""),
// so a session_account device starts nothing, even for the account's name.
func TestSessionAccountDeviceRefusedWithoutASessionAccount(t *testing.T) {
	s := &Server{SessionAccount: "", LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, SessionAccount: true})}
	for _, login := range []string{SessionAccount, ""} {
		if _, err := s.authorize(terminalRequest(login), ""); CodeOf(err) != CodeLoginNotEnabled {
			t.Errorf("authorize(%q) = %v, want %s", login, err, CodeLoginNotEnabled)
		}
	}
}

// A device whose entry identity remove marked removing is served no session:
// the helper refuses it as an unknown device, as one gone from the config.
func TestDeviceBeingRemovedIsRefused(t *testing.T) {
	device := config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"bob"}}
	if _, err := (&Server{LoadConfig: testConfig(t, device)}).authorize(terminalRequest("bob"), ""); err != nil {
		t.Fatalf("authorize before the mark = %v, want it allowed", err)
	}
	device.Removing = true
	if _, err := (&Server{LoadConfig: testConfig(t, device)}).authorize(terminalRequest("bob"), ""); CodeOf(err) != CodeDeviceUnknown {
		t.Fatalf("authorize of a device being removed = %v, want %s", err, CodeDeviceUnknown)
	}
}

// A session-account session runs only when the session account passes its
// shape check at that start: a failed check (an account added to another
// group) or a server without the check refuses it session_account_unsafe.
func TestSessionAccountCheckedAtEachStart(t *testing.T) {
	unsafe := errcode.New(errcode.SystemAccountUnsafe).With(nil, SessionAccount+": it is a member of wheel")
	for _, tc := range []struct {
		name  string
		check func(context.Context) error
		code  string
	}{
		{"own group only", func(context.Context) error { return nil }, ""},
		{"member of another group", func(context.Context) error { return unsafe }, CodeSessionAccountUnsafe},
		{"no check configured", nil, CodeSessionAccountUnsafe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, SessionAccount: true}
			c, s := serve(t, uint32(os.Getuid()), testConfig(t, device), withKeys(&testKeys{}),
				func(s *Server) { s.CheckSessionAccount = tc.check })
			ours, theirs, err := SocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer ours.Close()
			sess, err := c.Start(ctx(t), admitted(s, terminalRequest(SessionAccount)), theirs)
			theirs.Close()
			if tc.code == "" {
				if err != nil {
					t.Fatalf("Start with the account in shape = %v", err)
				}
				_ = sess.Close()
				return
			}
			if got := CodeOf(err); got != tc.code {
				t.Fatalf("Start = %v, want code %s", err, tc.code)
			}
		})
	}
}

// A session starts only when its PAM service (PAMServiceFor) is defined; a
// missing one is refused pam_service_missing, naming the service, before a
// helper starts. A server without the check (no PAM, host mode) starts it.
func TestPAMServiceCheckedAtEachStart(t *testing.T) {
	missing := errcode.New(errcode.PAMServiceMissing).With(nil, "not defined")
	for _, tc := range []struct {
		name           string
		sessionAccount bool
		check          func(string) error
		code           string
	}{
		{"defined", false, func(string) error { return nil }, ""},
		{"missing", false, func(string) error { return missing }, CodePAMServiceMissing},
		{"session account, missing", true, func(string) error { return missing }, CodePAMServiceMissing},
		{"no check configured", false, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The check runs on the server's goroutine; a channel orders its
			// report before the test reads it.
			asked := make(chan string, 4)
			check := tc.check
			if check != nil {
				check = func(service string) error { asked <- service; return tc.check(service) }
			}
			device := config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, SessionAccount: tc.sessionAccount}
			if !tc.sessionAccount {
				device.Logins = []string{"pi"}
			}
			c, s := serve(t, uint32(os.Getuid()), testConfig(t, device), withKeys(&testKeys{}),
				func(s *Server) {
					s.CheckSessionAccount = func(context.Context) error { return nil }
					s.CheckPAMService = check
				})
			ours, theirs, err := SocketPair()
			if err != nil {
				t.Fatal(err)
			}
			defer ours.Close()
			login := SessionAccount
			if !tc.sessionAccount {
				login = "pi"
			}
			sess, err := c.Start(ctx(t), admitted(s, terminalRequest(login)), theirs)
			theirs.Close()
			if check != nil {
				want := PAMServiceFor(runtime.GOOS, tc.sessionAccount)
				select {
				case got := <-asked:
					if got != want {
						t.Fatalf("checked service %q, want %q", got, want)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("the PAM service %q was not checked", want)
				}
				select {
				case again := <-asked:
					t.Fatalf("the PAM service was checked again (%q), want one check per start", again)
				default:
				}
			}
			if tc.code == "" {
				if err != nil {
					t.Fatalf("Start = %v, want the session", err)
				}
				_ = sess.Close()
				return
			}
			if got := CodeOf(err); got != tc.code {
				t.Fatalf("Start = %v, want code %s", err, tc.code)
			}
		})
	}
}

// The session account check runs inside a helper slot: with every slot held,
// a session-account start is refused busy without running the check, so
// concurrent requests cannot run more checks than there are slots.
func TestSessionAccountCheckRunsInsideAHelperSlot(t *testing.T) {
	var checks atomic.Int32
	full := make(chan struct{}, 1)
	full <- struct{}{}
	device := config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, SessionAccount: true}
	c, s := serve(t, uint32(os.Getuid()), testConfig(t, device), withKeys(&testKeys{}), func(s *Server) {
		s.slots = full
		s.CheckSessionAccount = func(context.Context) error { checks.Add(1); return nil }
	})
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	_, err = c.Start(ctx(t), admitted(s, terminalRequest(SessionAccount)), theirs)
	theirs.Close()
	if CodeOf(err) != CodeBusy || checks.Load() != 0 {
		t.Fatalf("Start with every helper slot held = %v after %d checks, want %s and no check", err, checks.Load(), CodeBusy)
	}
}

// A file session needs files enabled, not terminal, and is confined to the
// device's files_root; a terminal session needs terminal.
func TestAuthorizeFileSessions(t *testing.T) {
	files := Request{V: Version, Kind: KindSFTP, Device: terminalRequest("pi").Device, Login: "pi"}
	s := &Server{LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityFiles},
		Logins: []string{"pi"}, FilesRoot: "/srv/share"})}
	h, err := s.authorize(files, "")
	if err != nil || h.Kind != KindSFTP || h.Root != "/srv/share" {
		t.Fatalf("authorize = %+v, %v", h, err)
	}
	if _, err := s.authorize(terminalRequest("pi"), ""); CodeOf(err) != CodeKindNotEnabled {
		t.Fatalf("terminal on a files-only device: %v, want kind_not_enabled", err)
	}
	s = &Server{LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}})}
	if _, err := s.authorize(files, ""); CodeOf(err) != CodeKindNotEnabled {
		t.Fatalf("files on a terminal-only device: %v, want kind_not_enabled", err)
	}
}

// No session kind is refused for the Full Disk Access reading: files,
// terminal and exec carry it to the helper, which confines a files session
// without it. Without a platform reading (Linux) it stays empty.
func TestAuthorizeFullDiskAccess(t *testing.T) {
	files := Request{V: Version, Kind: KindSFTP, Device: terminalRequest("pi").Device, Login: "pi"}
	exec := Request{V: Version, Kind: KindExec, Device: files.Device, Login: "pi", Command: "id"}
	s := &Server{LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityFiles, config.CapabilityTerminal},
		Logins: []string{"pi"}})}
	for _, fda := range []string{FullDiskAccessDenied, FullDiskAccessUnknown} {
		for _, r := range []Request{files, terminalRequest("pi"), exec} {
			if h, err := s.authorize(r, fda); err != nil || h.FullDiskAccess != fda {
				t.Errorf("%s with %s: %+v, %v", r.Kind, fda, h, err)
			}
		}
	}
	if h, err := s.authorize(files, FullDiskAccessGranted); err != nil || h.FullDiskAccess != FullDiskAccessGranted {
		t.Errorf("files granted: %+v, %v", h, err)
	}
	if h, err := s.authorize(files, ""); err != nil || h.FullDiskAccess != "" {
		t.Errorf("files without a reading: %+v, %v", h, err)
	}
}

// A forward request (the networking helper) needs forwarding enabled, not just
// terminal, and carries no terminal, command or environment.
func TestAuthorizeForwardRequests(t *testing.T) {
	fwd := Request{V: Version, Kind: KindForward, Device: terminalRequest("pi").Device, Login: "pi", Context: testContextName}
	if err := fwd.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	s := &Server{LoadConfig: testConfig(t, config.LocalDevice{
		Enable: []config.Capability{config.CapabilityTerminal, config.CapabilityForwarding}, Logins: []string{"pi"}})}
	if h, err := s.authorize(fwd, ""); err != nil || h.Kind != KindForward || h.Login != "pi" {
		t.Fatalf("authorize = %+v, %v", h, err)
	}
	// The forward server refuses protected unix socket paths without a grant
	// (macOS), so the helper gets the launcher's reading.
	if h, err := s.authorize(fwd, FullDiskAccessDenied); err != nil || h.FullDiskAccess != FullDiskAccessDenied {
		t.Fatalf("authorize with a reading = %+v, %v", h, err)
	}
	s = &Server{LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}})}
	if _, err := s.authorize(fwd, ""); CodeOf(err) != CodeKindNotEnabled {
		t.Fatalf("forward on a terminal-only device: %v, want kind_not_enabled", err)
	}
	for name, edit := range map[string]func(*Request){
		"terminal": func(r *Request) { r.Cols, r.Rows, r.Term = 80, 24, "xterm" },
		"command":  func(r *Request) { r.Command = "id" },
		"env":      func(r *Request) { r.Env = map[string]string{"LANG": "C"} },
	} {
		r := fwd
		edit(&r)
		if CodeOf(r.Validate()) != CodeBadRequest {
			t.Errorf("forward with %s: %v, want bad_request", name, r.Validate())
		}
	}
}

// The helper is told on every request whether the login may be root, and
// its permit_open on a forward request only.
func TestAuthorizeCarriesSessionPolicy(t *testing.T) {
	permitted, err := ports.ParsePermitOpenFlag("db.internal:5432,*:443")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{LoadConfig: testConfig(t, config.LocalDevice{
		Enable: []config.Capability{config.CapabilityTerminal, config.CapabilityForwarding}, Logins: []string{"pi"},
		PermitOpen: permitted, AdminLogins: []string{"pi"}})}
	fwd := Request{V: Version, Kind: KindForward, Device: terminalRequest("pi").Device, Login: "pi", Context: testContextName}
	h, err := s.authorize(fwd, "")
	if err != nil || !h.AllowRootLogin || !slices.Equal(h.PermitOpen, []string{"db.internal:5432", "*:443"}) {
		t.Fatalf("forward: authorize = %+v, %v", h, err)
	}
	h, err = s.authorize(terminalRequest("pi"), "")
	if err != nil || !h.AllowRootLogin || h.PermitOpen != nil {
		t.Fatalf("terminal: authorize = %+v, %v; want the root opt-in and no permit_open", h, err)
	}
	s = &Server{LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}})}
	if h, err := s.authorize(terminalRequest("pi"), ""); err != nil || h.AllowRootLogin {
		t.Fatalf("default: authorize = %+v, %v; want no root opt-in", h, err)
	}
	// admin_logins allows the logins it names alone.
	d := config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"ana", "bob"}, AdminLogins: []string{"ana"}}
	s = &Server{LoadConfig: testConfig(t, d)}
	for login, want := range map[string]bool{"ana": true, "bob": false} {
		if h, err := s.authorize(terminalRequest(login), ""); err != nil || h.AllowRootLogin != want {
			t.Fatalf("%s: authorize = %+v, %v; want %v", login, h, err, want)
		}
	}
}

func TestRequestValidation(t *testing.T) {
	ok := terminalRequest("pi")
	ok.V = Version
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	for _, v := range []int{0, Version + 1} {
		r := ok
		r.V = v
		if CodeOf(r.Validate()) != CodeVersionMismatch {
			t.Errorf("version %d: %v, want version_mismatch", v, r.Validate())
		}
	}
	for name, edit := range map[string]func(*Request){
		"unknown kind":   func(r *Request) { r.Kind = "shell" },
		"no login":       func(r *Request) { r.Login = "" },
		"no device":      func(r *Request) { r.Device = "" },
		"zero cols":      func(r *Request) { r.Cols = 0 },
		"rows too large": func(r *Request) { r.Rows = 1001 },
		"bad term":       func(r *Request) { r.Term = "xterm;rm" },
	} {
		r := ok
		edit(&r)
		if CodeOf(r.Validate()) != CodeBadRequest {
			t.Errorf("%s: %v, want bad_request", name, r.Validate())
		}
	}
	// sftp: on pipes, no terminal and no command.
	r := ok
	r.Kind, r.Cols, r.Rows, r.Term = KindSFTP, 0, 0, ""
	if err := r.Validate(); err != nil {
		t.Errorf("sftp: %v", err)
	}
	for name, edit := range map[string]func(*Request){
		"sftp with a terminal": func(r *Request) { r.Cols, r.Rows, r.Term = 80, 24, "xterm" },
		"sftp with a command":  func(r *Request) { r.Command = "ls" },
	} {
		bad := r
		edit(&bad)
		if CodeOf(bad.Validate()) != CodeBadRequest {
			t.Errorf("%s: %v, want bad_request", name, bad.Validate())
		}
	}
	// env: LANG and LC_* within the bounds pass; the launcher refuses
	// anything else even when the agent sent it.
	withEnv := ok
	withEnv.Env = map[string]string{"LANG": "en_GB.UTF-8", "LC_TIME": "C"}
	if err := withEnv.Validate(); err != nil {
		t.Errorf("valid env: %v", err)
	}
	full := map[string]string{}
	for i := range MaxEnvVars {
		full[fmt.Sprintf("LC_V%c", 'A'+i)] = "C"
	}
	tooMany := maps.Clone(full)
	tooMany["LC_OVER"] = "C"
	big := map[string]string{}
	for i := range 5 {
		big[fmt.Sprintf("LC_B%c", 'A'+i)] = strings.Repeat("a", MaxEnvValue)
	}
	for name, env := range map[string]map[string]string{
		"PATH":            {"PATH": "/evil"},
		"LD_PRELOAD":      {"LD_PRELOAD": "x.so"},
		"control char":    {"LANG": "C\n"},
		"value too long":  {"LANG": strings.Repeat("a", MaxEnvValue+1)},
		"too many":        tooMany,
		"over 1 KiB":      big,
		"lower-case name": {"lc_all": "C"},
	} {
		r := ok
		r.Env = env
		if CodeOf(r.Validate()) != CodeBadRequest {
			t.Errorf("env %s: %v, want bad_request", name, r.Validate())
		}
	}
	if r := ok; func() bool { r.Env = full; return r.Validate() != nil }() {
		t.Errorf("%d variables refused", MaxEnvVars)
	}
	if r := ok; r.Validate() != nil || func() bool { r.Command = "id"; return CodeOf(r.Validate()) != CodeBadRequest }() {
		t.Error("a terminal request with a command was not refused")
	}
	// exec: with a PTY (the terminal's fields), or without one (no size and
	// no term); a command up to MaxCommand bytes of UTF-8 without NUL.
	execOK := ok
	execOK.Kind, execOK.Command = KindExec, "uname -a"
	noPTY := execOK
	noPTY.Cols, noPTY.Rows, noPTY.Term = 0, 0, ""
	shellNoPTY := noPTY
	shellNoPTY.Command = ""
	for name, r := range map[string]Request{"exec with a pty": execOK, "exec on pipes": noPTY, "login shell on pipes": shellNoPTY} {
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, edit := range map[string]func(*Request){
		"command too long":   func(r *Request) { r.Command = strings.Repeat("x", MaxCommand+1) },
		"command with NUL":   func(r *Request) { r.Command = "id\x00x" },
		"command not UTF-8":  func(r *Request) { r.Command = "\xff" },
		"half a size":        func(r *Request) { r.Rows = 0 },
		"term without size":  func(r *Request) { r.Cols, r.Rows = 0, 0 },
		"exec without login": func(r *Request) { r.Login = "" },
	} {
		r := execOK
		edit(&r)
		if CodeOf(r.Validate()) != CodeBadRequest {
			t.Errorf("exec %s: %v, want bad_request", name, r.Validate())
		}
	}
	if err := (Request{V: Version, Kind: KindProbe, Login: "pi"}).Validate(); CodeOf(err) != CodeBadRequest {
		t.Errorf("probe with fields: %v, want bad_request", err)
	}
}

// An unknown field or trailing data in a request is refused.
func TestDecodeRequestIsStrict(t *testing.T) {
	for _, body := range []string{`{"v":1,"kind":"probe","env":"X"}`, `{"v":1,"kind":"probe"} {}`} {
		if _, err := decodeRequest([]byte(body)); CodeOf(err) != CodeBadRequest {
			t.Errorf("%s: %v, want bad_request", body, err)
		}
	}
}

func TestFrameRoundTripAndRefusals(t *testing.T) {
	var buf bytes.Buffer
	for _, f := range []Frame{{Type: FrameData, Data: []byte("hi")}, {Type: FrameResize, Cols: 120, Rows: 40}, {Type: FrameExit, Code: -1},
		{Type: FrameStderr, Data: []byte("err")}, {Type: FrameEOF}} {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatal(err)
		}
	}
	fr := NewFrameReader(&buf)
	if f, err := fr.ReadFrame(); err != nil || string(f.Data) != "hi" {
		t.Fatalf("data %+v, %v", f, err)
	}
	if f, err := fr.ReadFrame(); err != nil || f.Cols != 120 || f.Rows != 40 {
		t.Fatalf("resize %+v, %v", f, err)
	}
	if f, err := fr.ReadFrame(); err != nil || f.Code != -1 {
		t.Fatalf("exit %+v, %v", f, err)
	}
	if f, err := fr.ReadFrame(); err != nil || f.Type != FrameStderr || string(f.Data) != "err" {
		t.Fatalf("stderr %+v, %v", f, err)
	}
	if f, err := fr.ReadFrame(); err != nil || f.Type != FrameEOF || len(f.Data) != 0 {
		t.Fatalf("eof %+v, %v", f, err)
	}
	if _, err := fr.ReadFrame(); !errors.Is(err, io.EOF) {
		t.Fatalf("end = %v, want EOF", err)
	}
	for name, raw := range map[string][]byte{
		"unknown type":     {9, 0, 0, 0, 0},
		"empty data":       {FrameData, 0, 0, 0, 0},
		"oversized data":   {FrameData, 0, 2, 0, 0},
		"short resize":     {FrameResize, 0, 0, 0, 2, 0, 1},
		"zero size resize": {FrameResize, 0, 0, 0, 4, 0, 0, 0, 0},
		"truncated":        {FrameData, 0, 0, 0, 5, 'a'},
		"eof with payload": {FrameEOF, 0, 0, 0, 1, 'a'},
		"empty stderr":     {FrameStderr, 0, 0, 0, 0},
	} {
		if _, err := NewFrameReader(bytes.NewReader(raw)).ReadFrame(); !errors.Is(err, errBadFrame) {
			t.Errorf("%s: %v, want errBadFrame", name, err)
		}
	}
	if err := WriteFrame(io.Discard, Frame{Type: FrameData}); !errors.Is(err, errBadFrame) {
		t.Errorf("empty data write: %v", err)
	}
}
