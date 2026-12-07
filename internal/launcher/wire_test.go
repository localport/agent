package launcher

import (
	"bytes"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Validate bounds the Windows fields: a pipe only under the session prefix
// with 32 hex digits, never on a probe; a request carries no password (the
// password goes to the monitor's logon, LogonRequest).
func TestValidatePipe(t *testing.T) {
	base := Request{V: Version, Kind: KindTerminal, Device: "d", Login: "alice", Cols: 80, Rows: 24, Term: "xterm", Context: testContextName}
	pipe := SessionPipePrefix + strings.Repeat("ab", 16)
	for _, tc := range []struct {
		name string
		edit func(*Request)
		ok   bool
	}{
		{"no pipe", func(*Request) {}, true},
		{"session pipe", func(r *Request) { r.Pipe = pipe }, true},
		{"other pipe", func(r *Request) { r.Pipe = `\\.\pipe\localport-session` }, false},
		{"upper-case hex", func(r *Request) { r.Pipe = SessionPipePrefix + strings.Repeat("AB", 16) }, false},
		{"remote pipe", func(r *Request) { r.Pipe = `\\host\pipe\localport-session-` + strings.Repeat("ab", 16) }, false},
		{"probe with pipe", func(r *Request) { *r = Request{V: Version, Kind: KindProbe, Pipe: pipe} }, false},
	} {
		r := base
		tc.edit(&r)
		if err := r.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate = %v, want ok %v", tc.name, err, tc.ok)
		}
	}
	body := `{"v":` + strconv.Itoa(Version) + `,"kind":"terminal","device":"d","login":"alice","password":true}`
	if _, err := decodeRequest([]byte(body)); CodeOf(err) != CodeBadRequest {
		t.Fatalf("request with a password flag: %v, want %s", err, CodeBadRequest)
	}
}

// Only an sftp request carries the file access; any other kind with either
// flag is refused.
func TestValidateFilesAccess(t *testing.T) {
	sftp := Request{V: Version, Kind: KindSFTP, Device: "d", Login: "alice", FilesDownload: true, FilesUpload: true, Context: testContextName}
	if err := sftp.Validate(); err != nil {
		t.Fatalf("sftp with access: %v", err)
	}
	for _, r := range []Request{
		{V: Version, Kind: KindTerminal, Device: "d", Login: "alice", Cols: 80, Rows: 24, Term: "xterm", FilesDownload: true},
		{V: Version, Kind: KindExec, Device: "d", Login: "alice", Command: "id", FilesUpload: true},
		{V: Version, Kind: KindForward, Device: "d", Login: "alice", FilesUpload: true},
		{V: Version, Kind: KindProbe, FilesDownload: true},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("%s with file access: accepted", r.Kind)
		}
	}
}

// A helper request names the inherited logon token by its handle value and
// carries no password: a request with a password field does not decode.
func TestHelperRequestToken(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHelperRequest(&buf, HelperRequest{Kind: KindTerminal, Login: "alice", Token: 0x1a4}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHelperRequest(&buf)
	if err != nil || got.Token != 0x1a4 || buf.Len() != 0 {
		t.Fatalf("read %+v, %v, %d bytes left", got, err, buf.Len())
	}
	var withPassword bytes.Buffer
	if err := writeMessage(&withPassword, map[string]any{"kind": KindTerminal, "login": "alice", "password": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHelperRequest(&withPassword); err == nil {
		t.Fatal("a helper request with a password flag decoded")
	}
}

// A client address is an IP literal without a zone and a port 1-65535; a
// probe carries none.
func TestValidateClientAddr(t *testing.T) {
	for addr, ok := range map[string]bool{
		"":                  true,
		"203.0.113.9:40022": true,
		"[2001:db8::7]:22":  true,
		"[fe80::1%eth0]:22": false,
		"203.0.113.9:0":     false,
		"203.0.113.9:70000": false,
		"203.0.113.9":       false,
		"host.example:22":   false,
		"203.0.113.9:22\n":  false,
	} {
		r := Request{V: Version, Kind: KindTerminal, Device: "team/device/t.p", Login: "pi", Cols: 80, Rows: 24, Term: "xterm", ClientAddr: addr, Context: testContextName}
		if err := r.Validate(); (err == nil) != ok || (err != nil && CodeOf(err) != CodeBadRequest) {
			t.Errorf("client address %q: %v, valid want %v", addr, err, ok)
		}
	}
	if err := (Request{V: Version, Kind: KindProbe, ClientAddr: "203.0.113.9:22"}).Validate(); CodeOf(err) != CodeBadRequest {
		t.Errorf("probe with a client address: %v, want bad_request", err)
	}
}

// testContextName has an admission name's form and names no admission.
var testContextName = strings.Repeat("ab", 16)

// A session start names an admission of 32 lower-case hex digits; a probe,
// status or monitor request names none.
func TestValidateContext(t *testing.T) {
	base := Request{V: Version, Kind: KindTerminal, Device: "d", Login: "alice", Cols: 80, Rows: 24, Term: "xterm"}
	for name, tc := range map[string]struct {
		context string
		ok      bool
	}{
		"admission name": {testContextName, true},
		"none":           {"", false},
		"31 digits":      {testContextName[:31], false},
		"33 digits":      {testContextName + "a", false},
		"upper-case hex": {strings.ToUpper(testContextName), false},
		"not hex":        {strings.Repeat("zz", 16), false},
	} {
		r := base
		r.Context = tc.context
		if err := r.Validate(); (err == nil) != tc.ok || (err != nil && CodeOf(err) != CodeBadRequest) {
			t.Errorf("%s: Validate = %v, want ok %v", name, err, tc.ok)
		}
	}
	for _, kind := range []string{KindProbe, KindStatus, KindMonitor} {
		if err := (Request{V: Version, Kind: kind, Context: testContextName}).Validate(); CodeOf(err) != CodeBadRequest {
			t.Errorf("%s naming an admission: %v, want bad_request", kind, err)
		}
	}
}

// A request of another version is refused as a version mismatch before its
// fields are checked, so a newer agent's unknown field does not hide it, and
// the client reports it as AG055 with the refusal still matchable.
func TestVersionMismatch(t *testing.T) {
	for _, body := range []string{`{"v":2,"kind":"terminal","future_field":1}`, `{"v":0,"kind":"probe"}`} {
		if _, err := decodeRequest([]byte(body)); CodeOf(err) != CodeVersionMismatch {
			t.Errorf("%s: %v, want version_mismatch", body, err)
		}
	}
	err := clientRefusal(CodeVersionMismatch, nil, "")
	if !errors.Is(err, ErrLauncherVersion) || CodeOf(err) != CodeVersionMismatch {
		t.Fatalf("client error %v", err)
	}
	if errors.Is(clientRefusal(CodeBusy, nil, ""), ErrLauncherVersion) {
		t.Fatal("busy reported as a version mismatch")
	}
}

// A Full Disk Access reading stands only beside Started or Refused and only
// with a known state.
func TestResponseFullDiskAccess(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp Response
		ok   bool
	}{
		{"started", Response{Started: &Started{SessionID: "s"}, FullDiskAccess: FullDiskAccessGranted}, true},
		{"refused", Response{Refused: &Refused{Code: CodeFullDiskAccessRequired}, FullDiskAccess: FullDiskAccessDenied}, true},
		{"none", Response{Started: &Started{SessionID: "s"}}, true},
		{"beside exit", Response{Exit: &Exit{}, FullDiskAccess: FullDiskAccessUnknown}, false},
		{"beside probe", Response{Probe: &Probe{}, FullDiskAccess: FullDiskAccessGranted}, false},
		{"unknown state", Response{Started: &Started{SessionID: "s"}, FullDiskAccess: "maybe"}, false},
	} {
		b, err := encode(tc.resp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readResponse(bytes.NewReader(b)); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok %v", tc.name, err, tc.ok)
		}
	}
}

// A started reply's view is checked where it enters the agent: home only
// beside confined, relative, clean, inside the served folder and within
// MaxFilesHome encoded; and only an sftp session may carry a view.
func TestResponseFilesView(t *testing.T) {
	if !ValidFilesHome(fullHome) || ValidFilesHome(fullHome+"<") {
		t.Fatal("MaxFilesHome bound misplaced")
	}
	for _, tc := range []struct {
		name string
		st   Started
		ok   bool
	}{
		{"none", Started{SessionID: "s"}, true},
		{"confined only", Started{SessionID: "s", Confined: true}, true},
		{"home equal", Started{SessionID: "s", Confined: true, Home: "."}, true},
		{"home below", Started{SessionID: "s", Confined: true, Home: "Users/x"}, true},
		{"home full", Started{SessionID: "s", Confined: true, Home: fullHome}, true},
		{"whole disk", Started{SessionID: "s", Confined: true, Home: "Users/x", WholeDisk: true}, true},
		{"whole disk without confined", Started{SessionID: "s", WholeDisk: true}, false},
		{"home without confined", Started{SessionID: "s", Home: "x"}, false},
		{"absolute", Started{SessionID: "s", Confined: true, Home: "/Users/x"}, false},
		{"parent", Started{SessionID: "s", Confined: true, Home: ".."}, false},
		{"above", Started{SessionID: "s", Confined: true, Home: "../x"}, false},
		{"unclean", Started{SessionID: "s", Confined: true, Home: "a/../b"}, false},
		{"trailing slash", Started{SessionID: "s", Confined: true, Home: "a/"}, false},
		{"nul", Started{SessionID: "s", Confined: true, Home: "a\x00b"}, false},
		{"too long", Started{SessionID: "s", Confined: true, Home: fullHome + "<"}, false},
	} {
		st := tc.st
		b, err := encode(Response{Started: &st})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readResponse(bytes.NewReader(b)); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok %v", tc.name, err, tc.ok)
		}
	}
	view := Response{Started: &Started{SessionID: "s", Confined: true, Home: ".", WholeDisk: true}}
	if s, err := startedSession(nil, Request{Kind: KindSFTP}, view); err != nil || !s.Confined || s.Home != "." || !s.WholeDisk {
		t.Fatalf("sftp view: %+v, %v", s, err)
	}
	for _, kind := range []string{KindTerminal, KindExec, KindForward} {
		if _, err := startedSession(nil, Request{Kind: kind}, view); err == nil {
			t.Errorf("%s session accepted a files view", kind)
		}
		if _, err := startedSession(nil, Request{Kind: kind}, Response{Started: &Started{SessionID: "s", Confined: true}}); err == nil {
			t.Errorf("%s session accepted confined", kind)
		}
		if _, err := startedSession(nil, Request{Kind: kind}, Response{Started: &Started{SessionID: "s", WholeDisk: true}}); err == nil {
			t.Errorf("%s session accepted whole disk", kind)
		}
	}
}

// An end frame carries one known reason; any other payload is refused on
// both the write and the read.
func TestEndFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Type: FrameEnd, Data: []byte(EndFullDiskAccessRevoked)}); err != nil {
		t.Fatal(err)
	}
	f, err := NewFrameReader(&buf).ReadFrame()
	if err != nil || f.Type != FrameEnd || string(f.Data) != EndFullDiskAccessRevoked {
		t.Fatalf("read %+v, %v", f, err)
	}
	if err := WriteFrame(&buf, Frame{Type: FrameEnd, Data: []byte("other")}); err == nil {
		t.Fatal("an unknown end reason was written")
	}
	for _, payload := range []string{"other", "", strings.Repeat("x", maxEndReason+1)} {
		raw := append([]byte{FrameEnd, 0, 0, 0, byte(len(payload))}, payload...)
		if len(payload) > 255 {
			t.Fatal("payload too long for the one-byte length")
		}
		if _, err := NewFrameReader(bytes.NewReader(raw)).ReadFrame(); err == nil {
			t.Errorf("end frame %q was read", payload)
		}
	}
}

// The request bound ends with the request: a later read on the conn waits for
// data instead of failing at the expired deadline.
func TestReadWithinClearsTheDeadline(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	const bound = 20 * time.Millisecond
	if err := readWithin(server, bound, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * bound)
	go func() { _, _ = client.Write([]byte{1}) }()
	if _, err := server.Read(make([]byte, 1)); err != nil {
		t.Fatalf("read after the request bound = %v", err)
	}
}

// noDeadlineConn fails every deadline set after the first okSets, as a
// Windows handle the completion port never took fails them all.
type noDeadlineConn struct {
	net.Conn
	mu     sync.Mutex
	okSets int
	closed bool
}

func (c *noDeadlineConn) set(time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.okSets--; c.okSets < 0 {
		return errors.New("no deadline")
	}
	return nil
}

func (c *noDeadlineConn) SetDeadline(t time.Time) error     { return c.set(t) }
func (c *noDeadlineConn) SetReadDeadline(t time.Time) error { return c.set(t) }
func (c *noDeadlineConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *noDeadlineConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// A request bound that cannot be set, or a clear that fails, closes the
// connection and fails the request; the read never runs unbounded.
func TestReadWithinClosesWhenTheDeadlineFails(t *testing.T) {
	for _, okSets := range []int{0, 1} {
		server, client := net.Pipe()
		defer client.Close()
		conn := &noDeadlineConn{Conn: server, okSets: okSets}
		read := false
		err := readWithin(conn, time.Second, func() error { read = true; return nil })
		if err == nil || !conn.isClosed() || read != (okSets == 1) {
			t.Fatalf("%d sets succeed: readWithin = %v, closed %v, read %v; want an error and a close", okSets, err, conn.isClosed(), read)
		}
	}
}

// A watch whose interrupt cannot set the read deadline closes the
// connection, which ends the read, and the watch's connection ends.
func TestWatchReadClosesWhenTheDeadlineFails(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	conn := &noDeadlineConn{Conn: server}
	c := &monitorConn{conn: conn}
	stop := c.readDuringWatch(func() {})
	done := make(chan error, 1)
	go func() { done <- stop() }()
	select {
	case err := <-done:
		if err == nil || !conn.isClosed() {
			t.Fatalf("stop = %v, closed %v; want an error and a close", err, conn.isClosed())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the watch read did not end when its deadline could not be set")
	}
}

// A stalled request read ends at the bound.
func TestReadWithinBoundsTheRead(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	err := readWithin(server, 20*time.Millisecond, func() error {
		_, err := server.Read(make([]byte, 1))
		return err
	})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("readWithin = %v, want the deadline error", err)
	}
}
