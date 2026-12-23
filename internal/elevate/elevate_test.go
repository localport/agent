package elevate

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
)

func TestFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	for _, payload := range [][]byte{nil, []byte("lpj_x"), bytes.Repeat([]byte("a"), maxFrame)} {
		if err := writeFrame(&b, frameToken, payload); err != nil {
			t.Fatal(err)
		}
		typ, got, err := readFrame(&b)
		if err != nil || typ != frameToken || !bytes.Equal(got, payload) {
			t.Fatalf("round trip of %d bytes = %q, %d bytes, %v", len(payload), typ, len(got), err)
		}
	}
	if _, _, err := readFrame(&b); !errors.Is(err, io.EOF) {
		t.Fatalf("read at a clean end = %v; want io.EOF", err)
	}
}

func TestReadFrameRefusesOversizeAndShort(t *testing.T) {
	head := []byte{frameOutput, 0, 1, 0, 1} // maxFrame + 1
	if _, _, err := readFrame(bytes.NewReader(head)); !errors.Is(err, errChannel) {
		t.Fatalf("oversize frame = %v; want AG200", err)
	}
	for _, short := range [][]byte{{frameToken, 0}, {frameToken, 0, 0, 0, 4}, {frameToken, 0, 0, 0, 4, 'a'}} {
		if _, _, err := readFrame(bytes.NewReader(short)); !errors.Is(err, errChannel) || errors.Is(err, io.EOF) {
			t.Fatalf("frame cut at %d bytes = %v; want AG200, not a clean end", len(short), err)
		}
	}
	if err := writeFrame(io.Discard, frameOutput, make([]byte, maxFrame+1)); !errors.Is(err, errChannel) {
		t.Fatalf("oversize write = %v; want AG200", err)
	}
}

func TestHandoffCancelBeforeSendKeepsToken(t *testing.T) {
	h := &handoff{}
	if !h.cancel() {
		t.Fatal("cancel before any send did not take effect")
	}
	wrote := false
	if err := h.send(func() error { wrote = true; return nil }); !errors.Is(err, errCancelled) || wrote {
		t.Fatalf("send after cancel = %v, wrote %v; want errCancelled and no write", err, wrote)
	}
}

// A signal handled while the token is being written waits for the write and
// then does not cancel: the run goes on as a root command does.
func TestHandoffSignalDuringSend(t *testing.T) {
	h := &handoff{}
	inside, release := make(chan struct{}), make(chan struct{})
	sent := make(chan error, 1)
	go func() {
		sent <- h.send(func() error { close(inside); <-release; return nil })
	}()
	<-inside
	cancelled := make(chan bool, 1)
	go func() { cancelled <- h.cancel() }()
	select {
	case <-cancelled:
		t.Fatal("cancel returned while the token write held the lock")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if <-cancelled || h.cancelledBeforeSend() {
		t.Fatal("a signal after the token was written cancelled the hand-off")
	}
	if err := h.send(func() error { return nil }); !errors.Is(err, errChannel) {
		t.Fatalf("second send = %v; want AG200", err)
	}
}

// fakeElevation is a launched elevation over net.Pipe: the test plays the
// child on child and ends the tool through exit.
type fakeElevation struct {
	parent, child net.Conn
	exit          chan exitResult
	// gate releases accept; stopAccept closes it.
	gate     chan struct{}
	stopOnce sync.Once
	// refuse makes accept fail, as a refused peer does.
	refuse error
}

func newFake() *fakeElevation {
	p, c := net.Pipe()
	return &fakeElevation{parent: p, child: c, exit: make(chan exitResult, 1), gate: make(chan struct{})}
}

func (f *fakeElevation) launched() launched {
	return launched{
		accept: func() (io.ReadWriteCloser, error) {
			<-f.gate
			if f.refuse != nil {
				return nil, f.refuse
			}
			return f.parent, nil
		},
		stopAccept: f.open,
		wait:       func() exitResult { return <-f.exit },
	}
}

func (f *fakeElevation) open() { f.stopOnce.Do(func() { close(f.gate) }) }

func driveAsync(l launched, token string, signals chan os.Signal) <-chan error {
	done := make(chan error, 1)
	go func() { done <- drive(l, token, signals) }()
	return done
}

func TestDriveSendsTokenOnlyAfterReady(t *testing.T) {
	f := newFake()
	f.open()
	done := driveAsync(f.launched(), "lpj_secret", make(chan os.Signal))

	if err := f.child.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := f.child.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the parent wrote %d bytes before Ready (%v)", n, err)
	}
	if err := f.child.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(f.child, frameReady, nil); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := readFrame(f.child)
	if err != nil || typ != frameToken || string(payload) != "lpj_secret" {
		t.Fatalf("answer to Ready = %q %q %v; want the token", typ, payload, err)
	}
	_ = f.child.Close()
	f.exit <- exitResult{}
	if err := <-done; err != nil {
		t.Fatalf("drive = %v; want nil", err)
	}
}

func TestDriveCancelledBeforeReadySendsNothing(t *testing.T) {
	f := newFake()
	signals := make(chan os.Signal)
	l := f.launched()
	// The tool may be waiting for a password: the cancel reaches it.
	interrupted := make(chan os.Signal, 1)
	l.interrupt = func(sig os.Signal) { interrupted <- sig }
	done := driveAsync(l, "lpj_secret", signals)
	signals <- os.Interrupt
	if sig := <-interrupted; sig != os.Interrupt {
		t.Fatalf("the tool got %v; want the cancelling signal", sig)
	}
	// The parent closed its end: Ready finds no reader, and no token comes.
	if err := writeFrame(f.child, frameReady, nil); err == nil {
		if _, _, err := readFrame(f.child); err == nil {
			t.Fatal("the cancelled parent answered Ready")
		}
	}
	f.exit <- exitResult{status: 1}
	var status *ExitStatus
	if err := <-done; !errors.As(err, &status) || status.Code != StatusCancelled {
		t.Fatalf("cancelled drive = %v; want exit status %d", err, StatusCancelled)
	}
}

// A signal after the child connected and before Ready: the parent closes the
// channel, never answers Ready and leaves the tool alone; the child reads EOF.
func TestDriveCancelledWhileConnectedSendsNothing(t *testing.T) {
	f := newFake()
	f.open()
	signals := make(chan os.Signal)
	l := f.launched()
	connected := make(chan struct{})
	l.beforeFrames = func(io.Writer) error { close(connected); return nil }
	l.interrupt = func(os.Signal) { t.Error("a cancel after the connect signalled the tool") }
	done := driveAsync(l, "lpj_secret", signals)
	<-connected
	signals <- os.Interrupt
	// The cancel closes the parent's end: the child reads EOF, and its Ready
	// then finds no reader.
	if _, _, err := readFrame(f.child); !errors.Is(err, io.EOF) {
		t.Fatalf("child read after the cancel = %v; want EOF", err)
	}
	if err := writeFrame(f.child, frameReady, nil); err == nil {
		t.Fatal("Ready reached the cancelled parent")
	}
	f.exit <- exitResult{status: 1}
	var status *ExitStatus
	if err := <-done; !errors.As(err, &status) || status.Code != StatusCancelled {
		t.Fatalf("cancelled drive = %v; want exit status %d", err, StatusCancelled)
	}
}

// A connected child of a command without a token finishes whatever the signal:
// its output and status reach the caller.
func TestDriveWithoutTokenIgnoresSignals(t *testing.T) {
	for _, connected := range []bool{true, false} {
		f := newFake()
		signals := make(chan os.Signal)
		l := f.launched()
		var out bytes.Buffer
		l.output, l.errOutput = &out, io.Discard
		framed := make(chan struct{})
		l.beforeFrames = func(io.Writer) error { close(framed); return nil }
		if connected {
			f.open()
		}
		done := driveAsync(l, "", signals)
		if connected {
			<-framed
		}
		// Unconnected, stopAccept releases the waiting client.
		signals <- os.Interrupt
		if err := writeFrame(f.child, frameOutput, []byte("removed")); err != nil {
			t.Fatalf("connected %v: the child's output after the signal: %v", connected, err)
		}
		_ = f.child.Close()
		f.exit <- exitResult{status: 3}
		var status *ExitStatus
		if err := <-done; !errors.As(err, &status) || status.Code != 3 || status.Err != nil || out.String() != "removed" {
			t.Fatalf("connected %v: drive = %v, output %q; want the child's status 3 and output", connected, err, out.String())
		}
	}

	f := newFake()
	f.refuse = errors.New("closed")
	signals := make(chan os.Signal)
	done := driveAsync(f.launched(), "", signals)
	signals <- os.Interrupt
	f.exit <- exitResult{status: 1}
	var status *ExitStatus
	if err := <-done; !errors.As(err, &status) || status.Code != StatusCancelled || !errors.Is(err, errNotStarted) {
		t.Fatalf("a signal before any client = %v; want exit status %d and errNotStarted", err, StatusCancelled)
	}
}

func TestDriveIgnoresSignalAfterToken(t *testing.T) {
	f := newFake()
	f.open()
	signals := make(chan os.Signal)
	done := driveAsync(f.launched(), "lpj_secret", signals)
	if err := writeFrame(f.child, frameReady, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readFrame(f.child); err != nil {
		t.Fatal(err)
	}
	signals <- os.Interrupt
	_ = f.child.Close()
	f.exit <- exitResult{status: 0}
	if err := <-done; err != nil {
		t.Fatalf("drive with a signal after the token = %v; want the child's status (nil)", err)
	}
}

func TestDriveToolExitBeforeConnect(t *testing.T) {
	f := newFake()
	f.refuse = errChannel.With(nil, "closed")
	done := driveAsync(f.launched(), "lpj_secret", make(chan os.Signal))
	f.exit <- exitResult{status: 1}
	if err := <-done; !errors.Is(err, errcode.New(errcode.ElevationFailed)) || !strings.Contains(err.Error(), "status 1") {
		t.Fatalf("tool exit before connect = %v; want AG199 with the status", err)
	}
}

// A child connected and exited before the parent took its connection: the
// connection is served and the child's status decides, not AG199.
func TestDriveChildExitRacesAccept(t *testing.T) {
	f := newFake()
	done := driveAsync(f.launched(), "lpj_secret", make(chan os.Signal))
	_ = f.child.Close()
	f.exit <- exitResult{status: 3}
	var status *ExitStatus
	if err := <-done; !errors.As(err, &status) || status.Code != 3 {
		t.Fatalf("exit racing accept = %v; want the child's status 3", err)
	}
}

func TestDriveRefusesPeer(t *testing.T) {
	f := newFake()
	f.refuse = errChannel.With(nil, "the peer runs as uid 501, not root")
	f.open()
	l := f.launched()
	// A refused child exits only after it reads the end of the channel.
	stopped := make(chan struct{})
	l.stopAccept = func() { close(stopped) }
	l.wait = func() exitResult { <-stopped; return <-f.exit }
	done := driveAsync(l, "lpj_secret", make(chan os.Signal))
	f.exit <- exitResult{status: 1}
	if err := <-done; !errors.Is(err, errChannel) {
		t.Fatalf("refused peer = %v; want AG200", err)
	}
}

func TestDriveRefusesUnexpectedFrames(t *testing.T) {
	for name, frame := range map[string]byte{"unknown": 'X', "output on Unix": frameOutput, "error output on Unix": frameError, "token from the child": frameToken} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.open()
			done := driveAsync(f.launched(), "lpj_secret", make(chan os.Signal))
			if err := writeFrame(f.child, frame, []byte("x")); err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, f.child)
			f.exit <- exitResult{}
			if err := <-done; !errors.Is(err, errChannel) {
				t.Fatalf("frame %q = %v; want AG200", frame, err)
			}
		})
	}
}

func TestDriveReadyWithoutTokenRefused(t *testing.T) {
	f := newFake()
	f.open()
	done := driveAsync(f.launched(), "", make(chan os.Signal))
	if err := writeFrame(f.child, frameReady, nil); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, f.child)
	f.exit <- exitResult{}
	if err := <-done; !errors.Is(err, errChannel) {
		t.Fatalf("Ready with no token to send = %v; want AG200", err)
	}
}

func TestDriveRelaysOutputThenLogin(t *testing.T) {
	f := newFake()
	f.open()
	var out, errOut bytes.Buffer
	l := f.launched()
	l.output, l.errOutput = &out, &errOut
	l.beforeFrames = func(w io.Writer) error { return writeFrame(w, frameLogin, []byte("alice")) }
	done := driveAsync(l, "", make(chan os.Signal))
	if typ, payload, err := readFrame(f.child); err != nil || typ != frameLogin || string(payload) != "alice" {
		t.Fatalf("first frame = %q %q %v; want the login", typ, payload, err)
	}
	if err := writeFrame(f.child, frameOutput, []byte("enrolled\n")); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(f.child, frameError, []byte("  installed\n")); err != nil {
		t.Fatal(err)
	}
	_ = f.child.Close()
	f.exit <- exitResult{status: 2}
	var status *ExitStatus
	if err := <-done; !errors.As(err, &status) || status.Code != 2 || out.String() != "enrolled\n" || errOut.String() != "  installed\n" {
		t.Fatalf("drive = %v, stdout %q, stderr %q; want status 2 and each stream relayed to its own", err, out.String(), errOut.String())
	}
}

// Each relayed stream arrives in frames of its own type, and a failed send
// still drains the stream so the writer never blocks.
func TestRelayPipe(t *testing.T) {
	var conn bytes.Buffer
	<-relayPipe(&conn, frameError, strings.NewReader("warning: x\n"))
	if typ, payload, err := readFrame(&conn); err != nil || typ != frameError || string(payload) != "warning: x\n" {
		t.Fatalf("frame = %q %q %v; want the Error frame", typ, payload, err)
	}
	r, w := io.Pipe()
	done := relayPipe(failingWriter{}, frameOutput, r)
	for range 3 {
		if _, err := w.Write([]byte("more")); err != nil {
			t.Fatalf("write after a failed send = %v", err)
		}
	}
	_ = w.Close()
	<-done
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("gone") }

func TestDriveWithoutChannelIgnoresSignals(t *testing.T) {
	signals := make(chan os.Signal)
	exit := make(chan exitResult, 1)
	done := driveAsync(launched{wait: func() exitResult { return <-exit }}, "", signals)
	signals <- os.Interrupt
	exit <- exitResult{status: 5}
	var status *ExitStatus
	if err := <-done; !errors.As(err, &status) || status.Code != 5 || status.Err != nil {
		t.Fatalf("drive = %v; want the child's status 5, printed by the child", err)
	}
}

func TestChildToken(t *testing.T) {
	cases := map[string]struct {
		typ     byte
		payload []byte
		want    string
	}{
		"token":        {frameToken, []byte("lpj_x\n"), "lpj_x"},
		"wrong type":   {frameOutput, []byte("lpj_x"), ""},
		"empty":        {frameToken, nil, ""},
		"over 4 KiB":   {frameToken, bytes.Repeat([]byte("a"), MaxToken+1), ""},
		"parent quits": {0, nil, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			parent, conn := net.Pipe()
			c := &Child{conn: conn, token: true}
			go func() {
				defer parent.Close()
				if typ, _, err := readFrame(parent); err != nil || typ != frameReady {
					return
				}
				if tc.typ != 0 {
					_ = writeFrame(parent, tc.typ, tc.payload)
				}
			}()
			got, err := c.Token()
			if tc.want == "" {
				if !errors.Is(err, errChannel) {
					t.Fatalf("Token = %q, %v; want AG200", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Token = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if _, err := (&Child{}).Token(); !errors.Is(err, errChannel) {
		t.Fatalf("Token without a channel = %v; want AG200", err)
	}
	// A Windows child of a command without a token has the pipe for output
	// only: it never sends Ready.
	parent, conn := net.Pipe()
	defer parent.Close()
	if _, err := (&Child{conn: conn}).Token(); !errors.Is(err, errChannel) {
		t.Fatalf("Token on an output-only channel = %v; want AG200", err)
	}
}

func TestSplitArgs(t *testing.T) {
	if _, _, _, err := splitArgs([]string{"-", "501/sudo"}); !errors.Is(err, errChannel) {
		t.Fatalf("no command = %v; want AG200", err)
	}
	addr, id, cmd, err := splitArgs([]string{"-", "501/sudo", "down", "--all"})
	if err != nil || addr != "-" || id != "501/sudo" || strings.Join(cmd, " ") != "down --all" {
		t.Fatalf("splitArgs = %q %q %q %v", addr, id, cmd, err)
	}
}
