//go:build linux || darwin

package launcher

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
)

// ownUIDStarts is an in-process service over a fresh holder serving starts
// for device d with this test binary as the helper, under the CLI's own-uid
// argv; it returns the client and the server.
func ownUIDStarts(t *testing.T, d config.LocalDevice) (Client, *Server) {
	t.Helper()
	h, _ := newStoreHolder(t)
	p := ServeInProcess(h, t.Logf)
	t.Cleanup(p.Close)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{LoadConfig: testConfig(t, d), HelperPath: exe, HelperArgs: []string{"localport", "__session", "helper"},
		Probe: func() Probe { return Probe{} }, Log: t.Logf}
	c := p.ServeStarts(s)
	t.Cleanup(s.wg.Wait)
	return c, s
}

// A start admitted by the in-process monitor runs the helper under
// HelperArgs and relays its channel; one naming no admitted context, or
// another login than the device's, is refused before any helper starts.
func TestServeStartsAdmitsThroughTheInProcessMonitor(t *testing.T) {
	terminal := config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}}
	c, s := ownUIDStarts(t, terminal)

	sess, ours := startOn(t, c, admitted(s, terminalRequest("pi")))
	_ = ours.SetDeadline(time.Now().Add(10 * time.Second))
	fr := NewFrameReader(ours)
	if f, err := fr.ReadFrame(); err != nil || f.Type != FrameData || string(f.Data) != "pi xterm-256color" {
		t.Fatalf("first frame %+v, %v", f, err)
	}
	if f, err := fr.ReadFrame(); err != nil || f.Type != FrameExit || f.Code != 7 {
		t.Fatalf("second frame %+v, %v", f, err)
	}
	if resp, err := readResponse(sess.conn); err != nil || resp.Exit == nil || resp.Exit.Status != 0 {
		t.Fatalf("exit report = %+v, %v", resp, err)
	}

	refused := func(req Request) string {
		t.Helper()
		ours, theirs, err := SocketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer ours.Close()
		_, err = c.Start(ctx(t), req, theirs)
		theirs.Close()
		return CodeOf(err)
	}
	if code := refused(terminalRequest("pi")); code != CodeContextUnknown {
		t.Fatalf("a start naming no admitted context = %s, want %s", code, CodeContextUnknown)
	}
	if code := refused(admitted(s, terminalRequest("root"))); code != CodeLoginNotEnabled {
		t.Fatalf("a start for another login = %s, want %s", code, CodeLoginNotEnabled)
	}
}

// A connection the in-process service cannot make (a descriptor limit) is
// ErrUnavailable, as a dial or a broker request reports it.
func TestServeStartsConnectFailureIsUnavailable(t *testing.T) {
	c, s := ownUIDStarts(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}})
	s.newPair = func() (*os.File, *os.File, error) { return nil, nil, syscall.EMFILE }
	if _, err := c.Probe(ctx(t)); !errors.Is(err, ErrUnavailable) || !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("Probe over a failed connect = %v, want ErrUnavailable wrapping EMFILE", err)
	}
}
