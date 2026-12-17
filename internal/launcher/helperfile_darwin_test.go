package launcher

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
)

// A helper start after an upgrade renamed another file over HelperPath is
// refused binary_replaced (AG180 on the agent side); nothing is started.
func TestStartRefusedAfterTheHelperIsReplaced(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "localport-session")
	if err := os.WriteFile(helper, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	c, s := serve(t, uint32(os.Getuid()), testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}}),
		withKeys(&testKeys{}), func(s *Server) { s.HelperPath = helper })
	// A probe is answered after Serve began, which recorded the helper.
	if _, err := c.Probe(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper+".new", []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(helper+".new", helper); err != nil {
		t.Fatal(err)
	}
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	sess, err := c.Start(ctx(t), admitted(s, terminalRequest("pi")), theirs)
	theirs.Close()
	if err == nil {
		sess.Close()
	}
	if CodeOf(err) != CodeBinaryReplaced || !errors.Is(err, errcode.New(errcode.BinaryReplaced)) {
		t.Fatalf("start after the helper was replaced = %v, want %s (AG180)", err, CodeBinaryReplaced)
	}
}

// The in-process launcher of an unprivileged run refuses a start after its
// helper was replaced, as Serve does.
func TestInProcessStartRefusedAfterTheHelperIsReplaced(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "localport")
	if err := os.WriteFile(helper, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	h, _ := newStoreHolder(t)
	p := ServeInProcess(h, t.Logf)
	t.Cleanup(p.Close)
	s := &Server{LoadConfig: testConfig(t, config.LocalDevice{Enable: []config.Capability{config.CapabilityTerminal}, Logins: []string{"pi"}}),
		HelperPath: helper, HelperArgs: []string{"localport", "__session", "helper"}, Probe: func() Probe { return Probe{} }, Log: t.Logf}
	c := p.ServeStarts(s)
	t.Cleanup(s.wg.Wait)
	if err := os.WriteFile(helper+".new", []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(helper+".new", helper); err != nil {
		t.Fatal(err)
	}
	ours, theirs, err := SocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer ours.Close()
	sess, err := c.Start(ctx(t), admitted(s, terminalRequest("pi")), theirs)
	theirs.Close()
	if err == nil {
		sess.Close()
	}
	if CodeOf(err) != CodeBinaryReplaced {
		t.Fatalf("in-process start after the helper was replaced = %v, want %s", err, CodeBinaryReplaced)
	}
}
