//go:build linux || darwin

package session

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/prelude"
)

// testHostContexts stands in for the launcher's host contexts, signing with an
// in-process key instead of the device key. Each context must be ended once;
// a request after End fails, as launcher.ConnContext refuses one.
type testHostContexts struct {
	t      testing.TB
	signer ssh.Signer

	mu     sync.Mutex
	opened []*testHostContext
}

func (h *testHostContexts) open() (HostContext, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := &testHostContext{owner: h}
	h.opened = append(h.opened, c)
	return c, nil
}

// counts returns how many contexts were opened and how many of them ended.
func (h *testHostContexts) counts() (opened, ended int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.opened {
		c.mu.Lock()
		if c.ended {
			ended++
		}
		c.mu.Unlock()
	}
	return len(h.opened), ended
}

type testHostContext struct {
	owner *testHostContexts

	mu    sync.Mutex
	ended bool
}

var errTestContextEnded = errors.New("test host context: request after End")

func (c *testHostContext) live() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return errTestContextEnded
	}
	return nil
}

func (c *testHostContext) HostSigner() ssh.Signer { return testHostSigner{c} }

type testHostSigner struct{ c *testHostContext }

func (s testHostSigner) PublicKey() ssh.PublicKey { return s.c.owner.signer.PublicKey() }

func (s testHostSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	if err := s.c.live(); err != nil {
		return nil, err
	}
	return s.c.owner.signer.Sign(rand, data)
}

func (c *testHostContext) SignHelloReply(client, agentKey, handle []byte) ([]byte, error) {
	if err := c.live(); err != nil {
		return nil, err
	}
	hello, _, err := prelude.ParseClient(client)
	if err != nil || hello == nil {
		return nil, errors.New("test host context: not a client hello")
	}
	reply := prelude.HelloReply{Status: prelude.StatusOK, AgentKey: agentKey, Handle: handle, HostKey: c.owner.signer.PublicKey().Marshal()}
	return signPrelude(c.owner.signer, prelude.AgentSigContext, prelude.Transcript(hello.NoSig(), reply.NoSig()))
}

func (c *testHostContext) SignResumeReply(client, agentKey []byte, position uint64) ([]byte, error) {
	if err := c.live(); err != nil {
		return nil, err
	}
	_, resume, err := prelude.ParseClient(client)
	if err != nil || resume == nil {
		return nil, errors.New("test host context: not a client resume")
	}
	reply := prelude.ResumeReply{Status: prelude.StatusOK, AgentKey: agentKey, Position: position}
	return signPrelude(c.owner.signer, prelude.AgentSigContext, prelude.Transcript(resume.NoSig(), reply.NoSig()))
}

// waitContexts waits until f's server has opened and ended the given numbers
// of host contexts.
func waitContexts(t *testing.T, f *sshFixture, opened, ended int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		o, e := f.contexts.counts()
		if o == opened && e == ended {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("host contexts: %d opened, %d ended; want %d and %d", o, e, opened, ended)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A connection that leaves no end record ends its host context.
func TestHostContextEndsWithTheConnection(t *testing.T) {
	f := newSSHFixture(t, nil)
	rc := f.connectResumable(t)
	waitContexts(t, f, 1, 0)
	_ = rc.client.Close()
	waitContexts(t, f, 1, 1)
}

// A connection that ends detached passes its host context to its end
// record, which signs the resume reply on it and ends it once answered; an
// expired record ends it when it is dropped.
func TestEndRecordOwnsTheHostContext(t *testing.T) {
	for _, expire := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%v", expire), func(t *testing.T) {
			clock := &manualClock{}
			f := newSSHFixture(t, func(c *ServerConfig) { c.clock = clock })
			rc := f.connectResumable(t)
			rc.cut(t)
			deadline := time.Now().Add(5 * time.Second)
			for f.srv.LiveSessions() != 0 {
				clock.fireDetach()
				if time.Now().After(deadline) {
					t.Fatal("the detach timeout did not end the connection")
				}
				time.Sleep(10 * time.Millisecond)
			}
			waitContexts(t, f, 1, 0)
			if expire {
				clock.advance(detachTimeout)
				if err := rc.resume(t, nil); resumeCode(err) != CloseResumeLost {
					t.Fatalf("resume of an expired record = %v, want %s", err, CloseResumeLost)
				}
			} else if err := rc.resume(t, nil); endedReason(err) != CloseDetachTimeout {
				t.Fatalf("resume of the record = %v, want ended %s", err, CloseDetachTimeout)
			}
			waitContexts(t, f, 1, 1)
		})
	}
}

// A first connect whose host context fails to open is refused without a slot.
func TestFirstConnectRefusedWithoutAHostContext(t *testing.T) {
	f := newSSHFixture(t, func(c *ServerConfig) {
		c.OpenContext = func(*x509.Certificate) (HostContext, error) { return nil, errors.New("no context") }
	})
	o := f.defaults()
	signer, _ := f.mint(t, o)
	stream := f.serveStream(t, o.serial)
	if _, err := Hello(stream, signer, f.hostKey); err == nil {
		t.Fatal("a first connect without a host context was answered")
	}
	if n := f.srv.LiveSessions(); n != 0 {
		t.Fatalf("%d slots taken, want 0", n)
	}
}

func (c *testHostContext) End() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		c.owner.t.Errorf("a connection's host context was ended twice")
		return errTestContextEnded
	}
	c.ended = true
	return nil
}
