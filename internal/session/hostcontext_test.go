//go:build linux || darwin

package session

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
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
	// refuseAdmit fails every Admit, as when the launcher's own checks refuse.
	refuseAdmit atomic.Bool
	// password is the one password Logon accepts.
	password string
	// hostSigns counts the SSH host signatures made, one per key exchange.
	hostSigns atomic.Int32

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

	mu         sync.Mutex
	ended      bool
	certKey    ssh.PublicKey
	transcript []byte
	// admitted is the admission name Admit returned.
	admitted string
	// logons are the passwords Logon received; loggedOn is set by the one
	// that matched owner.password.
	logons   []string
	loggedOn bool
}

// Logon accepts owner.password on an admitted context, once, as the
// launcher's logon does; any other password is refused.
func (c *testHostContext) Logon(password []byte) error {
	if err := c.live(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.admitted == "" || c.loggedOn {
		return errors.New("test host context: logon out of sequence")
	}
	c.logons = append(c.logons, string(password))
	if string(password) != c.owner.password {
		return errTestLogonRefused
	}
	c.loggedOn = true
	return nil
}

var errTestLogonRefused = errors.New("test host context: logon refused")

// logons returns every password Logon received, oldest context first.
func (h *testHostContexts) logons() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var all []string
	for _, c := range h.opened {
		c.mu.Lock()
		all = append(all, c.logons...)
		c.mu.Unlock()
	}
	return all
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
	s.c.owner.hostSigns.Add(1)
	return s.c.owner.signer.Sign(rand, data)
}

// SignHelloReply draws the nonce and signs the reply as the launcher does,
// and keeps the certificate key and transcript Admit checks the finish with.
func (c *testHostContext) SignHelloReply(client, agentKey, handle []byte) (nonce, sig []byte, err error) {
	if err := c.live(); err != nil {
		return nil, nil, err
	}
	hello, _, err := prelude.ParseClient(client)
	if err != nil || hello == nil {
		return nil, nil, errors.New("test host context: not a client hello")
	}
	cert, err := parsePreludeCert(hello.Cert)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, prelude.NonceLen)
	_, _ = rand.Read(nonce)
	reply := prelude.HelloReply{Status: prelude.StatusOK, Nonce: nonce, AgentKey: agentKey, Handle: handle, HostKey: c.owner.signer.PublicKey().Marshal()}
	th := prelude.FirstTranscript(*hello, reply)
	if sig, err = signPrelude(c.owner.signer, prelude.AgentSigContext, th); err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	c.certKey, c.transcript = cert.Key, th
	c.mu.Unlock()
	return nonce, sig, nil
}

// Admit checks the finish over the signed reply's transcript, as the
// launcher does, and returns a fresh admission name; owner.refuseAdmit
// refuses every admit.
func (c *testHostContext) Admit(finish []byte, _ uint64) (string, error) {
	if err := c.live(); err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transcript == nil || c.admitted != "" {
		return "", errors.New("test host context: admit out of sequence")
	}
	if c.owner.refuseAdmit.Load() || !verifyPrelude(c.certKey, prelude.ClientSigContext, c.transcript, finish) {
		return "", errTestAdmitRefused
	}
	var name [16]byte
	_, _ = rand.Read(name[:])
	c.admitted = hex.EncodeToString(name[:])
	return c.admitted, nil
}

var errTestAdmitRefused = errors.New("test host context: admission refused")

func (c *testHostContext) SignResumeReply(client, agentKey []byte) ([]byte, error) {
	if err := c.live(); err != nil {
		return nil, err
	}
	_, resume, err := prelude.ParseClient(client)
	if err != nil || resume == nil {
		return nil, errors.New("test host context: not a client resume")
	}
	reply := prelude.ResumeReply{Status: prelude.StatusOK, AgentKey: agentKey}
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
