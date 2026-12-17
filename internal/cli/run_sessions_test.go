package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/session"
)

// A renewed certificate acknowledged while its promotion is refused (the
// renewal lock is held, so Store.Load does not return it) serves sessions:
// the server checks session certificates against its SPKI and signs the
// accept frame with its key. A terminal certificate bound to it is accepted;
// one bound to another key is refused as for another device.
func TestDeviceSessionsUseTheRegisteredCertificate(t *testing.T) {
	sessionLauncher = probingLauncher{}
	t.Cleanup(func() { sessionLauncher = nil })
	store := sessionsStore(t)
	ticketKey := storeTicketKey(t, store)

	lock, err := security.OpenLockFile(filepath.Join(storeLockDir(t, store), ".renew.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if held, err := security.TryLockFile(lock); err != nil || !held {
		t.Fatalf("renewal lock: held=%v err=%v", held, err)
	}
	storePendingRenewal(t, store, sessionsRef, "eu")
	home := custodyHome(t, testHome(t, store))
	device := heldTestDevice(t, home, sessionsRef)
	reg := identity.NewDeviceRegistrar(device, nil)
	pending, err := reg.Present()
	if err != nil || !pending.Pending {
		t.Fatalf("Present = %+v, %v; want the pending renewal", pending, err)
	}
	reg.Registered(pending)
	if cur, err := store.Load(sessionsRef); err != nil || cur.Meta.Serial == pending.Serial {
		t.Fatalf("current = %v, %v; the test needs the promotion to lag the acknowledgement", cur, err)
	}
	renewed := pending.Certificate

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	spec := config.DeviceSpec{Name: "gw-01", Credential: reg, Capabilities: []string{"terminal"}, Logins: []string{me.Username}}
	state, err := deviceSessions(home, device, &spec, nil, nil, nil)
	if err != nil || spec.SessionHandler == nil {
		t.Fatalf("deviceSessions = %v, %v; want a session server", state, err)
	}
	defer state.lock.Close()
	// Recording answers verify for the device's team, under its held key set.
	if a := spec.RecordingAnswers; a == nil || a.Team != sessionsRef.Team || a.ReceiptKey == nil || a.Refresh == nil {
		t.Fatalf("RecordingAnswers = %+v, want the device team's receipt keys", a)
	}

	const serial = 78 // terminalSigner's
	mint := func(spki []byte) ssh.Signer { return terminalSigner(t, ticketKey, spki, me.Username) }
	renewedHost, err := ssh.NewPublicKey(renewed.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// The renewed key is the host key, and a certificate bound to it passes.
	if err := sshHandshake(t, spec.SessionHandler, serial, mint(renewed.Leaf.RawSubjectPublicKeyInfo), me.Username, renewedHost); err != nil {
		t.Fatalf("renewed: %v", err)
	}
	other := selfSignedDevice(t)
	if err := sshHandshake(t, spec.SessionHandler, serial, mint(other.Leaf.RawSubjectPublicKeyInfo), me.Username, renewedHost); err == nil {
		t.Error("a certificate bound to another device key passed userauth")
	}
}

// storeTicketKey stores a key set for sessionsRef in store whose one ticket
// key it returns.
func storeTicketKey(t *testing.T, store *identity.Store) ed25519.PrivateKey {
	t.Helper()
	ticketKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	keys, err := store.TicketKeys(sessionsRef)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(ticketKey.Public().(ed25519.PublicKey))
	if err := keys.Replace(context.Background(), keys.HintMark(), identity.DeviceKeys{SigningRoot: "1N81LwA_YLKU5bnQ6BkB4tG7InMEtw3c1PTMXFBCZmw", TicketKeys: []identity.TicketKey{{KID: "k1", PublicKey: pub}}}); err != nil {
		t.Fatal(err)
	}
	return ticketKey
}

// sshHandshake serves one stream and runs an SSH client's handshake and
// userauth on it.
func sshHandshake(t *testing.T, h interface {
	Serve(net.Conn, [16]byte, uint64, string) bool
}, serial uint64, signer ssh.Signer, user string, hostKey ssh.PublicKey) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan struct{})
	go func() {
		defer close(served)
		agentSide, err := ln.Accept()
		if err != nil {
			return
		}
		defer agentSide.Close()
		h.Serve(agentSide, [16]byte{1}, serial, "")
	}()
	clientSide, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = clientSide.Close()
		<-served
	}()
	_ = clientSide.SetDeadline(time.Now().Add(10 * time.Second))
	cr, err := session.Hello(clientSide, signer, hostKey)
	if err != nil {
		return err
	}
	attached := make(chan struct{})
	go func() {
		defer close(attached)
		cr.Conn.Attach(clientSide, 0)
	}()
	c, _, _, err := ssh.NewClientConn(cr.Conn, "gw-01", &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 10 * time.Second,
	})
	if err == nil {
		_ = c.Close()
	} else {
		cr.Conn.End(err)
	}
	<-attached
	return err
}

func selfSignedDevice(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gw-01"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

var sessionsRef = identity.Ref{Team: "01kpq7x2abcd34", Kind: identity.KindDevice, Identity: "tun12345.gw-01"}

// sessionsStore is a store holding sessionsRef's credential, whose key the
// in-process custody signs with.
func sessionsStore(t *testing.T) *identity.Store {
	t.Helper()
	store := &identity.Store{Root: t.TempDir()}
	storeDeviceCredential(t, store, sessionsRef, "eu")
	return store
}

func storeLockDir(t *testing.T, store *identity.Store) string {
	t.Helper()
	dir, err := store.LockDir(sessionsRef)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// sessionsLockDir is the identity's agent state directory, holding .sessions.lock.
func sessionsLockDir(t *testing.T, home deviceHome) string {
	t.Helper()
	dir, err := home.state.EnsureIdentityDir(sessionsRef)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// A second process on the same identity cannot take .sessions.lock and sets
// no session handler; the revoked-kid hook is still set.
func TestDeviceSessionsNeedTheSessionsLock(t *testing.T) {
	store := sessionsStore(t)
	home := custodyHome(t, testHome(t, store))
	held, err := session.LockSessions(sessionsLockDir(t, home))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	device := heldTestDevice(t, home, sessionsRef)
	spec := config.DeviceSpec{
		Name: "gw-01", Credential: identity.NewDeviceRegistrar(device, nil), Capabilities: []string{"terminal"},
	}
	state, err := deviceSessions(home, device, &spec, nil, nil, nil)
	if !errors.Is(err, session.ErrSessionsLocked) || state != nil {
		t.Fatalf("deviceSessions = %v, %v; want ErrSessionsLocked", state, err)
	}
	if spec.SessionHandler != nil {
		t.Fatal("a session handler was set without the sessions lock")
	}
	if spec.HintRevoked == nil {
		t.Fatal("HintRevoked is not set")
	}
}

// A device serving sessions holds no lock in the custody store: a purge runs
// at once, and the sessions lock lives in the agent state directory.
func TestDeviceSessionsHoldNoStoreLock(t *testing.T) {
	store := sessionsStore(t)
	home := custodyHome(t, testHome(t, store))
	device := heldTestDevice(t, home, sessionsRef)
	spec := config.DeviceSpec{
		Name: "gw-01", Credential: identity.NewDeviceRegistrar(device, nil), Capabilities: []string{"terminal"},
	}
	state, err := deviceSessions(home, device, &spec, nil, nil, nil)
	if err != nil || state == nil {
		t.Fatalf("deviceSessions = %v, %v; want a session state", state, err)
	}
	defer state.lock.Close()
	if _, err := session.LockSessions(sessionsLockDir(t, home)); !errors.Is(err, session.ErrSessionsLocked) {
		t.Fatalf("second sessions lock in the state directory = %v, want ErrSessionsLocked", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := store.PurgeDevices(ctx, nil); err != nil {
		t.Fatalf("purge while the device serves sessions = %v, want it to run", err)
	}
}

// In a process the session launcher does not serve (AG022), a device with
// desktop keeps its desktop sessions and drops only the login kinds; one
// without desktop gets no session server.
func TestDeviceSessionsRefuseOnlyTheLoginKinds(t *testing.T) {
	refused := errors.New("AG022")
	sessionAccountCheck = func() error { return refused }
	t.Cleanup(func() { sessionAccountCheck = checkSessionAccount })
	store := sessionsStore(t)
	home := custodyHome(t, testHome(t, store))
	device := heldTestDevice(t, home, sessionsRef)

	spec := config.DeviceSpec{
		Name: "gw-01", Credential: identity.NewDeviceRegistrar(device, nil),
		Capabilities: []string{"terminal", "files", "forwarding", "desktop"}, Logins: []string{"pi"},
		Desktop: []string{"rdp"}, RDPTarget: config.DefaultRDPTarget, SessionAuth: "pam",
	}
	state, err := deviceSessions(home, device, &spec, nil, nil, nil)
	if err != nil || state == nil || spec.SessionHandler == nil {
		t.Fatalf("deviceSessions = %v, %v; want a desktop session server", state, err)
	}
	defer state.lock.Close()
	if !errors.Is(state.loginsRefused, refused) {
		t.Fatalf("loginsRefused = %v, want the account refusal", state.loginsRefused)
	}
	if len(spec.Capabilities) != 1 || spec.Capabilities[0] != "desktop" || spec.Logins != nil || spec.SessionAuth != "" {
		t.Fatalf("spec capabilities %v logins %v auth %q, want desktop alone", spec.Capabilities, spec.Logins, spec.SessionAuth)
	}

	loginsOnly := config.DeviceSpec{
		Name: "gw-01", Credential: identity.NewDeviceRegistrar(device, nil),
		Capabilities: []string{"terminal"}, Logins: []string{"pi"},
	}
	if state, err := deviceSessions(home, device, &loginsOnly, nil, nil, nil); !errors.Is(err, refused) || state != nil {
		t.Fatalf("deviceSessions without desktop = %v, %v; want the refusal", state, err)
	}
}

// A device that enables no session capability gets no session server.
func TestDeviceSessionsNeedACapability(t *testing.T) {
	store := sessionsStore(t)
	home := custodyHome(t, testHome(t, store))
	device := heldTestDevice(t, home, sessionsRef)
	spec := config.DeviceSpec{Name: "gw-01", Credential: identity.NewDeviceRegistrar(device, nil)}
	state, err := deviceSessions(home, device, &spec, nil, nil, nil)
	if err != nil || state != nil || spec.SessionHandler != nil {
		t.Fatalf("deviceSessions = %v, %v, handler %v; want none", state, err, spec.SessionHandler)
	}
}

// probingLauncher answers the probe before a terminal session, starting nothing.
type probingLauncher struct{}

func (probingLauncher) Probe(context.Context) (launcher.Probe, error) {
	return launcher.Probe{PAM: true, FullDiskAccess: launcher.FullDiskAccessUnknown}, nil
}

func (probingLauncher) Start(context.Context, launcher.Request, *os.File) (*launcher.Session, error) {
	return nil, launcher.Refusal(launcher.CodeInternal)
}
