//go:build !windows

package cli

import (
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/identity"
)

// An unprivileged run's custody starts its sessions as its own user and its
// devices admit only their owner: a terminal certificate the same device
// accepts without owner-only custody is refused no_owner, since the test
// credential names no owner.
func TestUnprivilegedCustodyServesOnlyTheOwner(t *testing.T) {
	t.Setenv(identity.HomeEnv, t.TempDir())
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	own, err := invoker{goos: runtime.GOOS, current: me.Username}.withCustody(false)
	if err != nil {
		t.Fatal(err)
	}
	ownerOnly, starts := own.custody.ownerOnly, own.custody.starts
	own.custody.close()
	if !ownerOnly || starts == nil {
		t.Fatalf("unprivileged custody: ownerOnly=%v starts=%v; want own-uid starts, owner only", ownerOnly, starts)
	}

	sessionLauncher = probingLauncher{}
	t.Cleanup(func() { sessionLauncher = nil })
	store := sessionsStore(t)
	ticketKey := storeTicketKey(t, store)
	home := custodyHome(t, testHome(t, store))
	device := heldTestDevice(t, home, sessionsRef)
	reg := identity.NewDeviceRegistrar(device, nil)
	p, err := reg.Present()
	if err != nil {
		t.Fatal(err)
	}
	reg.Registered(p)
	hostKey, err := ssh.NewPublicKey(p.Certificate.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	const serial = 78 // terminalSigner's
	signer := terminalSigner(t, ticketKey, p.Certificate.Leaf.RawSubjectPublicKeyInfo, me.Username)
	handshake := func() ([]string, error) {
		var events []string
		spec := config.DeviceSpec{Name: "gw-01", Credential: reg, Capabilities: []string{"terminal"}, Logins: []string{me.Username}}
		state, err := deviceSessions(home, device, &spec, nil, nil, func(e string) { events = append(events, e) })
		if err != nil {
			t.Fatal(err)
		}
		defer state.lock.Close()
		err = sshHandshake(t, spec.SessionHandler, serial, signer, me.Username, hostKey)
		return events, err
	}
	if _, err := handshake(); err != nil {
		t.Fatalf("without owner-only custody: %v", err)
	}
	file := config.LocalConfigFile{Path: filepath.Join(t.TempDir(), "config.yaml")}
	if err := home.custody.serveOwnSessions(file); err != nil {
		t.Fatal(err)
	}
	events, err := handshake()
	if err == nil || !slices.ContainsFunc(events, func(e string) bool { return strings.Contains(e, "no_owner") }) {
		t.Fatalf("owner-only custody = %v, events %q; want a no_owner refusal", err, events)
	}
}
