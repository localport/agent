//go:build windows

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// An ssh.exe holding the certificate (opened without delete sharing) makes
// the renewal's replace fail: ensureCert keeps the current certificate and
// URL and returns nil.
func TestSSHCertKeepsTheCertificateAnSSHHolds(t *testing.T) {
	target := newSSHTarget(t)
	now := time.Now()
	m := newFakeMint(t, now)
	if err := target.ensureCert(context.Background(), "pi", anyCredential(m.mint), now); err != nil {
		t.Fatal(err)
	}
	f := target.files("pi")
	cert, _ := os.ReadFile(f.cert)
	edgeURL, _ := os.ReadFile(f.url)
	held, err := os.Open(f.cert)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := target.ensureCert(context.Background(), "pi", anyCredential(m.mint), now.Add(m.life-90*time.Second)); err != nil || m.calls != 2 {
		t.Fatalf("ensureCert = %v, calls %d; want nil after one renewal", err, m.calls)
	}
	if got, _ := os.ReadFile(f.cert); !bytes.Equal(got, cert) {
		t.Error("the certificate changed")
	}
	if got, _ := os.ReadFile(f.url); !bytes.Equal(got, edgeURL) {
		t.Error("the URL changed")
	}
}

// A client file held without delete sharing makes Remove fail and keep the
// credential, so running it again finishes both.
func TestRemoveKeepsTheCredentialWhenSSHFilesAreHeld(t *testing.T) {
	target := newSSHTarget(t)
	now := time.Now()
	if err := target.ensureCert(context.Background(), "pi", anyCredential(newFakeMint(t, now).mint), now); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(target.files("pi").cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.store.Remove(context.Background(), target.ref); !errors.Is(err, errcode.New(errcode.SSHClientFiles)) {
		t.Fatalf("Remove with a held client file = %v; want AG105", err)
	}
	if _, err := target.store.Load(target.ref); err != nil {
		t.Fatalf("credential after a failed removal: %v", err)
	}
	held.Close()
	if err := target.store.Remove(context.Background(), target.ref); err != nil {
		t.Fatalf("Remove again: %v", err)
	}
}
