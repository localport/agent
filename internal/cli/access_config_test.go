package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/access"
)

// writeClientBundle writes a client certificate signed by a test CA, its key
// and the CA as one PEM file at 0600, the shape --pem reads.
func writeClientBundle(t *testing.T, path string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "client"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// An access config whose later entry fails to build starts no forward: every
// entry is built before any runs.
func TestAccessConfigStartsNothingWhenAnEntryFails(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	writeClientBundle(t, filepath.Join(dir, "good.pem"))
	// It exists, so the config loads; it holds no certificate, so its entry
	// fails to build.
	if err := os.WriteFile(filepath.Join(dir, "bad.pem"), []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "access.yaml")
	body := "version: 1\naccess:\n" +
		"  - device: gw-01.eu.localport.dev\n    pem: " + filepath.Join(dir, "good.pem") + "\n    forward: [\"0:22\"]\n" +
		"  - device: gw-02.eu.localport.dev\n    pem: " + filepath.Join(dir, "bad.pem") + "\n    forward: [\"0:22\"]\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 2)
	prev := runProxy
	t.Cleanup(func() { runProxy = prev })
	runProxy = func(context.Context, *access.Proxy) error {
		started <- struct{}{}
		return nil
	}
	// The first entry builds; the second fails on its file.
	if err := runAccessFromConfig(cfg); err == nil || !strings.Contains(err.Error(), "gw-02") {
		t.Fatalf("runAccessFromConfig = %v, want the second entry's failure", err)
	}
	// A forward started before the failure was spawned already: it reports
	// within the wait.
	select {
	case <-started:
		t.Fatal("a forward started although a later entry failed")
	case <-time.After(time.Second):
	}
}
