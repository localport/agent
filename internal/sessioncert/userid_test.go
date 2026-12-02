package sessioncert

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Verify keeps the subject extension's user_id on the admission; a subject
// without one admits with an empty UserID.
func TestVerifyKeepsTheUserID(t *testing.T) {
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, _, _ := ed25519.GenerateKey(rand.Reader)
	key, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{Prefix: "dev", SPKISHA256: "spki"}
	now := time.Now()
	for subject, want := range map[string]string{
		`{"subject":"user:ana","user_id":"u1"}`: "u1",
		`{"subject":"user:ana"}`:                "",
	} {
		cert := &ssh.Certificate{
			Key: key, Serial: 7, CertType: ssh.UserCert, ValidPrincipals: []string{"pi"},
			ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Minute).Unix()),
			Permissions: ssh.Permissions{
				CriticalOptions: map[string]string{OptionDevice: `{"tunnel":"t","prefix":"dev","spki_sha256":"spki"}`, OptionIdle: "60"},
				Extensions:      map[string]string{ExtKind: "terminal", ExtSubject: subject},
			},
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		adm, err := Verify(cert, "pi", []ed25519.PublicKey{caPub}, device, 7, now)
		if err != nil {
			t.Fatalf("Verify(%s): %v", subject, err)
		}
		if adm.UserID != want || adm.Subject != "user:ana" {
			t.Fatalf("Verify(%s): Subject %q, UserID %q; want user:ana, %q", subject, adm.Subject, adm.UserID, want)
		}
	}
}
