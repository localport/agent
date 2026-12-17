//go:build linux || darwin

package session

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/localport/agent/internal/sessioncert"
)

// ownerLeaf is a device certificate naming uids as RFC 4519 uid attributes.
func ownerLeaf(uids ...string) *x509.Certificate {
	var names []pkix.AttributeTypeAndValue
	for _, u := range uids {
		names = append(names, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: u})
	}
	return &x509.Certificate{Subject: pkix.Name{CommonName: "device", Names: names}}
}

// An OwnerOnly device admits terminal, ssh and files certificates of its
// owner only; a device without OwnerOnly and desktop kinds ignore the owner.
func TestOwnerOnlyAdmission(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ownerOnly bool
		leaf      *x509.Certificate
		adm       sessioncert.Admission
		want      error
	}{
		{"owner terminal", true, ownerLeaf("u1"), sessioncert.Admission{Kind: "terminal", Login: "pi", UserID: "u1"}, nil},
		{"owner ssh", true, ownerLeaf("u1"), sessioncert.Admission{Kind: "ssh", Login: "pi", UserID: "u1"}, nil},
		{"owner files", true, ownerLeaf("u1"), sessioncert.Admission{Kind: "files", Login: "pi", UserID: "u1"}, nil},
		{"other person", true, ownerLeaf("u1"), sessioncert.Admission{Kind: "ssh", Login: "pi", UserID: "u2"}, errNotOwner},
		{"no user id", true, ownerLeaf("u1"), sessioncert.Admission{Kind: "ssh", Login: "pi"}, errNotOwner},
		{"ownerless device", true, ownerLeaf(), sessioncert.Admission{Kind: "ssh", Login: "pi", UserID: "u1"}, errNoOwner},
		{"two owners", true, ownerLeaf("u1", "u1"), sessioncert.Admission{Kind: "ssh", Login: "pi", UserID: "u1"}, errNoOwner},
		{"not owner only", false, ownerLeaf(), sessioncert.Admission{Kind: "ssh", Login: "pi", UserID: "u2"}, nil},
		{"desktop kind", true, ownerLeaf(), sessioncert.Admission{Kind: "vnc", Login: sessioncert.DesktopPrincipal, UserID: "u2"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := tc.leaf
			s := &Server{launcher: &fakeLauncher{}, cfg: ServerConfig{
				Capabilities: []string{"terminal", "ssh", "files", "desktop"},
				Logins:       []string{"pi"},
				Desktop:      []string{"vnc"},
				OwnerOnly:    tc.ownerOnly,
				Certificate: func() (*tls.Certificate, bool) {
					return &tls.Certificate{Certificate: [][]byte{{0}}, Leaf: leaf}, true
				},
			}}
			err := s.localRefusal(&tc.adm)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("localRefusal = %v; want %v", err, tc.want)
			}
			if err != nil && !errors.Is(err, sessioncert.ErrRefused) {
				t.Fatalf("localRefusal = %v; want a certificate refusal", err)
			}
			if r, ok := tc.want.(*policyRefusal); ok {
				if got, want := refusalBanner(err), "localport: "+r.Code+"\r\n"; got != want {
					t.Fatalf("banner %q, want %q", got, want)
				}
			}
		})
	}
}
