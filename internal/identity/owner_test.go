package identity

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"testing"
)

// ownerSubjectVector is the DER Subject `CN=device, UID=<ownerVectorID>`; the
// server's device_owner_test.go encodes the same bytes with deviceOwnerName.
const (
	ownerSubjectVector = "3047310f300d0603550403130664657669636531343032060a0992268993f22c640101132438663063326434652d356131622d346333642d396537662d366135623463336432653166"
	ownerVectorID      = "8f0c2d4e-5a1b-4c3d-9e7f-6a5b4c3d2e1f"
)

func subjectLeaf(t *testing.T, derHex string) *x509.Certificate {
	t.Helper()
	der, err := hex.DecodeString(derHex)
	if err != nil {
		t.Fatal(err)
	}
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &rdns); err != nil || len(rest) != 0 {
		t.Fatalf("subject: %v, %d trailing bytes", err, len(rest))
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdns)
	return &x509.Certificate{Subject: name}
}

func leafWith(names ...pkix.AttributeTypeAndValue) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: "device", Names: names}}
}

func TestDeviceOwner(t *testing.T) {
	uid := func(v any) pkix.AttributeTypeAndValue { return pkix.AttributeTypeAndValue{Type: oidUserID, Value: v} }
	cn := pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "device"}
	for _, tc := range []struct {
		name   string
		leaf   *x509.Certificate
		want   string
		wantOK bool
	}{
		{"shared vector", subjectLeaf(t, ownerSubjectVector), ownerVectorID, true},
		{"one uid", leafWith(cn, uid("u1")), "u1", true},
		{"no uid", leafWith(cn), "", false},
		{"two uids", leafWith(uid("u1"), uid("u2")), "", false},
		{"two equal uids", leafWith(uid("u1"), uid("u1")), "", false},
		{"empty uid", leafWith(uid("")), "", false},
		{"non-string uid", leafWith(uid(42)), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DeviceOwner(tc.leaf)
			if ok != tc.wantOK || (ok && got != tc.want) {
				t.Fatalf("DeviceOwner = %q, %v; want %q, %v", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
