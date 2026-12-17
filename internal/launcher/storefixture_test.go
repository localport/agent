package launcher

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// The team signing root the store fixtures pin, and another team root whose
// documents a pinned store refuses.
var (
	fixtureRoot      = ed25519.NewKeyFromSeed(sha256Bytes("launcher fixture team root"))
	fixtureOtherRoot = ed25519.NewKeyFromSeed(sha256Bytes("launcher fixture other root"))
)

func sha256Bytes(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// pinDevice stores ref's first key set, version 1 under fixtureRoot, as enrolment does.
func pinDevice(t *testing.T, store *identity.Store, ref identity.Ref) {
	t.Helper()
	keys, err := store.TicketKeys(ref)
	if err != nil {
		t.Fatal(err)
	}
	set := identity.DeviceKeys{Version: 1, SigningRoot: b64(fixtureRoot.Public().(ed25519.PublicKey))}
	if err := keys.Replace(context.Background(), 0, set); err != nil {
		t.Fatal(err)
	}
}

// signedDocument is a document of kind for ref, issued now, signed by root.
func signedDocument(root ed25519.PrivateKey, kind string, ref identity.Ref, payload []byte) identity.SignedDocument {
	now := time.Now().Unix()
	raw := identity.EncodeDocument(identity.Document{Kind: kind, Team: ref.Team, Subject: ref.String(),
		Issued: now, Expires: now + 300, Payload: payload})
	return identity.SignedDocument{Document: b64(raw), Signature: b64(ed25519.Sign(root, raw))}
}

// rootAnswer is the answer fields naming root as signing root, with no rotation chain.
func rootAnswer(root ed25519.PrivateKey) map[string]any {
	return map[string]any{"signing_root": b64(root.Public().(ed25519.PublicKey)), "root_chain": []identity.SignedDocument{}}
}

// keySetFields is an empty key set at version for ref answering nonce, signed
// by root, as answer fields.
func keySetFields(root ed25519.PrivateKey, ref identity.Ref, nonce []byte, version uint64) map[string]any {
	p := identity.AppendField(nil, nonce)
	p = binary.BigEndian.AppendUint64(p, version)
	p = identity.AppendField(p, nil)        // no recording key
	p = binary.BigEndian.AppendUint32(p, 0) // session CA keys
	p = binary.BigEndian.AppendUint32(p, 0) // revoked kids
	p = binary.BigEndian.AppendUint32(p, 0) // receipt keys
	f := rootAnswer(root)
	f["key_set"] = signedDocument(root, identity.KindKeySet, ref, p)
	return f
}

// keySetAnswer is the key fetch answer body keySetFields describes.
func keySetAnswer(t *testing.T, root ed25519.PrivateKey, ref identity.Ref, nonce []byte, version uint64) []byte {
	t.Helper()
	return mustMarshal(t, keySetFields(root, ref, nonce, version))
}

// renewal describes a renewal answer: the certificate's key and device, and
// the root and certificate its device-cert document signs.
type renewal struct {
	// key is the public key the certificate certifies.
	key any
	// prefix names the device the certificate is for.
	prefix string
	// docRoot signs the device-cert document; docCert is the DER it covers,
	// the issued leaf when nil.
	docRoot ed25519.PrivateKey
	docCert []byte
}

// renewalAnswer is a POST /v1/devices/renew answer body for ref described by
// r, issued by a fresh self-signed CA, with a key set at version 2.
func renewalAnswer(t *testing.T, ref identity.Ref, r renewal) []byte {
	t.Helper()
	caKey, err := identity.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	spiffe, err := url.Parse("spiffe://01kpq7x2abcd34.mtls.localport.dev/device/tun12345/" + r.prefix)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(48 * time.Hour), URIs: []*url.URL{spiffe}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, r.key, caKey)
	if err != nil {
		t.Fatal(err)
	}
	docCert := r.docCert
	if docCert == nil {
		docCert = der
	}
	f := keySetFields(r.docRoot, ref, nil, 2)
	f["cert_pem"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f["renew_after"] = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	f["signed"] = signedDocument(r.docRoot, identity.KindDeviceCert, ref, identity.AppendField(nil, docCert))
	return mustMarshal(t, f)
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// csrKey is the public key of the DER certificate request csr.
func csrKey(t *testing.T, csr []byte) any {
	t.Helper()
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		t.Fatal(err)
	}
	return req.PublicKey
}

// pinnedStoreHolder is newStoreHolder with every device pinned to fixtureRoot.
func pinnedStoreHolder(t *testing.T) (*StoreHolder, map[identity.Ref]HeldKey) {
	t.Helper()
	h, keys := newStoreHolder(t)
	for ref := range keys {
		pinDevice(t, h.store, ref)
	}
	return h, keys
}
