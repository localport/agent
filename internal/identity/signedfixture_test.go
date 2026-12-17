package identity

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The test team signing root is the contract vector's, which the control
// plane's tests pin too.
var (
	testRootPriv = ed25519.NewKeyFromSeed(mustHex("4e1940aac20b84c9f5add1b787c4046978b7da9a164d31e1964ed5a165a3e1f7"))
	testRootPub  = testRootPriv.Public().(ed25519.PublicKey)
	testRootPin  = Pin(testRootPub)
	// testJoinToken and testSetupToken carry testRootPin.
	testJoinToken  = JoinTokenPrefix + strings.Repeat("a", joinSecretLength) + "_" + testRootPin
	testSetupToken = SetupTokenPrefix + strings.Repeat("A", setupSecretLength) + "_" + testRootPin
)

var testVersion atomic.Uint64

// nextTestVersion returns a key-set version above every earlier call's.
func nextTestVersion() uint64 { return testVersion.Add(1) }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

var appendField = AppendField

func signDocument(priv ed25519.PrivateKey, d Document) SignedDocument {
	raw := EncodeDocument(d)
	return SignedDocument{Document: encodeB64(raw), Signature: encodeB64(ed25519.Sign(priv, raw))}
}

// freshDocument is a document issued now that expires in five minutes.
func freshDocument(kind, team, subject string, payload []byte) Document {
	now := time.Now().Unix()
	return Document{Kind: kind, Team: team, Subject: subject, Issued: now, Expires: now + 300, Payload: payload}
}

func appendKeyList(b []byte, keys []TicketKey) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(keys)))
	for _, k := range keys {
		pub, err := decodeB64(k.PublicKey)
		if err != nil {
			panic(err)
		}
		b = appendField(appendField(b, []byte(k.KID)), pub)
	}
	return b
}

// keySetPayload encodes set and nonce as a key-set payload.
func keySetPayload(nonce []byte, set DeviceKeys) []byte {
	b := appendField(nil, nonce)
	b = binary.BigEndian.AppendUint64(b, set.Version)
	var rec []byte
	if set.RecordingKey != "" {
		rec = mustB64(set.RecordingKey)
	}
	b = appendField(b, rec)
	b = appendKeyList(b, set.TicketKeys)
	b = binary.BigEndian.AppendUint32(b, uint32(len(set.RevokedKIDs)))
	for _, kid := range set.RevokedKIDs {
		b = appendField(b, []byte(kid))
	}
	return appendKeyList(b, set.ReceiptKeys)
}

func mustB64(s string) []byte {
	b, err := decodeB64(s)
	if err != nil {
		panic(err)
	}
	return b
}

// signedKeySet is a key set answer for ref signed by the test root.
func signedKeySet(ref Ref, nonce []byte, set DeviceKeys) keySetAnswer {
	sd := signDocument(testRootPriv, freshDocument(KindKeySet, ref.Team, ref.String(), keySetPayload(nonce, set)))
	return keySetAnswer{KeySet: &sd, RootAnswer: testRootAnswer()}
}

// signedDeviceCert is the device-cert document for device ref over the leaf
// of certPEM, signed by the test root.
func signedDeviceCert(ref Ref, certPEM []byte) *SignedDocument {
	leaf, err := leafOf(certPEM)
	if err != nil {
		panic(err)
	}
	sd := signDocument(testRootPriv, freshDocument(KindDeviceCert, ref.Team, ref.String(), appendField(nil, leaf.Raw)))
	return &sd
}

// keySetFields is signedKeySet as answer fields.
func keySetFields(ref Ref, nonce []byte, set DeviceKeys) map[string]any {
	a := signedKeySet(ref, nonce, set)
	return map[string]any{"key_set": a.KeySet, "signing_root": a.SigningRoot, "root_chain": a.RootChain}
}

func testRootAnswer() RootAnswer {
	return RootAnswer{SigningRoot: encodeB64(testRootPub), RootChain: []SignedDocument{}}
}

// rotationDocument is old's rotation to next for team, signed by signer.
func rotationDocument(signer ed25519.PrivateKey, team string, old, next ed25519.PublicKey) SignedDocument {
	payload := appendField(appendField(nil, old), next)
	return signDocument(signer, freshDocument(KindRootRotation, team, "", payload))
}

// signedMintFor pins cur to the test root and returns a mint answer for it
// that carries sc, signed by the test root.
func signedMintFor(t *testing.T, cur *Material, sc SessionCertificate) map[string]any {
	t.Helper()
	leaf, err := leafOf(cur.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	cur.Meta.SigningRoot = encodeB64(testRootPub)
	payload := appendField(appendField(appendField(appendField(nil, []byte(sc.Certificate)), []byte(sc.URL)), []byte(sc.HostKey)), []byte(sc.DeviceHost))
	sd := signDocument(testRootPriv, freshDocument(KindMint, cur.Meta.Team, leaf.SerialNumber.Text(16), payload))
	return map[string]any{
		"certificate": sc.Certificate, "url": sc.URL, "host_key": sc.HostKey, "device_host": sc.DeviceHost,
		"signed": sd, "signing_root": encodeB64(testRootPub), "root_chain": []SignedDocument{},
	}
}

// enrolRef is the device the enrolment fixtures enrol.
var enrolRef = Ref{Team: "01kpq7x2abcd34", Kind: KindDevice, Identity: "tun12345.gw-01"}

// versioned is set under a new version.
func versioned(set DeviceKeys) DeviceKeys {
	set.Version = nextTestVersion()
	return set
}

func mustRefFromCert(t *testing.T, leaf *x509.Certificate) Ref {
	t.Helper()
	ref, err := RefFromCert(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// verified is set as a verification against the test root hands it to Replace.
func verified(set DeviceKeys) DeviceKeys {
	set.SigningRoot = encodeB64(testRootPub)
	set.walkedFrom = testRootPin
	return set
}
