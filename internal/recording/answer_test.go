package recording

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
)

// The contract vector the control plane's tests pin too: the agent's segment
// request document and the receipt and refusal over it, signed by receipt key rk-1.
const (
	vectorTeam        = "team0000000001"
	vectorRecordingID = "0190d7a2-0000-7000-8000-000000000001"
	vectorIssued      = 1767225600
	vectorRootSeed    = "4e1940aac20b84c9f5add1b787c4046978b7da9a164d31e1964ed5a165a3e1f7"
	vectorSegmentDoc  = "0000001e6c6f63616c706f7274207265636f7264696e672d726571756573742076310000000e7465616d303030303030303030310000002430313930643761322d303030302d373030302d383030302d303030303030303030303031000000006955b900000000006955ba2c00000037000000077365676d656e740000000300001000000000201111111111111111111111111111111111111111111111111111111111111111"
	vectorReceiptDoc  = "0000001e6c6f63616c706f7274207265636f7264696e672d726563656970742076310000000e7465616d303030303030303030310000002430313930643761322d303030302d373030302d383030302d303030303030303030303031000000006955b900000000006955ba2c0000004d0000002022222222222222222222222222222222222222222222222222222222222222220000000400000020333333333333333333333333333333333333333333333333333333333333333300"
	vectorReceiptSig  = "e9VM8yHES8vqaIEY3QPtUKbEhiF7x_FCPl5HCw9JkPdrr6DT3oj6FBfI82NtEuOc2DpWRgrgb1Tc0CPTh4sTDg"
	vectorRefusalDoc  = "0000001e6c6f63616c706f7274207265636f7264696e672d7265667573616c2076310000000e7465616d303030303030303030310000002430313930643761322d303030302d373030302d383030302d303030303030303030303031000000006955b900000000006955ba2c0000003f0000002022222222222222222222222222222222222222222222222222222222222222220000000f7265636f7264696e675f71756f74610000000400000e10"
	vectorRefusalSig  = "WfcGcbxsm0OHDWJ6SMvU98ZAUpfZwELG_bdkRxmYaZ9rfRXnMAsrnPZKCAMrFQujiq8rUvljJFikVR4IJIDGDw"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRequestDocumentMatchesTheTestVector(t *testing.T) {
	payload := SegmentRequest(3, 4096, bytes.Repeat([]byte{0x11}, 32))
	if got := requestDocument(vectorTeam, vectorRecordingID, vectorIssued, payload); !bytes.Equal(got, mustHex(t, vectorSegmentDoc)) {
		t.Fatalf("segment request document\n got %x\nwant %s", got, vectorSegmentDoc)
	}
}

func TestReceiptMatchesTheTestVector(t *testing.T) {
	raw := mustHex(t, vectorReceiptDoc)
	pub := ed25519.NewKeyFromSeed(mustHex(t, vectorRootSeed)).Public().(ed25519.PublicKey)
	sd := identity.SignedDocument{Document: base64.RawURLEncoding.EncodeToString(raw), Signature: vectorReceiptSig, KID: "rk-1"}
	payload, err := identity.VerifySigned(pub, sd, identity.KindRecordingReceipt, vectorTeam, vectorRecordingID, time.Unix(vectorIssued+100, 0))
	if err != nil {
		t.Fatalf("vector receipt: %v", err)
	}
	f := identity.NewFields(payload)
	request, segments, chain, final := f.Field(), f.U32(), f.Field(), f.U8()
	if err := f.Done(); err != nil || !bytes.Equal(request, bytes.Repeat([]byte{0x22}, 32)) || segments != 4 ||
		!bytes.Equal(chain, bytes.Repeat([]byte{0x33}, 32)) || final != 0 {
		t.Fatalf("receipt payload %x %d %x %d: %v", request, segments, chain, final, err)
	}
	// The encoder the test fixtures sign with yields the vector's bytes.
	d, err := identity.DecodeDocument(raw)
	if err != nil || !bytes.Equal(identity.EncodeDocument(d), raw) {
		t.Fatalf("receipt document does not round-trip: %v", err)
	}
}

// The vector's refusal carries the signed retry_after after the index.
func TestRefusalMatchesTheTestVector(t *testing.T) {
	raw := mustHex(t, vectorRefusalDoc)
	pub := ed25519.NewKeyFromSeed(mustHex(t, vectorRootSeed)).Public().(ed25519.PublicKey)
	sd := identity.SignedDocument{Document: base64.RawURLEncoding.EncodeToString(raw), Signature: vectorRefusalSig, KID: "rk-1"}
	payload, err := identity.VerifySigned(pub, sd, identity.KindRecordingRefusal, vectorTeam, vectorRecordingID, time.Unix(vectorIssued+100, 0))
	if err != nil {
		t.Fatalf("vector refusal: %v", err)
	}
	f := identity.NewFields(payload)
	request, code, index, retryAfter := f.Field(), string(f.Field()), f.U32(), f.U32()
	if err := f.Done(); err != nil || !bytes.Equal(request, bytes.Repeat([]byte{0x22}, 32)) || code != CodeQuota || index != 4 || retryAfter != 3600 {
		t.Fatalf("refusal payload %x %q %d %d: %v", request, code, index, retryAfter, err)
	}
}
