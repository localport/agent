package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/recording"
)

// The stub control plane signs testTeam's recording answers with
// testReceiptPriv under testReceiptKID.
const (
	testTeam       = "team0000000001"
	testReceiptKID = "rk-1"
)

var testReceiptPriv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

// testAnswerKeys is the device's key set for testTeam; refreshes counts the
// fetches an unknown kid triggers.
func testAnswerKeys(refreshes *atomic.Int32) *recording.AnswerKeys {
	return &recording.AnswerKeys{
		Team: testTeam,
		ReceiptKey: func(kid string) (ed25519.PublicKey, bool) {
			if kid != testReceiptKID {
				return nil, false
			}
			return testReceiptPriv.Public().(ed25519.PublicKey), true
		},
		Refresh: func(context.Context) error {
			if refreshes != nil {
				refreshes.Add(1)
			}
			return nil
		},
	}
}

// requestSignatureOf returns the signature r carries: in headers on a segment
// upload, in the body otherwise.
func requestSignatureOf(t *testing.T, r recordingRequest) (sig []byte, issued int64) {
	t.Helper()
	encoded, issuedText := r.header.Get(requestSignatureHeader), r.header.Get(requestIssuedHeader)
	if r.path != recordingSegmentPath {
		var body struct {
			RequestSignature string `json:"request_signature"`
			IssuedUnix       int64  `json:"issued_unix"`
		}
		if err := json.Unmarshal(r.body, &body); err != nil {
			t.Fatalf("%s body %s: %v", r.path, r.body, err)
		}
		encoded, issuedText = body.RequestSignature, strconv.FormatInt(body.IssuedUnix, 10)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(sig) == 0 {
		t.Fatalf("%s request signature %q: %v", r.path, encoded, err)
	}
	issued, err = strconv.ParseInt(issuedText, 10, 64)
	if err != nil {
		t.Fatalf("%s issued %q: %v", r.path, issuedText, err)
	}
	return sig, issued
}

// signedAnswer builds a control plane answer of kind for recording id, bound
// to the request by the SHA-256 of requestSig.
func signedAnswer(priv ed25519.PrivateKey, kid, kind, id string, requestSig, payload []byte) identity.SignedDocument {
	sum := sha256.Sum256(requestSig)
	now := time.Now().Unix()
	doc := identity.EncodeDocument(identity.Document{
		Kind: kind, Team: testTeam, Subject: id, Issued: now, Expires: now + 300,
		Payload: append(identity.AppendField(nil, sum[:]), payload...),
	})
	return identity.SignedDocument{
		Document:  base64.RawURLEncoding.EncodeToString(doc),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, doc)),
		KID:       kid,
	}
}

func receiptPayload(segments uint32, chain []byte, final bool) []byte {
	b := binary.BigEndian.AppendUint32(nil, segments)
	b = identity.AppendField(b, chain)
	if final {
		return append(b, 1)
	}
	return append(b, 0)
}

func refusalPayload(code string, index, retryAfter uint32) []byte {
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(identity.AppendField(nil, []byte(code)), index), retryAfter)
}

// receiptBody is a 200 body carrying a receipt for r.
func receiptBody(t *testing.T, r recordingRequest, segments uint32, chain []byte, final bool) string {
	t.Helper()
	sig, _ := requestSignatureOf(t, r)
	sd := signedAnswer(testReceiptPriv, testReceiptKID, identity.KindRecordingReceipt, r.header.Get(recordingIDHeader), sig, receiptPayload(segments, chain, final))
	return answerJSON(t, map[string]any{"status": "recording", "segments": segments, "receipt": sd})
}

func answerJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// honestAtlas answers each request with the receipt an honest control plane
// signs: an open with the segments it holds, a segment with the chain over
// the segments it received, a complete with its own count and final hash.
// Tests of the request slots send segments out of order; a receipt past a
// missing segment carries a stand-in chain.
type honestAtlas struct {
	t      *testing.T
	mu     sync.Mutex
	hashes map[string]map[uint32][32]byte
}

func newHonestAtlas(t *testing.T) func(recordingRequest) (int, string) {
	a := &honestAtlas{t: t, hashes: map[string]map[uint32][32]byte{}}
	return a.answer
}

func (a *honestAtlas) answer(r recordingRequest) (int, string) {
	id := r.header.Get(recordingIDHeader)
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.path {
	case recordingSegmentPath:
		index, _ := strconv.ParseUint(r.header.Get(recordingSegmentIndexHeader), 10, 32)
		hash, _ := base64.RawURLEncoding.DecodeString(r.header.Get(recordingSegmentSHA256Header))
		if a.hashes[id] == nil {
			a.hashes[id] = map[uint32][32]byte{}
		}
		a.hashes[id][uint32(index)] = [32]byte(hash)
		return http.StatusOK, receiptBody(a.t, r, uint32(index)+1, a.chain(id, uint32(index)+1), false)
	case recordingCompletePath:
		var body struct {
			Segments  uint32 `json:"segments"`
			FinalHash string `json:"final_hash"`
		}
		if err := json.Unmarshal(r.body, &body); err != nil {
			a.t.Errorf("complete body %s: %v", r.body, err)
		}
		finalHash, _ := base64.RawURLEncoding.DecodeString(body.FinalHash)
		return http.StatusOK, receiptBody(a.t, r, body.Segments, finalHash, true)
	}
	held := uint32(len(a.hashes[id]))
	return http.StatusOK, receiptBody(a.t, r, held, a.chain(id, held), r.header.Get(recordingFailedHeader) != "")
}

func (a *honestAtlas) chain(id string, n uint32) []byte {
	var chain []byte
	for i := range n {
		h, ok := a.hashes[id][i]
		if !ok {
			stand := sha256.Sum256(binary.BigEndian.AppendUint32(nil, n))
			return stand[:]
		}
		chain = recording.ChainStep(chain, h)
	}
	return chain
}
