package recording

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/localport/agent/internal/identity"
)

// requestLifetime is how long a signed recording request stays valid.
const requestLifetime = 5 * time.Minute

// Operation names, the first field of every recording-request payload.
const (
	requestOpen       = "open"
	requestFailedOpen = "failed_open"
	requestSegment    = "segment"
	requestComplete   = "complete"
)

// RequestProof is an attempt's ASN.1 DER signature over the SHA-256 of its
// request document, with the document's issued time. A signed answer is bound
// to the SHA-256 of Signature.
type RequestProof struct {
	Signature  []byte
	IssuedUnix int64
}

// Signer makes a device's recording signatures. The key's holder builds each
// digest from the fields given: OpenDigest, OpenFailedDigest, CompleteDigest,
// or RequestDigest over the matching *Request payload at its current second.
type Signer interface {
	SignOpen(id, sessionID string, wrappedDEK, keySHA256 []byte) ([]byte, error)
	SignOpenFailed(id, sessionID string, keySHA256 []byte, reason string) ([]byte, error)
	SignComplete(id string, wrappedDEK []byte, done Completion) ([]byte, error)
	SignOpenRequest(id, sessionID string, wrappedDEK, certificate, proofSignature []byte) (RequestProof, error)
	SignFailedOpenRequest(id, sessionID, reason string, proofSignature []byte) (RequestProof, error)
	SignSegmentRequest(id string, index, size uint32, sum []byte) (RequestProof, error)
	SignCompleteRequest(id string, done Completion, proofSignature []byte) (RequestProof, error)
}

// SignRequest signs the request document for recording id with payload, one
// of the *Request encodings. Each attempt signs anew.
func SignRequest(signer crypto.Signer, team, id string, issued time.Time, payload []byte) (RequestProof, error) {
	unix := issued.Unix()
	sig, err := Sign(signer, RequestDigest(team, id, unix, payload))
	if err != nil {
		return RequestProof{}, err
	}
	return RequestProof{Signature: sig, IssuedUnix: unix}, nil
}

// RequestDigest returns the SHA-256 of the request document SignRequest signs.
func RequestDigest(team, id string, issued int64, payload []byte) []byte {
	sum := sha256.Sum256(requestDocument(team, id, issued, payload))
	return sum[:]
}

func requestDocument(team, id string, issued int64, payload []byte) []byte {
	return identity.EncodeDocument(identity.Document{
		Kind:    identity.KindRecordingRequest,
		Team:    team,
		Subject: id,
		Issued:  issued,
		Expires: issued + int64(requestLifetime/time.Second),
		Payload: payload,
	})
}

// OpenRequest is an open's payload:
// field(op) field(session_id) field(wrapped_dek) field(certificate) field(proof_signature).
func OpenRequest(sessionID string, wrappedDEK, certificate, proofSignature []byte) []byte {
	b := identity.AppendField(nil, []byte(requestOpen))
	b = identity.AppendField(b, []byte(sessionID))
	b = identity.AppendField(b, wrappedDEK)
	b = identity.AppendField(b, certificate)
	return identity.AppendField(b, proofSignature)
}

// FailedOpenRequest is a failed open's payload:
// field(op) field(session_id) field(reason) field(proof_signature).
func FailedOpenRequest(sessionID, reason string, proofSignature []byte) []byte {
	b := identity.AppendField(nil, []byte(requestFailedOpen))
	b = identity.AppendField(b, []byte(sessionID))
	b = identity.AppendField(b, []byte(reason))
	return identity.AppendField(b, proofSignature)
}

// SegmentRequest is a segment upload's payload: field(op) u32(index) u32(size) field(sha256).
func SegmentRequest(index, size uint32, sum []byte) []byte {
	b := identity.AppendField(nil, []byte(requestSegment))
	b = binary.BigEndian.AppendUint32(b, index)
	b = binary.BigEndian.AppendUint32(b, size)
	return identity.AppendField(b, sum)
}

// CompleteRequest is a complete's payload: field(op) u32(segments)
// field(final_hash) i64(ended_at) u8(incomplete) u8(final) field(reason) field(proof_signature).
func CompleteRequest(done Completion, proofSignature []byte) []byte {
	b := identity.AppendField(nil, []byte(requestComplete))
	b = binary.BigEndian.AppendUint32(b, done.Segments)
	b = identity.AppendField(b, done.FinalHash)
	b = binary.BigEndian.AppendUint64(b, uint64(done.EndedAt.Unix()))
	b = append(b, boolByte(done.Incomplete), boolByte(done.Final))
	b = identity.AppendField(b, []byte(done.Reason))
	return identity.AppendField(b, proofSignature)
}

// answerKeyRefreshTimeout bounds the key fetch an unknown receipt kid waits
// for, so a hostile edge naming made-up kids delays an attempt by at most this.
const answerKeyRefreshTimeout = 3 * time.Second

// AnswerKeys verifies one device's signed recording answers. ReceiptKey looks
// a kid up in the held key set; Refresh fetches the set and returns when the
// fetch or ctx ends. Every unknown kid calls Refresh, so it must share and
// rate-limit fetches, as identity.KeyRefresher.RefreshNow does.
type AnswerKeys struct {
	Team       string
	ReceiptKey func(kid string) (ed25519.PublicKey, bool)
	Refresh    func(ctx context.Context) error
}

// Receipt verifies sd as the receipt for recording id answering proof and
// returns what it states. final, set for a complete and a failed open, must
// match the receipt's. Every failure wraps ErrTransport.
func (k *AnswerKeys) Receipt(ctx context.Context, sd *identity.SignedDocument, id string, proof RequestProof, final bool, now time.Time) (Result, error) {
	f, err := k.payload(ctx, sd, identity.KindRecordingReceipt, id, proof, now)
	if err != nil {
		return Result{}, err
	}
	res := Result{Segments: f.U32(), Chain: f.Field()}
	gotFinal := f.U8()
	if err := f.Done(); err != nil || gotFinal > 1 ||
		(res.Segments == 0) != (len(res.Chain) == 0) || (len(res.Chain) != 0 && len(res.Chain) != sha256.Size) {
		return Result{}, fmt.Errorf("%w: malformed receipt", ErrTransport)
	}
	if (gotFinal == 1) != final {
		return Result{}, fmt.Errorf("%w: receipt of another operation", ErrTransport)
	}
	if len(res.Chain) == 0 {
		res.Chain = nil
	}
	return res, nil
}

// Refusal verifies sd as a signed refusal for recording id answering proof
// and returns it. index is the segment index of a segment upload, else 0. An
// unknown code and every other failure wrap ErrTransport.
func (k *AnswerKeys) Refusal(ctx context.Context, sd *identity.SignedDocument, id string, proof RequestProof, index uint32, now time.Time) (*Refusal, error) {
	f, err := k.payload(ctx, sd, identity.KindRecordingRefusal, id, proof, now)
	if err != nil {
		return nil, err
	}
	code, gotIndex, retryAfter := string(f.Field()), f.U32(), f.U32()
	if err := f.Done(); err != nil {
		return nil, fmt.Errorf("%w: malformed refusal", ErrTransport)
	}
	status, ok := Status(code)
	if !ok || gotIndex != index {
		return nil, fmt.Errorf("%w: refusal of another request or with an unknown code", ErrTransport)
	}
	return &Refusal{Status: status, Code: code, RetryAfter: time.Duration(retryAfter) * time.Second, Signed: true}, nil
}

// payload verifies sd as a document of kind for recording id bound to proof
// and returns a reader positioned after the binding. An unknown kid gets one
// key fetch: the control plane signs with a rotated key before the device has
// fetched the set listing it.
func (k *AnswerKeys) payload(ctx context.Context, sd *identity.SignedDocument, kind, id string, proof RequestProof, now time.Time) (*identity.Fields, error) {
	if sd == nil {
		return nil, fmt.Errorf("%w: answer is not signed", ErrTransport)
	}
	pub, ok := k.ReceiptKey(sd.KID)
	if !ok {
		refreshCtx, cancel := context.WithTimeout(ctx, answerKeyRefreshTimeout)
		refreshErr := k.Refresh(refreshCtx)
		cancel()
		if pub, ok = k.ReceiptKey(sd.KID); !ok {
			if refreshErr != nil {
				return nil, fmt.Errorf("%w: answer signed by a receipt key the key set does not list (key fetch: %w)", ErrTransport, refreshErr)
			}
			return nil, fmt.Errorf("%w: answer signed by a receipt key the key set does not list", ErrTransport)
		}
	}
	payload, err := identity.VerifySigned(pub, *sd, kind, k.Team, id, now)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTransport, err)
	}
	f := identity.NewFields(payload)
	want := sha256.Sum256(proof.Signature)
	if !bytes.Equal(f.Field(), want[:]) {
		return nil, fmt.Errorf("%w: answer to another request", ErrTransport)
	}
	return f, nil
}
