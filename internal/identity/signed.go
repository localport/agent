package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// The kinds of signed document: the context string each document starts with.
const (
	KindKeySet           = "localport key-set v1"
	KindDeviceCert       = "localport device-cert v1"
	KindMint             = "localport mint v1"
	KindRootRotation     = "localport root-rotation v1"
	KindRecordingRequest = "localport recording-request v1"
	KindRecordingReceipt = "localport recording-receipt v1"
	KindRecordingRefusal = "localport recording-refusal v1"
)

// signedClockSkew is how far a document's issued and expiry times may sit on
// the wrong side of this machine's clock.
const signedClockSkew = 60 * time.Second

// ErrSignedDocument means a signed answer failed verification.
var ErrSignedDocument = errcode.New(errcode.SignedDocumentInvalid)

// ErrSigningRootUntrusted means no root is pinned, or an answer's signing root
// is neither the pinned root nor reachable from it by a valid rotation chain.
var ErrSigningRootUntrusted = errcode.New(errcode.SigningRootUntrusted)

// ErrRootChainTooLong refuses a root_chain longer than maxRootChain.
var ErrRootChainTooLong = errcode.New(errcode.RootChainTooLong)

// maxRootChain is the most rotation documents an answer may carry, the
// control plane's own cap.
const maxRootChain = 64

// SignedDocument is the wire envelope of a signed document: unpadded
// base64url of the document bytes and of their Ed25519 signature. KID names
// the receipt key that signed a recording receipt or refusal.
type SignedDocument struct {
	Document  string `json:"document"`
	Signature string `json:"signature"`
	KID       string `json:"kid,omitempty"`
}

// Document is a decoded signed document: field(kind) field(team)
// field(subject) i64(issued) i64(expires) field(payload).
type Document struct {
	Kind    string
	Team    string
	Subject string
	Issued  int64
	Expires int64
	Payload []byte
}

// Fields reads the length-prefixed binary encoding of signed documents. The
// first malformed read sets an error that every later read keeps; Done
// reports it, or trailing bytes.
type Fields struct {
	b   []byte
	err error
}

// NewFields reads b.
func NewFields(b []byte) *Fields { return &Fields{b: b} }

func (f *Fields) take(n uint64) []byte {
	if f.err != nil {
		return nil
	}
	if uint64(len(f.b)) < n {
		f.err = errors.New("truncated")
		return nil
	}
	v := f.b[:n:n]
	f.b = f.b[n:]
	return v
}

// U8 reads one byte.
func (f *Fields) U8() uint8 {
	if v := f.take(1); v != nil {
		return v[0]
	}
	return 0
}

// U32 reads a big-endian uint32.
func (f *Fields) U32() uint32 {
	if v := f.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

// U64 reads a big-endian uint64.
func (f *Fields) U64() uint64 {
	if v := f.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

// I64 reads a big-endian two's complement int64.
func (f *Fields) I64() int64 { return int64(f.U64()) }

// Field reads a u32 length and that many bytes.
func (f *Fields) Field() []byte {
	n := f.U32()
	if f.err != nil {
		return nil
	}
	return f.take(uint64(n))
}

// Count reads a list's u32 element count. A count larger than the bytes
// left (every element takes at least minElem bytes) is malformed.
func (f *Fields) Count(minElem int) int {
	n := uint64(f.U32())
	if f.err == nil && n*uint64(minElem) > uint64(len(f.b)) {
		f.err = errors.New("list longer than its bytes")
	}
	if f.err != nil {
		return 0
	}
	return int(n)
}

// Done returns the first read error, or an error when bytes are left.
func (f *Fields) Done() error {
	if f.err == nil && len(f.b) != 0 {
		f.err = errors.New("trailing bytes")
	}
	return f.err
}

// AppendField appends field(v): a u32 big-endian length, then v.
func AppendField(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	return append(b, v...)
}

// EncodeDocument is the document encoding DecodeDocument reads.
func EncodeDocument(d Document) []byte {
	b := AppendField(nil, []byte(d.Kind))
	b = AppendField(b, []byte(d.Team))
	b = AppendField(b, []byte(d.Subject))
	b = binary.BigEndian.AppendUint64(b, uint64(d.Issued))
	b = binary.BigEndian.AppendUint64(b, uint64(d.Expires))
	return AppendField(b, d.Payload)
}

// DecodeDocument parses document bytes. It checks the encoding only.
func DecodeDocument(raw []byte) (Document, error) {
	f := NewFields(raw)
	d := Document{
		Kind:    string(f.Field()),
		Team:    string(f.Field()),
		Subject: string(f.Field()),
		Issued:  f.I64(),
		Expires: f.I64(),
		Payload: f.Field(),
	}
	if err := f.Done(); err != nil {
		return Document{}, err
	}
	return d, nil
}

// VerifySigned verifies sd under pub and returns its payload. The document must
// match kind, team and subject and be valid at now within signedClockSkew.
// Every refusal wraps ErrSignedDocument.
func VerifySigned(pub ed25519.PublicKey, sd SignedDocument, kind, team, subject string, now time.Time) ([]byte, error) {
	raw, err := decodeB64(sd.Document)
	if err != nil {
		return nil, ErrSignedDocument.With(err, kind+": document")
	}
	sig, err := decodeB64(sd.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrSignedDocument.With(err, kind+": signature is not an Ed25519 signature")
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, raw, sig) {
		return nil, ErrSignedDocument.With(nil, kind+": bad signature")
	}
	d, err := DecodeDocument(raw)
	if err != nil {
		return nil, ErrSignedDocument.With(err, kind+": document")
	}
	switch {
	case d.Kind != kind:
		return nil, ErrSignedDocument.With(nil, kind+": document of another kind")
	case d.Team != team:
		return nil, ErrSignedDocument.With(nil, kind+": document for another team")
	case d.Subject != subject:
		return nil, ErrSignedDocument.With(nil, kind+": document for another subject")
	case d.Issued > now.Add(signedClockSkew).Unix():
		return nil, ErrSignedDocument.With(nil, kind+": document issued after the current time")
	case d.Expires < now.Add(-signedClockSkew).Unix():
		return nil, ErrSignedDocument.With(nil, kind+": document expired")
	}
	return d.Payload, nil
}

// Pin is the pin or fingerprint of a team signing root: lowercase hex
// SHA-256 of its 32 public key bytes.
func Pin(root ed25519.PublicKey) string {
	sum := sha256.Sum256(root)
	return hex.EncodeToString(sum[:])
}

// ValidPin reports whether s is 64 lowercase hex digits.
func ValidPin(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ParseRootKey decodes a team signing root: unpadded base64url of 32 bytes.
func ParseRootKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := decodeB64(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrSigningRootUntrusted.With(err, "the signing root is not an Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// RootAnswer is the team signing root an answer carries and the rotation
// documents from each recently retired root to it, oldest first.
type RootAnswer struct {
	SigningRoot string           `json:"signing_root"`
	RootChain   []SignedDocument `json:"root_chain"`
}

// Walk returns the answer's signing root when it is the root pin names or a
// rotation chain leads to it from that root. A document rotating away from the
// walk's current root must verify and advances the walk; others are skipped.
// Errors wrap ErrSigningRootUntrusted, ErrSignedDocument or ErrRootChainTooLong.
func (a RootAnswer) Walk(team, pin string, now time.Time) (ed25519.PublicKey, error) {
	if len(a.RootChain) > maxRootChain {
		return nil, ErrRootChainTooLong.With(nil, fmt.Sprintf("%d rotation documents, more than %d", len(a.RootChain), maxRootChain))
	}
	root, err := ParseRootKey(a.SigningRoot)
	if err != nil {
		return nil, err
	}
	if !ValidPin(pin) {
		return nil, ErrSigningRootUntrusted.With(nil, "no team signing root is pinned")
	}
	for _, sd := range a.RootChain {
		oldPub, _, err := rotationKeys(sd)
		if err != nil {
			return nil, err
		}
		if Pin(oldPub) != pin {
			continue
		}
		payload, err := VerifySigned(oldPub, sd, KindRootRotation, team, "", now)
		if err != nil {
			return nil, err
		}
		_, newPub, err := parseRotation(payload)
		if err != nil {
			return nil, err
		}
		pin = Pin(newPub)
	}
	if Pin(root) != pin {
		return nil, ErrSigningRootUntrusted.With(nil, "the team signing root is not the pinned one and no rotation chain from the pinned one leads to it")
	}
	return root, nil
}

// rotationKeys reads a rotation document's keys before its signature is
// checked, to find the key that must have signed it.
func rotationKeys(sd SignedDocument) (oldPub, newPub ed25519.PublicKey, err error) {
	raw, err := decodeB64(sd.Document)
	if err != nil {
		return nil, nil, ErrSignedDocument.With(err, KindRootRotation+": document")
	}
	d, err := DecodeDocument(raw)
	if err != nil {
		return nil, nil, ErrSignedDocument.With(err, KindRootRotation+": document")
	}
	if d.Kind != KindRootRotation {
		return nil, nil, ErrSignedDocument.With(nil, KindRootRotation+": document of another kind")
	}
	return parseRotation(d.Payload)
}

func parseRotation(payload []byte) (oldPub, newPub ed25519.PublicKey, err error) {
	f := NewFields(payload)
	o, n := f.Field(), f.Field()
	if err := f.Done(); err != nil || len(o) != ed25519.PublicKeySize || len(n) != ed25519.PublicKeySize {
		return nil, nil, ErrSignedDocument.With(err, KindRootRotation+": payload")
	}
	return ed25519.PublicKey(o), ed25519.PublicKey(n), nil
}

// ConsumerRoot verifies the signing root of a consumer credential's answer and
// returns it encoded for Meta.SigningRoot. A configured fingerprint decides
// alone and may replace the pinned root. Otherwise the root must chain from
// pinned, or is trusted on first use when nothing is pinned.
func ConsumerRoot(team, fingerprint, pinned string, a RootAnswer, now time.Time) (string, error) {
	root, err := ParseRootKey(a.SigningRoot)
	if err != nil {
		return "", err
	}
	if fingerprint != "" {
		if _, err := a.Walk(team, fingerprint, now); err != nil {
			return "", errcode.WithRemedy(err, "the configured team fingerprint does not match the control plane's; compare it with the one in the dashboard team settings")
		}
		return encodeB64(root), nil
	}
	if pinned != "" {
		old, err := ParseRootKey(pinned)
		if err != nil {
			return "", err
		}
		if _, err := a.Walk(team, Pin(old), now); err != nil {
			return "", err
		}
	}
	return encodeB64(root), nil
}

// keySetAnswer is the signed key set an answer carries and its root.
type keySetAnswer struct {
	KeySet *SignedDocument `json:"key_set"`
	RootAnswer
}

// verify checks the answer against pin and returns its key set. The key set
// must be for ref and repeat nonce (empty except on a key fetch).
func (a keySetAnswer) verify(ref Ref, pin string, nonce []byte, now time.Time) (*DeviceKeys, error) {
	if a.KeySet == nil {
		return nil, ErrNoTicketKeys
	}
	root, err := a.Walk(ref.Team, pin, now)
	if err != nil {
		return nil, err
	}
	payload, err := VerifySigned(root, *a.KeySet, KindKeySet, ref.Team, ref.String(), now)
	if err != nil {
		return nil, err
	}
	set, gotNonce, err := parseKeySet(payload)
	if err != nil {
		return nil, ErrSignedDocument.With(err, KindKeySet+": payload")
	}
	if !bytes.Equal(gotNonce, nonce) {
		return nil, ErrSignedDocument.With(nil, KindKeySet+": the key set answers another request")
	}
	set.SigningRoot = encodeB64(root)
	set.walkedFrom = pin
	return set, nil
}

// verifyDeviceCert checks that signed, the device-cert document of a renewal
// answer, certifies leaf (DER) for ref under the root a walks to from pin. The
// device service relays renewal answers, so this signature is what proves the
// certificate came from the control plane.
func verifyDeviceCert(a RootAnswer, signed *SignedDocument, ref Ref, pin string, leaf []byte, now time.Time) error {
	if signed == nil {
		return ErrSignedDocument.With(nil, KindDeviceCert+": the renewal answer carries none")
	}
	root, err := a.Walk(ref.Team, pin, now)
	if err != nil {
		return err
	}
	payload, err := VerifySigned(root, *signed, KindDeviceCert, ref.Team, ref.String(), now)
	if err != nil {
		return err
	}
	f := NewFields(payload)
	der := f.Field()
	if err := f.Done(); err != nil {
		return ErrSignedDocument.With(err, KindDeviceCert+": payload")
	}
	if !bytes.Equal(der, leaf) {
		return ErrSignedDocument.With(nil, KindDeviceCert+": the document signs another certificate")
	}
	return nil
}

// parseKeySet decodes a key-set payload: field(nonce) u64(version) field(recording_key)
// list(field(kid) field(pub)) list(field(kid)) list(field(kid) field(pub)).
func parseKeySet(payload []byte) (*DeviceKeys, []byte, error) {
	f := NewFields(payload)
	nonce := f.Field()
	set := &DeviceKeys{Version: f.U64()}
	if rec := f.Field(); len(rec) > 0 {
		set.RecordingKey = encodeB64(rec)
	}
	set.TicketKeys = readKeyList(f)
	n := f.Count(4)
	set.RevokedKIDs = make([]string, 0, n)
	for range n {
		set.RevokedKIDs = append(set.RevokedKIDs, string(f.Field()))
	}
	set.ReceiptKeys = readKeyList(f)
	if err := f.Done(); err != nil {
		return nil, nil, err
	}
	if err := set.validate(); err != nil {
		return nil, nil, err
	}
	return set, nonce, nil
}

func readKeyList(f *Fields) []TicketKey {
	n := f.Count(8)
	keys := make([]TicketKey, 0, n)
	for range n {
		kid, pub := f.Field(), f.Field()
		keys = append(keys, TicketKey{KID: string(kid), PublicKey: encodeB64(pub)})
	}
	return keys
}

func decodeB64(s string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not unpadded base64url: %w", err)
	}
	return raw, nil
}

func encodeB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
