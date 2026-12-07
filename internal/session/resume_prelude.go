package session

import (
	"bytes"
	"cmp"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"golang.org/x/crypto/ssh"

	"github.com/localport/agent/internal/prelude"
)

// The prelude runs on a session stream before any frame (docs/PROTOCOL.md
// "Resumable connections"). A first connect binds the connection to the
// client's certificate key and derives a resume token from an X25519
// exchange; the token never crosses the wire. A resume proves the token with
// an HMAC over a transcript holding the agent's fresh key, after the client
// verified the agent's host-key signature, so a relay learns nothing to replay
// (the TLS 1.3 PSK binder model). The agent MACs its received position with
// the same token. Messages and transcripts are in package prelude.

const resumeTokenLabel = "localport-resume-v1"

// Close reasons of a resumable connection and refusal codes of a resume.
const (
	CloseDetachTimeout = "detach_timeout"
	CloseResumeRefused = "resume_refused"
	CloseResumeLost    = "resume_lost"
	CloseResumeBusy    = "resume_busy"
	// CloseResumeEnded is the ResumeError code of a resume answered
	// prelude.StatusEnded; its Reason is the connection's end reason.
	CloseResumeEnded = "resume_ended"
)

// ErrProofReplyUnverified means a proof reply's MAC does not verify with the
// resume token; none of its fields are used.
var ErrProofReplyUnverified = errors.New("session prelude: the agent's proof reply does not verify with the resume token")

// maxEndReasonLen bounds an end reason a client accepts from a proof reply.
const maxEndReasonLen = 64

// HostKeyMismatchError is a hello answered under another host key than the
// pinned one; Fingerprint is the presented key's SHA256 fingerprint.
type HostKeyMismatchError struct {
	Fingerprint string
}

func (e *HostKeyMismatchError) Error() string {
	return "session prelude: the device presented host key " + e.Fingerprint + ", not the pinned one"
}

// presentedKeyError names a presented host key that is not the pin.
func presentedKeyError(raw []byte) error {
	key, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return prelude.ErrMalformed
	}
	return &HostKeyMismatchError{Fingerprint: ssh.FingerprintSHA256(key)}
}

// ResumeError is the agent's refusal of a prelude. Code is CloseResumeRefused,
// CloseResumeBusy, CloseResumeLost or CloseResumeEnded. Reason is the end
// reason of an ended connection, or the device's refusal code for a refused
// connect or resume; empty when the agent sent none or an invalid one.
type ResumeError struct {
	Code   string
	Reason string
}

func (e *ResumeError) Error() string {
	switch {
	case e.Code == CloseResumeEnded:
		return "session ended: " + cmp.Or(e.Reason, "unknown reason")
	case e.Reason != "":
		return "session refused by the device: " + e.Reason
	}
	return "session resume refused: " + e.Code
}

// Retryable reports whether a later resume may succeed.
func (e *ResumeError) Retryable() bool { return e.Code == CloseResumeBusy }

// endReason returns reason if it is 1 to maxEndReasonLen bytes of [a-z_], else "".
func endReason(reason string) string {
	if len(reason) == 0 || len(reason) > maxEndReasonLen {
		return ""
	}
	for _, r := range []byte(reason) {
		if (r < 'a' || r > 'z') && r != '_' {
			return ""
		}
	}
	return reason
}

// statusError maps a prelude reply's status to an error, keeping a refusal's
// reason when it is valid.
func statusError(status uint32, reason string) error {
	switch status {
	case prelude.StatusOK:
		return nil
	case prelude.StatusBusy:
		return &ResumeError{Code: CloseResumeBusy}
	case prelude.StatusLost:
		return &ResumeError{Code: CloseResumeLost}
	}
	return &ResumeError{Code: CloseResumeRefused, Reason: endReason(reason)}
}

func writePrelude(w io.Writer, msg any) error {
	payload := ssh.Marshal(msg)
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(payload)), uint32(len(payload)))
	_, err := w.Write(append(out, payload...))
	return err
}

func readPreludeRaw(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > prelude.MaxMessage {
		return nil, prelude.ErrMalformed
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func readPrelude(r io.Reader, msg any) error {
	payload, err := readPreludeRaw(r)
	if err != nil {
		return err
	}
	if err := ssh.Unmarshal(payload, msg); err != nil {
		return fmt.Errorf("%w: %v", prelude.ErrMalformed, err)
	}
	return nil
}

func signPrelude(signer ssh.Signer, context string, th []byte) ([]byte, error) {
	sig, err := signer.Sign(rand.Reader, prelude.SigData(context, th))
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(sig), nil
}

func verifyPrelude(key ssh.PublicKey, context string, th, raw []byte) bool {
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		return false
	}
	return key.Verify(prelude.SigData(context, th), &sig) == nil
}

// resumeToken derives the connection's static resume token from the first
// connect's X25519 shared secret, salted with its transcript.
func resumeToken(priv *ecdh.PrivateKey, peer []byte, th []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, prelude.ErrMalformed
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, prelude.ErrMalformed
	}
	return hkdf.Key(sha256.New, secret, th, resumeTokenLabel, sha256.Size)
}

func resumeProof(token, th []byte) []byte {
	m := hmac.New(sha256.New, token)
	m.Write(th)
	return m.Sum(nil)
}

// ClientResumable is the client end of a resumable connection, created by
// Hello. The caller attaches each stream to Conn and, after a stream ends
// Detached, calls Resume on a new one.
type ClientResumable struct {
	Conn    *ResumableConn
	key     []byte
	hostKey ssh.PublicKey
	handle  []byte
	token   []byte
}

// certOf returns the certificate of a certificate signer (ssh.NewCertSigner),
// which signs with the certificate's key.
func certOf(signer ssh.Signer) (*ssh.Certificate, error) {
	cert, ok := signer.PublicKey().(*ssh.Certificate)
	if !ok {
		return nil, errors.New("session prelude: the signer holds no certificate")
	}
	return cert, nil
}

// Hello runs a first connect's prelude on stream; a refusal is a *ResumeError.
// signer is the certificate signer SSH userauth will present; the edge
// admitted the stream with its certificate. hostKey is the pinned host key.
func Hello(stream io.ReadWriter, signer ssh.Signer, hostKey ssh.PublicKey) (*ClientResumable, error) {
	cert, err := certOf(signer)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hello := prelude.Hello{Version: prelude.Version, ClientKey: priv.PublicKey().Bytes(), Cert: cert.Marshal()}
	if err := writePrelude(stream, hello); err != nil {
		return nil, err
	}
	var reply prelude.HelloReply
	if err := readPrelude(stream, &reply); err != nil {
		return nil, err
	}
	// Before the finish proved the key, a refusal names no reason.
	if err := statusError(reply.Status, ""); err != nil {
		return nil, err
	}
	if len(reply.Handle) != prelude.HandleLen || len(reply.Nonce) != prelude.NonceLen {
		return nil, prelude.ErrMalformed
	}
	if !bytes.Equal(reply.HostKey, hostKey.Marshal()) {
		return nil, presentedKeyError(reply.HostKey)
	}
	th := prelude.FirstTranscript(hello, reply)
	if !verifyPrelude(hostKey, prelude.AgentSigContext, th, reply.Sig) {
		return nil, errors.New("session prelude: the agent's signature does not verify with the pinned host key")
	}
	finish := prelude.Finish{}
	if finish.Sig, err = signPrelude(signer, prelude.ClientSigContext, th); err != nil {
		return nil, err
	}
	if err := writePrelude(stream, finish); err != nil {
		return nil, err
	}
	var admitted prelude.FinishReply
	if err := readPrelude(stream, &admitted); err != nil {
		return nil, err
	}
	if err := statusError(admitted.Status, admitted.Reason); err != nil {
		return nil, err
	}
	token, err := resumeToken(priv, reply.AgentKey, th)
	if err != nil {
		return nil, err
	}
	return &ClientResumable{Conn: NewResumableConn(), key: cert.Key.Marshal(), hostKey: hostKey, handle: reply.Handle, token: token}, nil
}

// Resume runs a resume's prelude on stream and returns the agent's received
// position for Conn.Attach. signer holds the resume certificate the edge
// admitted the stream with, issued for the first connect's key. Call it only
// while Conn is detached; a refusal is a *ResumeError.
func (c *ClientResumable) Resume(stream io.ReadWriter, signer ssh.Signer) (uint64, error) {
	return c.resume(stream, signer, false)
}

// resume runs a resume's prelude. With closeConn the agent ends the connection
// once the proof verifies, so the returned position is not checked; the
// caller then ends Conn.
func (c *ClientResumable) resume(stream io.ReadWriter, signer ssh.Signer, closeConn bool) (uint64, error) {
	cert, err := certOf(signer)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(cert.Key.Marshal(), c.key) {
		return 0, errors.New("session prelude: the resume certificate is not for the connection's key")
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return 0, err
	}
	msg := prelude.Resume{Version: prelude.Version, Handle: c.handle, ClientKey: priv.PublicKey().Bytes(),
		Position: c.Conn.Received(), Close: closeConn, Cert: cert.Marshal()}
	if msg.Sig, err = signPrelude(signer, prelude.ClientSigContext, prelude.Transcript(msg.NoSig())); err != nil {
		return 0, err
	}
	if err := writePrelude(stream, msg); err != nil {
		return 0, err
	}
	var reply prelude.ResumeReply
	if err := readPrelude(stream, &reply); err != nil {
		return 0, err
	}
	if err := statusError(reply.Status, reply.Reason); err != nil {
		return 0, err
	}
	th := prelude.Transcript(msg.NoSig(), reply.NoSig())
	if len(reply.AgentKey) != 32 || !verifyPrelude(c.hostKey, prelude.AgentSigContext, th, reply.Sig) {
		return 0, errors.New("session prelude: the agent's resume signature does not verify with the pinned host key")
	}
	if err := writePrelude(stream, prelude.Proof{Proof: resumeProof(c.token, th)}); err != nil {
		return 0, err
	}
	var done prelude.ProofReply
	if err := readPrelude(stream, &done); err != nil {
		return 0, err
	}
	// Only the agent holding the token makes this MAC; nothing in the reply
	// is acted on before it verifies.
	if !hmac.Equal(done.MAC, prelude.ProofReplyMAC(c.token, th, done)) {
		return 0, ErrProofReplyUnverified
	}
	if done.Status == prelude.StatusEnded {
		c.Conn.End(ErrResumeLost)
		return 0, &ResumeError{Code: CloseResumeEnded, Reason: endReason(done.Reason)}
	}
	if err := statusError(done.Status, ""); err != nil {
		return 0, err
	}
	// The agent installed this stream on its side; a position outside this
	// end's buffer loses the connection, which the agent ends at its detach
	// timeout once the stream closes.
	if !closeConn && !c.Conn.CanResumeFrom(done.Position) {
		c.Conn.End(ErrResumeLost)
		return 0, &ResumeError{Code: CloseResumeLost}
	}
	return done.Position, nil
}

// readClientPrelude reads a stream's first prelude message, a hello or a
// resume; raw is the message as read, for the reply's transcript.
func readClientPrelude(stream net.Conn) (hello *prelude.Hello, resume *prelude.Resume, raw []byte, err error) {
	raw, err = readPreludeRaw(stream)
	if err != nil {
		return nil, nil, nil, err
	}
	hello, resume, err = prelude.ParseClient(raw)
	return hello, resume, raw, err
}
