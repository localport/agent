// Package prelude defines the session prelude's messages and the bytes they are
// signed over (docs/PROTOCOL.md "Resumable connections"). The session package
// runs the prelude; the root launcher signs the agent's replies, issues the
// hello reply's nonce and verifies the client's finish. Both build from these
// definitions, so they sign and check identical bytes.
package prelude

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/ssh"
)

const (
	// Version is the prelude version every client message carries.
	Version = 1
	// MaxMessage bounds one prelude message's payload in bytes.
	MaxMessage = 16 << 10
	// HandleLen is the length of a connection's resume handle.
	HandleLen = 16
	// KeyLen is the length of an X25519 public key in a hello or resume.
	KeyLen = 32
	// NonceLen is the length of the root nonce in a hello reply, which the
	// client's finish signs.
	NonceLen = 32
	// Signature contexts: the agent signs with the device host key, the client
	// with its certificate's key.
	AgentSigContext  = "localport-resume-agent-v1"
	ClientSigContext = "localport-resume-client-v1"
)

// Status of an agent prelude reply.
const (
	StatusOK      uint32 = 0
	StatusRefused uint32 = 1
	StatusBusy    uint32 = 2
	StatusLost    uint32 = 3
	// StatusEnded answers a verified resume of a connection that ended while
	// detached; the proof reply carries the end reason.
	StatusEnded uint32 = 4
)

// Message types, the first payload byte of each message.
const (
	typeHello  = 160
	typeResume = 162
)

// ErrMalformed is a malformed or unexpected prelude message.
var ErrMalformed = errors.New("session prelude: malformed message")

// Hello opens a first connect: hello, hello reply, finish, finish reply. The
// hello is unsigned; the reply carries the root's fresh Nonce and the agent's
// signature; the finish signs the transcript of both, so a signature from an
// earlier connection never admits this one.
//
// Every prelude message uses x/crypto/ssh wire encoding and is sent after a
// 4-byte big-endian length.
type Hello struct {
	Version   uint32 `sshtype:"160"`
	ClientKey []byte
	Cert      []byte
}

type HelloReply struct {
	Status   uint32 `sshtype:"161"`
	Nonce    []byte
	AgentKey []byte
	Handle   []byte
	// HostKey is the device host key in SSH wire form, so a client whose pin
	// differs can name the presented key.
	HostKey []byte
	Sig     []byte
}

// Finish is the client's signature, with its certificate's key, over the
// first connect's transcript (FirstTranscript) under ClientSigContext.
type Finish struct {
	Sig []byte `sshtype:"166"`
}

// FinishReply admits (StatusOK) or refuses (StatusRefused) a first connect;
// the client starts SSH only after StatusOK. Reason names a refusal by the
// device's own config (login_not_allowed, kind_disabled, kind_unavailable,
// recording_unavailable, no_owner, not_owner) and is empty otherwise. Only
// the certificate's holder learns it, since the finish proved its key; a
// refused hello reply names no reason.
type FinishReply struct {
	Status uint32 `sshtype:"167"`
	Reason string
}

// Resume reconnects to the connection named by Handle.
type Resume struct {
	Version   uint32 `sshtype:"162"`
	Handle    []byte
	ClientKey []byte
	Position  uint64
	// Close asks the agent to end the connection once the resume is proven,
	// as a received closeTag does, instead of installing the stream.
	Close bool
	Cert  []byte
	Sig   []byte
}

// ResumeReply carries no position: the agent detaches the live stream only
// after the proof verifies, so its received position travels in the MAC'd
// proof reply. Reason is set as in FinishReply, checked after the resume's
// signature proved the certificate's key.
type ResumeReply struct {
	Status   uint32 `sshtype:"163"`
	AgentKey []byte
	Sig      []byte
	Reason   string
}

// Proof is HMAC-SHA256 under the connection's resume token over the resume
// transcript (Transcript of the resume and the reply, without signatures).
type Proof struct {
	Proof []byte `sshtype:"164"`
}

// ProofReply answers a proof. Position is the agent's received position on a
// StatusOK reply to a resume that is not a close, zero otherwise; Reason is
// the end reason of a StatusEnded reply, empty otherwise. MAC is
// ProofReplyMAC, which the client checks before it acts on any field.
type ProofReply struct {
	Status   uint32 `sshtype:"165"`
	Position uint64
	Reason   string
	MAC      []byte
}

// ProofReplyMAC is a proof reply's MAC: HMAC-SHA256 under the connection's
// resume token over the resume transcript th followed by the reply encoded
// with MAC empty.
func ProofReplyMAC(token, th []byte, r ProofReply) []byte {
	r.MAC = nil
	m := hmac.New(sha256.New, token)
	m.Write(th)
	m.Write(ssh.Marshal(r))
	return m.Sum(nil)
}

// NoSig returns a copy of each message with its Sig empty, for the transcript.
func (m HelloReply) NoSig() HelloReply   { m.Sig = nil; return m }
func (m Resume) NoSig() Resume           { m.Sig = nil; return m }
func (m ResumeReply) NoSig() ResumeReply { m.Sig = nil; return m }

// Transcript is SHA-256 over the encoded messages in order. Callers pass
// signed messages through NoSig.
func Transcript(msgs ...any) []byte {
	h := sha256.New()
	for _, m := range msgs {
		h.Write(ssh.Marshal(m))
	}
	return h.Sum(nil)
}

// FirstTranscript is a first connect's transcript: the hello and the reply
// without its signature. The agent's reply signature and the client's finish
// both sign it, each under its own context.
func FirstTranscript(hello Hello, reply HelloReply) []byte {
	return Transcript(hello, reply.NoSig())
}

// SigData is what a prelude signature signs: context, a zero byte, then th.
func SigData(context string, th []byte) []byte {
	return append(append([]byte(context), 0), th...)
}

// ParseClient decodes a client's first prelude payload: a hello or a resume
// of this Version with a KeyLen client key (and a HandleLen handle for a
// resume). Anything else is ErrMalformed.
func ParseClient(payload []byte) (*Hello, *Resume, error) {
	if len(payload) == 0 {
		return nil, nil, ErrMalformed
	}
	switch payload[0] {
	case typeHello:
		var m Hello
		if err := ssh.Unmarshal(payload, &m); err != nil || m.Version != Version || len(m.ClientKey) != KeyLen {
			return nil, nil, ErrMalformed
		}
		return &m, nil, nil
	case typeResume:
		var m Resume
		if err := ssh.Unmarshal(payload, &m); err != nil || m.Version != Version ||
			len(m.ClientKey) != KeyLen || len(m.Handle) != HandleLen {
			return nil, nil, ErrMalformed
		}
		return nil, &m, nil
	}
	return nil, nil, ErrMalformed
}
