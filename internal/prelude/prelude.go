// Package prelude holds the session prelude's messages and the transcript and
// signature input they are signed over (docs/PROTOCOL.md "Resumable
// connections"). The session package runs the prelude; the root launcher
// builds and signs the agent's replies from the same definitions, so both
// sign identical bytes.
package prelude

import (
	"crypto/sha256"
	"errors"

	"golang.org/x/crypto/ssh"
)

const (
	// Version is the prelude version every client message carries.
	Version = 3
	// MaxMessage bounds one prelude message's payload in bytes.
	MaxMessage = 16 << 10
	// HandleLen is the length of a connection's resume handle.
	HandleLen = 16
	// KeyLen is the length of an X25519 public key in a hello or resume.
	KeyLen = 32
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

// Prelude messages in x/crypto ssh wire encoding, each sent after a 4-byte
// big-endian length. The transcript leaves Sig and Proof empty.
type Hello struct {
	Version   uint32 `sshtype:"160"`
	ClientKey []byte
	Cert      []byte
	Sig       []byte
}

type HelloReply struct {
	Status   uint32 `sshtype:"161"`
	AgentKey []byte
	Handle   []byte
	// HostKey is the device host key in SSH wire form, so a client whose pin
	// differs can name the presented key.
	HostKey []byte
	Sig     []byte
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

type ResumeReply struct {
	Status   uint32 `sshtype:"163"`
	AgentKey []byte
	Position uint64
	Sig      []byte
}

// Proof is HMAC-SHA256 under the connection's resume token over the resume
// transcript (Transcript of the resume and the reply, without signatures).
type Proof struct {
	Proof []byte `sshtype:"164"`
}

type ProofReply struct {
	Status uint32 `sshtype:"165"`
	// Reason is the end reason of a StatusEnded reply, empty otherwise.
	Reason string
}

// NoSig returns a copy of each message with its Sig empty, for the transcript.
func (m Hello) NoSig() Hello             { m.Sig = nil; return m }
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
