package launcher

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// KindMonitor opens a monitor connection: after the launcher answers
// Monitoring, the connection carries MonitorRequest and MonitorReply messages
// in lockstep until either end closes it (docs/PROTOCOL.md "Launcher
// monitor"). A launcher given a KeyHolder (Server.Keys) signs with the keys it
// holds; one without refuses the request CodeUnsupportedKind. A monitor takes
// no helper slot.
const KindMonitor = "monitor"

// MonitorVersion is the monitor message schema version. A request of another
// version ends the connection after a CodeVersionMismatch reply.
const MonitorVersion = 1

// MaxMonitorMessage bounds one monitor request or reply body in bytes. A
// request carries at most one client prelude message (prelude.MaxMessage),
// base64 encoded, beside small fields.
const MaxMonitorMessage = 32 << 10

// Monitor limits.
const (
	// maxMonitors bounds the monitor connections one launcher serves at once.
	maxMonitors = 8
	// maxConnContexts bounds the open and expired contexts of one monitor
	// connection, and maxContexts the open contexts of the whole launcher.
	maxConnContexts = 64
	maxContexts     = 256
	// contextIdleTimeout ends a context that has had no signature request.
	contextIdleTimeout = 10 * time.Second
	// shutdownGrace bounds how long launcher shutdown waits for monitor
	// requests in flight.
	shutdownGrace = 5 * time.Second
	// maxSignInput bounds a field the launcher signs over or copies into a
	// signed document, other than a client prelude message.
	maxSignInput = 4 << 10
)

// Monitor refusal codes. A refusal answers one request; the connection stays.
const (
	// CodeMonitorLimit refuses a KindMonitor request past maxMonitors.
	CodeMonitorLimit = "monitor_limit"
	// CodeContextLimit refuses a context past maxConnContexts or maxContexts.
	CodeContextLimit = "context_limit"
	// CodeContextEnded refuses a request on a context the idle timeout ended;
	// the agent still ends it with end_context.
	CodeContextEnded = "context_ended"
	// CodeBadInput refuses input that fails its purpose's framing check.
	CodeBadInput = "bad_input"
	// CodeKeyUnknown refuses a request naming a key the launcher does not hold.
	CodeKeyUnknown = "key_unknown"
)

// MonitorRequest is one monitor request: V and exactly one operation. Key
// fields name a held device key by its certificate's SPKIHash.
type MonitorRequest struct {
	V int `json:"v"`

	OpenContext *OpenContext `json:"open_context,omitempty"`
	EndContext  *EndContext  `json:"end_context,omitempty"`

	TLS         *TLSSign         `json:"tls,omitempty"`
	Host        *HostSign        `json:"host,omitempty"`
	HelloReply  *HelloReplySign  `json:"hello_reply,omitempty"`
	ResumeReply *ResumeReplySign `json:"resume_reply,omitempty"`

	KeyFetch     *KeyFetchSign `json:"key_fetch,omitempty"`
	RenewalBegin *RenewalBegin `json:"renewal_begin,omitempty"`
	RenewalProof *RenewalProof `json:"renewal_proof,omitempty"`

	RecordingOpen       *RecordingOpenSign       `json:"recording_open,omitempty"`
	RecordingOpenFailed *RecordingOpenFailedSign `json:"recording_open_failed,omitempty"`
	RecordingComplete   *RecordingCompleteSign   `json:"recording_complete,omitempty"`
	RecordingRequest    *RecordingRequestSign    `json:"recording_request,omitempty"`
}

// OpenContext opens a connection context for one SSH connection served
// with Key as its host key. The reply carries the context's number.
type OpenContext struct {
	Key []byte `json:"key"`
}

// EndContext is the agent's end report for a context.
type EndContext struct {
	Context uint32 `json:"context"`
}

// TLSSign asks for a TLS 1.3 client CertificateVerify signature over Content,
// the full signed content, hashed with Hash (a crypto.Hash).
type TLSSign struct {
	Key     []byte `json:"key"`
	Content []byte `json:"content"`
	Hash    uint   `json:"hash"`
}

// HostSign asks for an SSH host signature over Data, the exchange hash H.
type HostSign struct {
	Context uint32 `json:"context"`
	Data    []byte `json:"data"`
}

// HelloReplySign asks for the hello reply: Client is the raw client hello
// payload, AgentKey and Handle the reply's fields. The launcher draws the
// reply's nonce, which the answer's Nonce carries beside the Signature; the
// reply's status is prelude.StatusOK and its host key the context's.
type HelloReplySign struct {
	Context  uint32 `json:"context"`
	Client   []byte `json:"client"`
	AgentKey []byte `json:"agent_key"`
	Handle   []byte `json:"handle"`
}

// ResumeReplySign asks for a resume reply's signature on the resumed
// connection's context: Client is the raw client resume payload, AgentKey
// and Position the reply's fields, its status prelude.StatusOK.
type ResumeReplySign struct {
	Context  uint32 `json:"context"`
	Client   []byte `json:"client"`
	AgentKey []byte `json:"agent_key"`
	Position uint64 `json:"position"`
}

// KeyFetchSign asks for the key fetch proof over Nonce and Key's certificate
// serial (identity.DeviceKeysDigest).
type KeyFetchSign struct {
	Key   []byte `json:"key"`
	Nonce []byte `json:"nonce"`
}

// RenewalBegin starts a renewal of Key's credential: the launcher generates
// the next key and answers the certificate request over it.
type RenewalBegin struct {
	Key []byte `json:"key"`
}

// RenewalProof asks for the renewal proof over CSR, the request the last
// RenewalBegin of Key answered, the launcher's current minute and Key's
// certificate serial (identity.RenewalDigest).
type RenewalProof struct {
	Key []byte `json:"key"`
	CSR []byte `json:"csr"`
}

// RecordingOpenSign asks for an open's signature (recording.OpenDigest).
type RecordingOpenSign struct {
	Key        []byte `json:"key"`
	ID         string `json:"id"`
	SessionID  string `json:"session_id"`
	WrappedDEK []byte `json:"wrapped_dek"`
	KeySHA256  []byte `json:"key_sha256"`
}

// RecordingOpenFailedSign asks for a failed open's signature (OpenFailedDigest).
type RecordingOpenFailedSign struct {
	Key       []byte `json:"key"`
	ID        string `json:"id"`
	SessionID string `json:"session_id"`
	KeySHA256 []byte `json:"key_sha256"`
	Reason    string `json:"reason"`
}

// RecordingCompleteSign asks for a complete's signature
// (recording.CompleteDigest); EndedAt is in Unix seconds.
type RecordingCompleteSign struct {
	Key        []byte `json:"key"`
	ID         string `json:"id"`
	WrappedDEK []byte `json:"wrapped_dek"`
	Completion
}

// Completion is a complete's fields, as recording.Completion with EndedAt
// in Unix seconds.
type Completion struct {
	Segments   uint32 `json:"segments"`
	FinalHash  []byte `json:"final_hash"`
	EndedAt    int64  `json:"ended_at"`
	Incomplete bool   `json:"incomplete"`
	Final      bool   `json:"final"`
	Reason     string `json:"reason"`
}

// Recording request operations (RecordingRequestSign.Op).
const (
	RecordingOpOpen       = "open"
	RecordingOpFailedOpen = "failed_open"
	RecordingOpSegment    = "segment"
	RecordingOpComplete   = "complete"
)

// RecordingRequestSign asks for a recording request proof
// (recording.RequestDigest) of recording ID for Key's team, issued at the
// launcher's current second. The launcher builds the payload of Op from the
// fields that operation takes and refuses any other field set:
//   - open: SessionID, WrappedDEK, Certificate, ProofSignature
//   - failed_open: SessionID, Reason, ProofSignature
//   - segment: Index, Size, SHA256
//   - complete: Completion, ProofSignature
type RecordingRequestSign struct {
	Key            []byte      `json:"key"`
	ID             string      `json:"id"`
	Op             string      `json:"op"`
	SessionID      string      `json:"session_id,omitempty"`
	WrappedDEK     []byte      `json:"wrapped_dek,omitempty"`
	Certificate    []byte      `json:"certificate,omitempty"`
	ProofSignature []byte      `json:"proof_signature,omitempty"`
	Reason         string      `json:"reason,omitempty"`
	Index          uint32      `json:"index,omitempty"`
	Size           uint32      `json:"size,omitempty"`
	SHA256         []byte      `json:"sha256,omitempty"`
	Completion     *Completion `json:"completion,omitempty"`
}

// MonitorReply answers one MonitorRequest: Refused, or the operation's
// result (Context for OpenContext, Signature for a signing request, CSR for
// RenewalBegin, Signature and Issued for RecordingRequest; nothing for
// EndContext).
type MonitorReply struct {
	Refused   *Refused `json:"refused,omitempty"`
	Context   uint32   `json:"context,omitempty"`
	Signature []byte   `json:"signature,omitempty"`
	CSR       []byte   `json:"csr,omitempty"`
	Issued    int64    `json:"issued,omitempty"`
}

// errMonitorFatal is a request that ends the monitor connection: malformed,
// of an unknown operation or out of sequence.
var errMonitorFatal = errors.New("launcher monitor: malformed or out-of-sequence request")

// operations returns how many operations r sets.
func (r *MonitorRequest) operations() int {
	n := 0
	for _, set := range []bool{
		r.OpenContext != nil, r.EndContext != nil, r.TLS != nil, r.Host != nil, r.HelloReply != nil,
		r.ResumeReply != nil, r.KeyFetch != nil, r.RenewalBegin != nil, r.RenewalProof != nil,
		r.RecordingOpen != nil, r.RecordingOpenFailed != nil, r.RecordingComplete != nil, r.RecordingRequest != nil,
	} {
		if set {
			n++
		}
	}
	return n
}

// readMonitorRequest reads one request. A request of another version is
// a CodeVersionMismatch refusal; a body over MaxMonitorMessage, one that does
// not decode strictly (an unknown operation included) or that does not set
// exactly one operation is errMonitorFatal. I/O errors return as they are.
func readMonitorRequest(r io.Reader) (MonitorRequest, error) {
	body, err := readBodyLimit(r, MaxMonitorMessage)
	if errors.Is(err, errMessageTooLarge) {
		return MonitorRequest{}, errMonitorFatal
	}
	if err != nil {
		return MonitorRequest{}, err
	}
	var head struct {
		V int `json:"v"`
	}
	if err := json.Unmarshal(body, &head); err == nil && head.V != MonitorVersion {
		return MonitorRequest{}, Refusal(CodeVersionMismatch)
	}
	var req MonitorRequest
	if err := decodeStrict(body, &req); err != nil || req.operations() != 1 {
		return MonitorRequest{}, errMonitorFatal
	}
	return req, nil
}

// writeMonitorMessage writes v as one length-prefixed monitor message.
func writeMonitorMessage(w io.Writer, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > MaxMonitorMessage {
		return errMessageTooLarge
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	_, err = w.Write(append(out, body...))
	return err
}

func readMonitorReply(r io.Reader) (MonitorReply, error) {
	body, err := readBodyLimit(r, MaxMonitorMessage)
	if err != nil {
		return MonitorReply{}, err
	}
	var reply MonitorReply
	if err := decodeStrict(body, &reply); err != nil {
		return MonitorReply{}, fmt.Errorf("launcher monitor: bad reply: %w", err)
	}
	return reply, nil
}
