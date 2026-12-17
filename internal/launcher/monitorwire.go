package launcher

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/netdeadline"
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
const MonitorVersion = 2

// MaxMonitorMessage bounds one monitor request or reply body in bytes,
// checked before the body is read. A watch answer carries the changed
// materials that fit it (StoreHolder.changes); each request field is also
// bounded by its own cap.
const MaxMonitorMessage = 2 << 20

// maxHintKids bounds the kids of one hint request; maxRefText and
// maxSerialText bound a credential name and a serial; maxWatchDevices the
// devices of one watch.
const (
	maxHintKids     = 256
	maxRefText      = 512
	maxSerialText   = 64
	maxWatchDevices = 64
)

// Monitor limits.
const (
	// maxConnContexts bounds the open and expired contexts of one monitor
	// connection, since the agent opens each context on a connection of its
	// own (SessionMonitors); maxContexts bounds them launcher-wide.
	maxConnContexts = 1
	maxContexts     = 256
	// maxMonitors bounds the monitor connections one launcher serves at once:
	// one per context and the agent's three DeviceLinks connections.
	maxMonitors = maxContexts + 3
	// maxPending bounds the launcher connections that have not sent their
	// request yet (pendingSlots), across the agent socket or pipe and the
	// broker: maxContexts, the most admitted contexts that can start at once.
	maxPending = maxContexts
	// contextIdleTimeout ends a context that is not admitted within it of its
	// open, or of its hello reply's nonce (the prelude timeout).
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
	// CodeAdmissionRefused refuses an admit whose finish or certificate does
	// not verify; the context stays unadmitted and the agent ends it.
	CodeAdmissionRefused = "admission_refused"

	// Store request refusals, each an identity error the agent acts on:
	// ErrRenewalInProgress (a renewal holds the credential's lock),
	// ErrStoreBusy (a purge holds the store), ErrNoPending, ErrPendingChanged
	// (the pending credential is another one) and ErrCredentialReplaced. No
	// store request waits on a lock.
	CodeRenewalBusy        = "renewal_in_progress"
	CodeStoreBusy          = "store_busy"
	CodeNoPending          = "no_pending"
	CodePendingChanged     = "pending_changed"
	CodeCredentialReplaced = "credential_replaced"
	// CodeStoreRefused refuses a store request whose store file cannot be
	// read or written; Refused.Error carries the failure's errcode code.
	CodeStoreRefused = "store_refused"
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
	Admit       *AdmitRequest    `json:"admit,omitempty"`
	ResumeReply *ResumeReplySign `json:"resume_reply,omitempty"`
	Logon       *LogonRequest    `json:"logon,omitempty"`

	RecordingOpen       *RecordingOpenSign       `json:"recording_open,omitempty"`
	RecordingOpenFailed *RecordingOpenFailedSign `json:"recording_open_failed,omitempty"`
	RecordingComplete   *RecordingCompleteSign   `json:"recording_complete,omitempty"`
	RecordingRequest    *RecordingRequestSign    `json:"recording_request,omitempty"`

	Material     *MaterialRequest     `json:"material,omitempty"`
	Promote      *PromoteRequest      `json:"promote,omitempty"`
	Hint         *HintRequest         `json:"hint,omitempty"`
	RenewPending *RenewPendingRequest `json:"renew_pending,omitempty"`
	RefreshKeys  *RefreshKeysRequest  `json:"refresh_keys,omitempty"`
	Watch        *WatchRequest        `json:"watch,omitempty"`
}

// Store requests name a device credential by its selector form,
// `<team>/device/<tunnel>.<prefix>` (identity.ParseDeviceRef). Material,
// promote and hint answer with the device's public material after the
// request; a launcher that holds no store (Server.Holder unset) refuses them
// CodeUnsupportedKind. The holder renews and refreshes key sets itself; no
// request carries a control plane answer.

// MaterialRequest asks for Device's public material.
type MaterialRequest struct {
	Device string `json:"device"`
}

// RenewPendingRequest asks the holder to renew Device from its pending
// credential with Serial, which the edge refused; the reply is empty and
// the result reaches the agent through its watch.
type RenewPendingRequest struct {
	Device string `json:"device"`
	Serial string `json:"serial"`
}

// RefreshKeysRequest asks the holder to fetch Device's key set now; the
// reply's Fetch names the fetch to wait for (StoreHolder.RefreshKeys), and
// its end reaches the agent through its watch as the material's Fetched.
type RefreshKeysRequest struct {
	Device string `json:"device"`
}

// WatchRequest names the devices the connection serves, each with the
// material version the agent holds (empty for none) and whether it serves
// the device's sessions. The reply's Watched lists the devices whose
// material differs, at once, at the next change, or empty after
// watchTimeout. A device's renewal and key refresh run while a connection's
// latest watch names it.
type WatchRequest struct {
	Devices []WatchedDevice `json:"devices"`
}

// WatchedDevice is one device of a watch.
type WatchedDevice struct {
	Device   string `json:"device"`
	Version  []byte `json:"version,omitempty"`
	Sessions bool   `json:"sessions,omitempty"`
}

// WatchedMaterial is a watched device's material and its version.
type WatchedMaterial struct {
	Device   string                   `json:"device"`
	Version  []byte                   `json:"version"`
	Material *identity.DeviceMaterial `json:"material"`
}

// PromoteRequest makes Device's pending credential with Serial current,
// after the edge acknowledged a registration with it.
type PromoteRequest struct {
	Device string `json:"device"`
	Serial string `json:"serial"`
}

// HintRequest puts Kids, which the edge named revoked, under a hint in
// Device's held key set. The reply's Added reports whether one was held.
type HintRequest struct {
	Device string   `json:"device"`
	Kids   []string `json:"kids"`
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

// AdmitRequest asks the launcher to admit the context's connection: Finish
// is the client's finish signature over the hello reply the context signed,
// Serial the certificate serial the edge's notice named. The answer's
// Admitted names the admission for helper starts (Request.Context).
type AdmitRequest struct {
	Context uint32 `json:"context"`
	Finish  []byte `json:"finish"`
	Serial  uint64 `json:"serial"`
}

// ResumeReplySign asks for a resume reply's signature on the resumed
// connection's context: Client is the raw client resume payload, AgentKey
// the reply's field, its status prelude.StatusOK.
type ResumeReplySign struct {
	Context  uint32 `json:"context"`
	Client   []byte `json:"client"`
	AgentKey []byte `json:"agent_key"`
}

// LogonRequest asks the launcher to log the admitted login of the context on
// with the login's password (Windows), which follows the message as a raw
// writeSecret trailer, never in JSON. The launcher holds the token for the
// context's helper starts until the context ends; the reply is empty.
type LogonRequest struct {
	Context uint32 `json:"context"`
}

// readLogonPassword reads a logon request's password trailer within timeout
// (zero is defaultRequestTimeout). The caller clears the returned buffer.
func readLogonPassword(conn monitorStream, timeout time.Duration) ([]byte, error) {
	if err := netdeadline.Set(conn, conn.SetReadDeadline, time.Now().Add(orDefaultRequestTimeout(timeout))); err != nil {
		return nil, err
	}
	secret, err := readSecret(conn)
	if err == nil {
		err = netdeadline.Set(conn, conn.SetReadDeadline, time.Time{})
	}
	if err != nil {
		clear(secret)
		return nil, err
	}
	return secret, nil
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
// result (Context for OpenContext, Signature for a signing request,
// Signature and Nonce for HelloReply, Admitted for Admit, Signature and
// Issued for RecordingRequest, Material for material, promote and hint and
// Added beside it for hint, Fetch for refresh_keys, Watched for watch;
// nothing for EndContext, Logon and RenewPending).
type MonitorReply struct {
	Refused   *Refused                 `json:"refused,omitempty"`
	Context   uint32                   `json:"context,omitempty"`
	Signature []byte                   `json:"signature,omitempty"`
	Nonce     []byte                   `json:"nonce,omitempty"`
	Admitted  string                   `json:"admitted,omitempty"`
	Issued    int64                    `json:"issued,omitempty"`
	Material  *identity.DeviceMaterial `json:"material,omitempty"`
	Added     bool                     `json:"added,omitempty"`
	Fetch     *identity.FetchID        `json:"fetch,omitempty"`
	Watched   []WatchedMaterial        `json:"watched,omitempty"`
}

// empty reports whether r carries no result.
func (r MonitorReply) empty() bool {
	return r.Context == 0 && r.Signature == nil && r.Nonce == nil && r.Admitted == "" && r.Issued == 0 &&
		r.Material == nil && !r.Added && r.Fetch == nil && r.Watched == nil
}

// errMonitorFatal is a request that ends the monitor connection: malformed,
// of an unknown operation or out of sequence.
var errMonitorFatal = errors.New("launcher monitor: malformed or out-of-sequence request")

// errMonitorPeerClosed ends a monitor connection whose read failed while a
// watch waited (the agent's close or reset, the launcher's shutdown): a clean
// end, not logged.
var errMonitorPeerClosed = errors.New("launcher monitor: the connection closed during a watch")

// errWatchOutOfSequence is a byte the agent sent before a watch's answer.
var errWatchOutOfSequence = errors.New("a request before the watch's answer")

// operations returns how many operations r sets.
func (r *MonitorRequest) operations() int {
	n := 0
	for _, set := range []bool{
		r.OpenContext != nil, r.EndContext != nil, r.TLS != nil, r.Host != nil, r.HelloReply != nil,
		r.Admit != nil, r.ResumeReply != nil, r.Logon != nil,
		r.RecordingOpen != nil, r.RecordingOpenFailed != nil, r.RecordingComplete != nil, r.RecordingRequest != nil,
		r.Material != nil, r.Promote != nil, r.Hint != nil, r.RenewPending != nil, r.RefreshKeys != nil, r.Watch != nil,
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
