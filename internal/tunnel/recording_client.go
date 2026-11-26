package tunnel

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/recording"
)

// Recording requests on the session mux (docs/PROTOCOL.md, "Session recording").
const (
	recordingOpenPath     = "/v1/recording/open"
	recordingSegmentPath  = "/v1/recording/segment"
	recordingCompletePath = "/v1/recording/complete"

	recordingIDHeader            = "Localport-Recording-Id"
	recordingSegmentIndexHeader  = "Localport-Segment-Index"
	recordingSegmentSHA256Header = "Localport-Segment-Sha256"
	recordingFailedHeader        = "Localport-Recording-Failed"
	requestSignatureHeader       = "Localport-Request-Signature"
	requestIssuedHeader          = "Localport-Request-Issued"
	recordingSessionHeader       = "Localport-Recording-Session"
	sessionChannelsHeader        = "Localport-Session-Channels"

	// recordingMaxResponse bounds each recording response body read.
	recordingMaxResponse = 4 << 10

	// In-flight requests per conn, within the edge's 22 streams: 2 segment
	// requests, of which at most 1 drains the spool, 1 open, and 1 complete or
	// failed open (the clipboard notice batch holds its own).
	recordingSegmentSlots    = 2
	recordingDrainSlots      = 1
	recordingOpenSlots       = 1
	recordingBackgroundSlots = 1
)

// RecordingClient sends recording requests on one session mux conn and
// implements recording.Client. Each attempt carries a request signature made
// with the key of the certificate that conn presented, and only an answer the
// control plane signed for that attempt (keys) counts. Its slots belong to
// the conn: a request waiting for one returns recording.ErrNoSessionMux once
// the conn is gone. Safe for concurrent use.
type RecordingClient struct {
	cc     *http.ClientConn
	signer crypto.Signer
	keys   *recording.AnswerKeys
	now    func() time.Time
	closed <-chan struct{}

	// open is held by opens only, so a complete cannot delay a live open.
	open       chan struct{}
	background chan struct{}
	segments   chan struct{}
	drain      chan struct{}
}

var _ recording.Client = (*RecordingClient)(nil)

func newRecordingClient(connCtx context.Context, cc *http.ClientConn, signer crypto.Signer, keys *recording.AnswerKeys) *RecordingClient {
	return &RecordingClient{
		cc:         cc,
		signer:     signer,
		keys:       keys,
		now:        time.Now,
		closed:     connCtx.Done(),
		open:       make(chan struct{}, recordingOpenSlots),
		background: make(chan struct{}, recordingBackgroundSlots),
		segments:   make(chan struct{}, recordingSegmentSlots),
		drain:      make(chan struct{}, recordingDrainSlots),
	}
}

// RecordingClient returns the recording client of the session mux conn up
// now, or recording.ErrNoSessionMux.
func (t *Tunnel) RecordingClient() (*RecordingClient, error) {
	if m := t.sessionMux.Load(); m != nil {
		if c := m.rec.Load(); c != nil {
			return c, nil
		}
	}
	return nil, recording.ErrNoSessionMux
}

type recordingOpenBody struct {
	WrappedDEK       string `json:"wrapped_dek"`
	Signature        string `json:"signature"`
	Certificate      string `json:"certificate,omitempty"`
	SessionID        string `json:"session_id"`
	RequestSignature string `json:"request_signature"`
	IssuedUnix       int64  `json:"issued_unix"`
}

type recordingCompleteBody struct {
	Segments         uint32 `json:"segments"`
	FinalHash        string `json:"final_hash"`
	EndedAt          int64  `json:"ended_at"`
	Incomplete       bool   `json:"incomplete"`
	Final            bool   `json:"final"`
	Reason           string `json:"reason"`
	Signature        string `json:"signature"`
	RequestSignature string `json:"request_signature"`
	IssuedUnix       int64  `json:"issued_unix"`
}

// pendingAnswer is what a request's answer must bind and state: the attempt's
// request proof, the segment index a refusal names (0 except on a segment)
// and the final flag of its receipt (set for a complete and a failed open).
type pendingAnswer struct {
	id    string
	proof recording.RequestProof
	index uint32
	final bool
}

// signRequest signs one attempt of a request of recording id with payload.
func (c *RecordingClient) signRequest(id string, payload []byte, index uint32, final bool) (pendingAnswer, error) {
	proof, err := recording.SignRequest(c.signer, c.keys.Team, id, c.now(), payload)
	if err != nil {
		return pendingAnswer{}, fmt.Errorf("sign recording request: %w", err)
	}
	return pendingAnswer{id: id, proof: proof, index: index, final: final}, nil
}

// Open sends the signed open of recording id of connection sessionID.
// keySHA256 is the SHA-256 of the team key the DEK is wrapped to; certificate
// is the connection's SSH user certificate, from which the control plane
// creates the recording at the first open. channels, when positive, travels
// in headers the edge reads before it takes a slot.
func (c *RecordingClient) Open(ctx context.Context, id, sessionID string, wrappedDEK, keySHA256, certificate []byte, channels int32) (recording.Result, error) {
	sig, err := recording.Sign(c.signer, recording.OpenDigest(id, sessionID, wrappedDEK, keySHA256))
	if err != nil {
		return recording.Result{}, fmt.Errorf("sign recording open: %w", err)
	}
	want, err := c.signRequest(id, recording.OpenRequest(sessionID, wrappedDEK, certificate, sig), 0, false)
	if err != nil {
		return recording.Result{}, err
	}
	body, err := json.Marshal(recordingOpenBody{
		WrappedDEK:       base64.RawURLEncoding.EncodeToString(wrappedDEK),
		Signature:        base64.RawURLEncoding.EncodeToString(sig),
		Certificate:      base64.RawURLEncoding.EncodeToString(certificate),
		SessionID:        sessionID,
		RequestSignature: base64.RawURLEncoding.EncodeToString(want.proof.Signature),
		IssuedUnix:       want.proof.IssuedUnix,
	})
	if err != nil {
		return recording.Result{}, err
	}
	return c.sendControl(ctx, c.open, recordingOpenPath, want, body, channelHeaders(sessionID, channels))
}

// OpenFailed sends the signed report that recording id never started: an open
// with no wrapped DEK and the reason in a header the edge reads before it
// takes a slot.
func (c *RecordingClient) OpenFailed(ctx context.Context, f recording.FailedOpen) (recording.Result, error) {
	sig, err := recording.Sign(c.signer, recording.OpenFailedDigest(f.ID, f.SessionID, f.KeySHA256, f.Reason))
	if err != nil {
		return recording.Result{}, fmt.Errorf("sign recording failed open: %w", err)
	}
	want, err := c.signRequest(f.ID, recording.FailedOpenRequest(f.SessionID, f.Reason, sig), 0, true)
	if err != nil {
		return recording.Result{}, err
	}
	body, err := json.Marshal(recordingOpenBody{
		Signature:        base64.RawURLEncoding.EncodeToString(sig),
		Certificate:      base64.RawURLEncoding.EncodeToString(f.Certificate),
		SessionID:        f.SessionID,
		RequestSignature: base64.RawURLEncoding.EncodeToString(want.proof.Signature),
		IssuedUnix:       want.proof.IssuedUnix,
	})
	if err != nil {
		return recording.Result{}, err
	}
	headers := channelHeaders(f.SessionID, f.Channels)
	if headers == nil {
		headers = http.Header{}
	}
	headers.Set(recordingFailedHeader, f.Reason)
	return c.sendControl(ctx, c.background, recordingOpenPath, want, body, headers)
}

// channelHeaders returns the headers of a live start's channel count, nil
// when channels is not positive.
func channelHeaders(sessionID string, channels int32) http.Header {
	if channels <= 0 {
		return nil
	}
	h := http.Header{}
	h.Set(recordingSessionHeader, sessionID)
	h.Set(sessionChannelsHeader, strconv.FormatInt(int64(channels), 10))
	return h
}

// Complete sends the signed complete of recording id.
func (c *RecordingClient) Complete(ctx context.Context, id string, wrappedDEK []byte, done recording.Completion) (recording.Result, error) {
	sig, err := recording.Sign(c.signer, recording.CompleteDigest(id, wrappedDEK, done))
	if err != nil {
		return recording.Result{}, fmt.Errorf("sign recording complete: %w", err)
	}
	want, err := c.signRequest(id, recording.CompleteRequest(done, sig), 0, true)
	if err != nil {
		return recording.Result{}, err
	}
	body, err := json.Marshal(recordingCompleteBody{
		Segments:         done.Segments,
		FinalHash:        base64.RawURLEncoding.EncodeToString(done.FinalHash),
		EndedAt:          done.EndedAt.Unix(),
		Incomplete:       done.Incomplete,
		Final:            done.Final,
		Reason:           done.Reason,
		Signature:        base64.RawURLEncoding.EncodeToString(sig),
		RequestSignature: base64.RawURLEncoding.EncodeToString(want.proof.Signature),
		IssuedUnix:       want.proof.IssuedUnix,
	})
	if err != nil {
		return recording.Result{}, err
	}
	return c.sendControl(ctx, c.background, recordingCompletePath, want, body, nil)
}

// PutSegment sends a live session's segment of recording id.
func (c *RecordingClient) PutSegment(ctx context.Context, id string, seg recording.Segment) (recording.Result, error) {
	return c.putSegment(ctx, id, seg)
}

// PutSpooledSegment sends the segment load reads back from the spool. At most
// one such request is in flight per conn, so a live segment always finds one
// of the two segment slots free of spool drain, and load runs only inside
// that place, so waiting requests hold no segment in memory.
func (c *RecordingClient) PutSpooledSegment(ctx context.Context, id string, load func() (recording.Segment, error)) (recording.Result, error) {
	release, err := c.acquire(ctx, c.drain)
	if err != nil {
		return recording.Result{}, err
	}
	defer release()
	seg, err := load()
	if err != nil {
		return recording.Result{}, err
	}
	return c.putSegment(ctx, id, seg)
}

func (c *RecordingClient) putSegment(ctx context.Context, id string, seg recording.Segment) (recording.Result, error) {
	release, err := c.acquire(ctx, c.segments)
	if err != nil {
		return recording.Result{}, err
	}
	defer release()
	want, err := c.signRequest(id, recording.SegmentRequest(seg.Index, uint32(len(seg.Object)), seg.Hash[:]), seg.Index, false)
	if err != nil {
		return recording.Result{}, err
	}
	req, err := newSessionMuxRequest(ctx, http.MethodPut, recordingSegmentPath, bytes.NewReader(seg.Object))
	if err != nil {
		return recording.Result{}, err
	}
	req.Header.Set(recordingIDHeader, id)
	req.Header.Set(recordingSegmentIndexHeader, strconv.FormatUint(uint64(seg.Index), 10))
	req.Header.Set(recordingSegmentSHA256Header, base64.RawURLEncoding.EncodeToString(seg.Hash[:]))
	req.Header.Set(requestSignatureHeader, base64.RawURLEncoding.EncodeToString(want.proof.Signature))
	req.Header.Set(requestIssuedHeader, strconv.FormatInt(want.proof.IssuedUnix, 10))
	return c.roundTrip(req, want)
}

func (c *RecordingClient) sendControl(ctx context.Context, slots chan struct{}, path string, want pendingAnswer, body []byte, headers http.Header) (recording.Result, error) {
	release, err := c.acquire(ctx, slots)
	if err != nil {
		return recording.Result{}, err
	}
	defer release()
	req, err := newSessionMuxRequest(ctx, http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		return recording.Result{}, err
	}
	for name, values := range headers {
		req.Header[name] = values
	}
	req.Header.Set(recordingIDHeader, want.id)
	return c.roundTrip(req, want)
}

// acquire takes a slot of slots, waiting until one frees, ctx ends or the
// conn closes. The returned function gives the slot back.
func (c *RecordingClient) acquire(ctx context.Context, slots chan struct{}) (func(), error) {
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closed:
		return nil, recording.ErrNoSessionMux
	}
}

func (c *RecordingClient) roundTrip(req *http.Request, want pendingAnswer) (recording.Result, error) {
	resp, err := c.cc.RoundTrip(req)
	if err != nil {
		return recording.Result{}, fmt.Errorf("%w: %w", recording.ErrTransport, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, recordingMaxResponse+1))
	if err != nil {
		return recording.Result{}, fmt.Errorf("%w: read answer: %w", recording.ErrTransport, err)
	}
	if len(raw) > recordingMaxResponse {
		return recording.Result{}, fmt.Errorf("%w: answer %d over %d bytes", recording.ErrTransport, resp.StatusCode, recordingMaxResponse)
	}
	return c.parseAnswer(req.Context(), resp.StatusCode, raw, want)
}

// parseAnswer classifies an answer. A 200 counts only through its signed
// receipt for want. A refusal carries a known code at that code's status, so
// a 408 is a transport failure, not a 400 refusal; it is Signed only through
// its signed refusal for want, and otherwise only delays the retry.
func (c *RecordingClient) parseAnswer(ctx context.Context, status int, raw []byte, want pendingAnswer) (recording.Result, error) {
	now := c.now()
	if status == http.StatusOK {
		var a struct {
			Receipt *identity.SignedDocument `json:"receipt"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return recording.Result{}, fmt.Errorf("%w: unreadable 200 answer", recording.ErrTransport)
		}
		return c.keys.Receipt(ctx, a.Receipt, want.id, want.proof, want.final, now)
	}
	var r struct {
		Code       string                   `json:"code"`
		RetryAfter uint32                   `json:"retry_after"`
		Refusal    *identity.SignedDocument `json:"refusal"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return recording.Result{}, fmt.Errorf("%w: unreadable %d answer", recording.ErrTransport, status)
	}
	retryAfter := time.Duration(r.RetryAfter) * time.Second
	if r.Refusal != nil {
		if ref, err := c.keys.Refusal(ctx, r.Refusal, want.id, want.proof, want.index, now); err == nil {
			ref.RetryAfter = retryAfter
			return recording.Result{}, ref
		}
	}
	if code, ok := recording.Status(r.Code); !ok || code != status {
		return recording.Result{}, fmt.Errorf("%w: edge answered %d with code %q", recording.ErrTransport, status, r.Code)
	}
	return recording.Result{}, &recording.Refusal{Status: status, Code: r.Code, RetryAfter: retryAfter}
}
