package launcher

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/localport/agent/internal/errcode"
)

// The status relay. The publisher (the device service, or a root foreground
// run's agent child) opens one publication: a KindStatus connection on the
// launcher socket or through the broker on Unix, statusOpPublish on the status
// pipe on Windows. It sends status frames, each a 4-byte big-endian length and
// an opaque document of at most MaxStatusFrame bytes. The launcher keeps only
// the latest, never parses it and drops it when the publication closes, so a
// stopped device service reads as no document.
//
// Each status reader gets one reply, then the launcher closes: a 2-byte
// big-endian StatusReplyVersion, a 2-byte big-endian facts length, the facts
// as JSON (StatusFacts; length 0 for a reader without the right to them), then
// the latest document to the end (nothing when none was published).
const (
	// MaxStatusFrame bounds one status document, on the wire, in the
	// launcher and in a reader.
	MaxStatusFrame = 64 << 10
	// StatusReplyVersion is the reply layout written and accepted.
	StatusReplyVersion = 1
	// MaxStatusReply bounds one reply: its header, facts and document.
	MaxStatusReply = statusReplyHeader + maxStatusFacts + MaxStatusFrame
	// FactsRefresh is how often the launcher takes its facts again.
	FactsRefresh = time.Minute

	statusReplyHeader = 4
	maxStatusFacts    = 1 << 10
	// maxStatusReaders bounds the status readers served at once; an excess
	// connection is closed at accept.
	maxStatusReaders = 8
	// statusWriteTimeout bounds the write of one reply to a reader.
	statusWriteTimeout = 2 * time.Second
)

// ErrStatusFrame refuses a status frame that is empty or over MaxStatusFrame
// (its publisher is disconnected) and a malformed status reply.
var ErrStatusFrame = errcode.New(errcode.StatusFrame)

// ErrStatusVersion is a status reply of another StatusReplyVersion: the
// launcher holding the endpoint is of another release, as during an upgrade.
var ErrStatusVersion = errors.New("the session launcher is of another version")

// StatusFacts is what the launcher last found about itself: its Probe and
// when it took it. A zero CheckedAt means its first probe has not finished.
type StatusFacts struct {
	Probe     Probe     `json:"probe"`
	CheckedAt time.Time `json:"checked_at"`
}

// StatusReply is one status reply. Facts is nil for a reader without the
// right to them; Document is nil when the launcher holds none.
type StatusReply struct {
	Facts    *StatusFacts
	Document []byte
}

// encodeStatusReply lays out one reply, refusing facts or a document over
// its cap; facts nil sends none.
func encodeStatusReply(facts *StatusFacts, doc []byte) ([]byte, error) {
	var raw []byte
	if facts != nil {
		var err error
		if raw, err = json.Marshal(facts); err != nil {
			return nil, err
		}
		if len(raw) > maxStatusFacts {
			return nil, fmt.Errorf("status facts of %d bytes, over %d", len(raw), maxStatusFacts)
		}
	}
	if len(doc) > MaxStatusFrame {
		return nil, fmt.Errorf("status document of %d bytes, over %d", len(doc), MaxStatusFrame)
	}
	buf := make([]byte, statusReplyHeader, statusReplyHeader+len(raw)+len(doc))
	binary.BigEndian.PutUint16(buf, StatusReplyVersion)
	binary.BigEndian.PutUint16(buf[2:], uint16(len(raw)))
	return append(append(buf, raw...), doc...), nil
}

// decodeStatusReply reads one whole reply. No bytes at all is a reader the
// launcher refused: an empty reply.
func decodeStatusReply(raw []byte) (StatusReply, error) {
	if len(raw) == 0 {
		return StatusReply{}, nil
	}
	if len(raw) < 2 {
		return StatusReply{}, ErrStatusFrame.With(nil, fmt.Sprintf("status reply of %d bytes", len(raw)))
	}
	if v := binary.BigEndian.Uint16(raw); v != StatusReplyVersion {
		return StatusReply{}, fmt.Errorf("%w: reply version %d, this agent reads %d", ErrStatusVersion, v, StatusReplyVersion)
	}
	if len(raw) < statusReplyHeader {
		return StatusReply{}, ErrStatusFrame.With(nil, fmt.Sprintf("status reply of %d bytes", len(raw)))
	}
	n := int(binary.BigEndian.Uint16(raw[2:]))
	rest := raw[statusReplyHeader:]
	if n > maxStatusFacts || n > len(rest) || len(rest)-n > MaxStatusFrame {
		return StatusReply{}, ErrStatusFrame.With(nil, fmt.Sprintf("status reply facts of %d bytes in %d", n, len(rest)))
	}
	var reply StatusReply
	if n > 0 {
		dec := json.NewDecoder(bytes.NewReader(rest[:n]))
		dec.DisallowUnknownFields()
		var facts StatusFacts
		if err := dec.Decode(&facts); err != nil {
			return StatusReply{}, ErrStatusFrame.With(err, "status reply facts")
		}
		reply.Facts = &facts
	}
	if doc := rest[n:]; len(doc) > 0 {
		reply.Document = doc
	}
	return reply, nil
}

// statusRelay holds the publisher slot, the latest frame and the facts.
type statusRelay struct {
	mu        sync.Mutex
	publisher bool
	latest    []byte
	facts     StatusFacts
	// stale, buffered by one, asks keepFacts to probe again before the next
	// tick; made by staleC.
	stale chan struct{}
	// ticker returns the refresh ticks and their stop, and now the time a
	// probe finished; tests replace both.
	ticker func(time.Duration) (<-chan time.Time, func())
	now    func() time.Time
	// fullDiskAccess, when set, is read once for each reply with facts, so
	// a grant or revocation shows at the next status read (macOS).
	fullDiskAccess func() string

	readers atomic.Int32
}

func (r *statusRelay) staleC() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stale == nil {
		r.stale = make(chan struct{}, 1)
	}
	return r.stale
}

// markStale asks keepFacts for a probe now; it never blocks.
func (r *statusRelay) markStale() {
	select {
	case r.staleC() <- struct{}{}:
	default:
	}
}

// currentFacts returns the facts last taken.
func (r *statusRelay) currentFacts() StatusFacts {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.facts
}

func realTicker(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTicker(d)
	return t.C, t.Stop
}

// keepFacts takes the facts with probe at once, again each FactsRefresh and
// whenever markStale asks, until ctx ends. Readers only ever read what it
// stored, so a slow probe never delays a reply.
func (r *statusRelay) keepFacts(ctx context.Context, probe func() Probe) {
	ticker, now := r.ticker, r.now
	if ticker == nil {
		ticker = realTicker
	}
	if now == nil {
		now = time.Now
	}
	ticks, stop := ticker(FactsRefresh)
	defer stop()
	stale := r.staleC()
	for {
		p := probe()
		at := now()
		r.mu.Lock()
		r.facts = StatusFacts{Probe: p, CheckedAt: at}
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		case <-stale:
		}
	}
}

// claim takes the one publisher slot; false while another publisher is open.
func (r *statusRelay) claim() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.publisher {
		return false
	}
	r.publisher = true
	return true
}

// release frees the publisher slot and drops its frame.
func (r *statusRelay) release() {
	r.mu.Lock()
	r.publisher, r.latest = false, nil
	r.mu.Unlock()
}

func (r *statusRelay) set(frame []byte) {
	r.mu.Lock()
	r.latest = frame
	r.mu.Unlock()
}

// frame returns the latest frame, nil without a publisher. Frames are never
// modified after set.
func (r *statusRelay) frame() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.latest
}

// relay reads frames from the publisher into r until the connection fails or
// a frame is out of range.
func (r *statusRelay) relay(conn io.Reader) error {
	for {
		frame, err := readStatusFrame(conn)
		if err != nil {
			return err
		}
		r.set(frame)
	}
}

// enterReader counts a reader in; false when maxStatusReaders are served.
func (r *statusRelay) enterReader() bool {
	if r.readers.Add(1) > maxStatusReaders {
		r.readers.Add(-1)
		return false
	}
	return true
}

func (r *statusRelay) leaveReader() { r.readers.Add(-1) }

// writeTo writes one reply to an authorized reader under statusWriteTimeout:
// the facts when withFacts, and the latest frame.
func (r *statusRelay) writeTo(conn interface {
	io.Writer
	SetWriteDeadline(time.Time) error
}, withFacts bool) error {
	var facts *StatusFacts
	if withFacts {
		f := r.currentFacts()
		if r.fullDiskAccess != nil {
			f.Probe.FullDiskAccess = r.fullDiskAccess()
		}
		facts = &f
	}
	reply, err := encodeStatusReply(facts, r.frame())
	if err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(statusWriteTimeout)); err != nil {
		return err
	}
	_, err = conn.Write(reply)
	return err
}

// readStatusReply reads one reply until the launcher closes the connection,
// refusing one over MaxStatusReply.
func readStatusReply(conn io.Reader) (StatusReply, error) {
	raw, err := io.ReadAll(io.LimitReader(conn, MaxStatusReply+1))
	if err != nil {
		return StatusReply{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if len(raw) > MaxStatusReply {
		return StatusReply{}, ErrStatusFrame.With(nil, fmt.Sprintf("over %d bytes", MaxStatusReply))
	}
	return decodeStatusReply(raw)
}

// WriteStatusFrame sends one status document on a publishing connection.
func WriteStatusFrame(w io.Writer, doc []byte) error {
	if len(doc) == 0 || len(doc) > MaxStatusFrame {
		return ErrStatusFrame.With(nil, fmt.Sprintf("%d bytes", len(doc)))
	}
	buf := make([]byte, 4+len(doc))
	binary.BigEndian.PutUint32(buf, uint32(len(doc)))
	copy(buf[4:], doc)
	_, err := w.Write(buf)
	return err
}

func readStatusFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxStatusFrame {
		return nil, ErrStatusFrame.With(nil, fmt.Sprintf("%d bytes", n))
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, err
	}
	return frame, nil
}
