package recording

import "time"

const (
	// MaxPlaintext bounds one segment's plaintext.
	MaxPlaintext = 256 << 10
	// SegmentInterval is how long a segment collects events after its first
	// one before it is cut.
	SegmentInterval = 10 * time.Second
)

// Segmenter packs whole asciicast lines into segment plaintexts. A segment
// is cut SegmentInterval after its first event, or before a line that would
// take it past MaxPlaintext; a segment without events is never cut. Segment
// 0 starts with the header. A Segmenter is not safe for concurrent use.
type Segmenter struct {
	buf []byte
	// first is the open segment's first event time, zero when it has none.
	first time.Time
}

// NewSegmenter returns a Segmenter whose segment 0 starts with header.
func NewSegmenter(header []byte) *Segmenter {
	return &Segmenter{buf: append([]byte(nil), header...)}
}

// Add appends an event line recorded at at (a Writer line, at most MaxLine
// bytes). When the open segment is due or line does not fit, Add returns
// that segment as cut and line starts the next one.
func (s *Segmenter) Add(at time.Time, line []byte) (cut []byte) {
	if !s.first.IsZero() && (!at.Before(s.first.Add(SegmentInterval)) || len(s.buf)+len(line) > MaxPlaintext) {
		cut = s.take()
	}
	if s.first.IsZero() {
		s.first = at
	}
	s.buf = append(s.buf, line...)
	return cut
}

// Deadline returns when the open segment is due; false when it holds no events.
func (s *Segmenter) Deadline() (time.Time, bool) {
	if s.first.IsZero() {
		return time.Time{}, false
	}
	return s.first.Add(SegmentInterval), true
}

// Cut returns the open segment if it holds events and is due at now, else nil.
func (s *Segmenter) Cut(now time.Time) []byte {
	if s.first.IsZero() || now.Before(s.first.Add(SegmentInterval)) {
		return nil
	}
	return s.take()
}

// Flush is the last call. It returns the final segment, or nil when the open
// segment holds no events.
func (s *Segmenter) Flush() []byte {
	if s.first.IsZero() {
		return nil
	}
	return s.take()
}

func (s *Segmenter) take() []byte {
	seg := s.buf
	s.buf = nil
	s.first = time.Time{}
	return seg
}
