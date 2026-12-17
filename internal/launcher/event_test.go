package launcher

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// EventName turns any file name into one an event carries: invalid UTF-8
// and control bytes escaped, an over-long name cut with a marker. The worst
// case, path and target at the bound and all quotes, still fits a frame.
func TestEventNameAlwaysYieldsAnEvent(t *testing.T) {
	for raw, want := range map[string]string{
		"/plain/é.txt":  "/plain/é.txt",
		"/\xff.bin":     `/\xff.bin`,
		"/a\nb\x7f":     `/a\x0ab\x7f`,
		"/half\xe2\x82": `/half\xe2\x82`,
		// A name that spells an escape cannot pass for the escaped byte.
		`/a\xff`: `/a\x5cxff`,
	} {
		if got := EventName(raw); got != want {
			t.Errorf("EventName(%q) = %q, want %q", raw, got, want)
		}
	}
	long := EventName("/" + strings.Repeat("é", maxEventPath))
	if len(long) > maxEventPath || !strings.HasSuffix(long, eventTruncated) {
		t.Fatalf("long name: %d bytes, suffix %q", len(long), long[len(long)-20:])
	}
	for _, c := range []string{`"`, `\`, " "} {
		worst := EventName(strings.Repeat(c, maxEventPath+10))
		b, err := FileEvent{Op: OpRename, Path: worst, Target: worst, Result: ResultOK}.Marshal()
		if err != nil || len(b) > MaxFrameEvent {
			t.Fatalf("worst-case event of %q: %d bytes, %v; want at most %d", c, len(b), err, MaxFrameEvent)
		}
		if _, err := ParseFileEvent(b); err != nil {
			t.Fatalf("worst-case event of %q does not parse: %v", c, err)
		}
	}
}

// Exec carries at most a command. Other operations carry a path and a result,
// a target for rename, symlink and link, and a byte count for read and write.
// Validate refuses an unknown operation, a field the operation does not carry or a bad value.
func TestFileEventValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		ev   FileEvent
		ok   bool
	}{
		{"exec", FileEvent{Op: OpExec, Command: "uname -a"}, true},
		{"login shell on pipes", FileEvent{Op: OpExec}, true},
		{"read", FileEvent{Op: OpRead, Path: "/srv/a", Bytes: 4096, Result: ResultOK}, true},
		{"write failed", FileEvent{Op: OpWrite, Path: "/srv/a", Result: "permission_denied"}, true},
		{"rename", FileEvent{Op: OpRename, Path: "/a", Target: "/b", Result: ResultOK}, true},
		{"list", FileEvent{Op: OpList, Path: "/", Result: ResultOK}, true},
		{"exec with a path", FileEvent{Op: OpExec, Command: "id", Path: "/x"}, false},
		{"exec with a result", FileEvent{Op: OpExec, Command: "id", Result: ResultOK}, false},
		{"read without a result", FileEvent{Op: OpRead, Path: "/a"}, false},
		{"read without a path", FileEvent{Op: OpRead, Result: ResultOK}, false},
		{"read with a target", FileEvent{Op: OpRead, Path: "/a", Target: "/b", Result: ResultOK}, false},
		{"rename without a target", FileEvent{Op: OpRename, Path: "/a", Result: ResultOK}, false},
		{"mkdir with bytes", FileEvent{Op: OpMkdir, Path: "/a", Bytes: 1, Result: ResultOK}, false},
		{"sftp op with a command", FileEvent{Op: OpRemove, Path: "/a", Command: "rm", Result: ResultOK}, false},
		{"negative bytes", FileEvent{Op: OpWrite, Path: "/a", Bytes: -1, Result: ResultOK}, false},
		{"unknown op", FileEvent{Op: "chmod", Path: "/a", Result: ResultOK}, false},
		{"result not a code", FileEvent{Op: OpRead, Path: "/a", Result: "Permission Denied"}, false},
		{"path too long", FileEvent{Op: OpRead, Path: "/" + strings.Repeat("a", maxEventPath), Result: ResultOK}, false},
		{"path not UTF-8", FileEvent{Op: OpRead, Path: "/\xff", Result: ResultOK}, false},
		{"command too long", FileEvent{Op: OpExec, Command: strings.Repeat("x", MaxCommand+1)}, false},
	} {
		if err := tc.ev.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate = %v, want ok %v", tc.name, err, tc.ok)
		}
	}
}

// An event frame round-trips its JSON; an empty or oversized one is refused
// on both ends; ParseFileEvent refuses unknown fields and invalid events.
func TestEventFrame(t *testing.T) {
	ev := FileEvent{Op: OpRename, Path: "/a", Target: "/b", Result: ResultOK}
	payload, err := ev.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Type: FrameEvent, Data: payload}); err != nil {
		t.Fatal(err)
	}
	f, err := NewFrameReader(&buf).ReadFrame()
	if err != nil || f.Type != FrameEvent {
		t.Fatalf("ReadFrame = %+v, %v", f, err)
	}
	if got, err := ParseFileEvent(f.Data); err != nil || got != ev {
		t.Fatalf("ParseFileEvent = %+v, %v", got, err)
	}
	for _, data := range [][]byte{nil, bytes.Repeat([]byte{'x'}, MaxFrameEvent+1)} {
		if err := WriteFrame(&buf, Frame{Type: FrameEvent, Data: data}); err == nil {
			t.Errorf("WriteFrame of a %d-byte event accepted", len(data))
		}
	}
	oversized := binary.BigEndian.AppendUint32([]byte{FrameEvent}, MaxFrameEvent+1)
	oversized = append(oversized, bytes.Repeat([]byte{'x'}, MaxFrameEvent+1)...)
	if _, err := NewFrameReader(bytes.NewReader(oversized)).ReadFrame(); err == nil {
		t.Error("ReadFrame of an oversized event accepted")
	}
	for _, p := range []string{`{"op":"read","path":"/a","result":"ok","mode":1}`, `{"op":"read","path":"/a"}`, `not json`} {
		if _, err := ParseFileEvent([]byte(p)); err == nil {
			t.Errorf("ParseFileEvent(%s) accepted", p)
		}
	}
}
