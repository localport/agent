package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/tunnel"
)

// A tunnel waiting on a refusal shows the code and the next try, worded as
// `localport status` words a waiting device, in every TUI renderer.
func TestTUIRendersWaiting(t *testing.T) {
	pal := NewPalette(ColorOff)
	next := time.Date(2026, 12, 15, 14, 3, 9, 0, time.Local)
	ts := tState{state: tunnel.StateWaiting, waitCode: "TU014", nextRetry: next}

	want := "waiting: refused with TU014; it retries on its own, next try 14:03:09"
	if got := connectingPhrase(ts, "", pal); !strings.Contains(got, want) {
		t.Errorf("row phrase %q, want it to contain %q", got, want)
	}
	if got := statePill(ts, pal); !strings.Contains(got, "waiting") {
		t.Errorf("pill %q, want waiting", got)
	}
	if status, _ := buildRightCaps([]tState{ts}, time.Minute); status != "Waiting" {
		t.Errorf("header capsule %q, want Waiting", status)
	}
}

// The code is shown through SanitizeDisplay: a terminal escape in it is not
// written raw.
func TestWaitingTextSanitizesTheCode(t *testing.T) {
	if got := waitingText("TU014\x1b[2J", time.Time{}); strings.Contains(got, "\x1b") {
		t.Fatalf("waiting text %q carries a raw escape", got)
	}
}

// Plain output writes one line per wait with the code and the next try.
func TestPlainWritesWaiting(t *testing.T) {
	p := NewPlain()
	var out bytes.Buffer
	p.out = &out
	defer p.Shutdown()

	p.OnStateChange("web", tunnel.StateRegistering, tunnel.StateWaiting)
	p.OnWaiting("web", "TU014", time.Date(2026, 12, 15, 14, 3, 9, 0, time.Local))
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "[web] waiting: refused with TU014; it retries on its own, next try 14:03:09") {
		t.Fatalf("plain output %q, want one waiting line", out.String())
	}
}
