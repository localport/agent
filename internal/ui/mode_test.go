package ui

import (
	"os"
	"testing"
)

// A console that refuses escape sequence processing gets plain logs, not a
// TUI printed as text.
func TestDetectModeFallsBackWhenTheConsoleRefusesEscapes(t *testing.T) {
	tty, err := os.Open(os.DevNull) // a character device, so IsTTY holds
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	if !IsTTY(tty) {
		t.Skipf("%s is not a character device here", os.DevNull)
	}
	t.Setenv("TERM", "xterm")
	t.Cleanup(func() { enableTUIOutput = enableTerminalOutput })

	for _, tc := range []struct {
		enabled bool
		want    Mode
	}{{true, ModeTUI}, {false, ModePlain}} {
		enableTUIOutput = func(*os.File) bool { return tc.enabled }
		if got := DetectMode(false, tty); got != tc.want {
			t.Errorf("escapes enabled %v: DetectMode = %v, want %v", tc.enabled, got, tc.want)
		}
	}
}
