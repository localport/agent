package ui

import (
	"os"
	"strings"
)

// Mode selects which renderer the CLI hands to the agent.
type Mode int

const (
	ModeTUI Mode = iota
	ModePlain
)

// enableTUIOutput turns on escape sequence processing for out; a test seam.
var enableTUIOutput = enableTerminalOutput

// DetectMode picks the renderer. Plain mode is used with --noui, when out is
// not a TTY, when TERM=dumb, or when the console refuses escape sequence
// processing (Windows). Otherwise the TUI is used.
// NO_COLOR removes colors but keeps the TUI.
func DetectMode(noUI bool, out *os.File) Mode {
	if noUI || !IsTTY(out) {
		return ModePlain
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return ModePlain
	}
	if !enableTUIOutput(out) {
		return ModePlain
	}
	return ModeTUI
}
