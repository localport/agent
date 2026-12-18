package sessionmain

import (
	"bytes"
	"log"
	"testing"
)

// The launcher's logger follows log.SetOutput, which RunLauncherUnderSCM
// points at the Event Log after main made the logger.
func TestLoggerFollowsTheLogRedirect(t *testing.T) {
	logger := newLogger()
	prev, prevFlags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		log.SetOutput(prev)
		log.SetFlags(prevFlags)
	})
	var redirected bytes.Buffer
	log.SetOutput(&redirected)
	logger.Printf("launcher: %s", "line")
	if got := redirected.String(); got != "launcher: line\n" {
		t.Fatalf("redirected output = %q, want the logger's line without a timestamp", got)
	}
}
