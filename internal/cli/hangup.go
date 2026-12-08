package cli

import (
	"strings"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/security"
)

// ignoreHangup sets the hangup-safe dispositions for the rest of the process;
// systemLog writes one line to the system log, at error priority when failed
// is set. Tests replace both, so the test process keeps its own dispositions
// and writes nothing to the host's log.
var (
	ignoreHangup = ignoreHangupSignals
	systemLog    = writeSystemLog
)

// logOutcome records in the system log how a hangup-safe root command ended,
// so the outcome outlives its terminal. The error is quoted only when
// withCause is set; up <join-token> passes false because its errors can quote
// the token. Arguments and cause are sanitized so neither can forge a line.
func logOutcome(command []string, err error, withCause bool) {
	line := "localport " + security.SanitizeDisplay(strings.Join(command, " ")) + ": "
	switch {
	case err == nil:
		systemLog(false, line+"completed")
	case withCause:
		systemLog(true, line+"failed: "+security.SanitizeDisplay(errcode.Line(err)))
	default:
		systemLog(true, line+"failed")
	}
}
