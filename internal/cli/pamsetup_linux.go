package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/pamservice"
)

// pamRoot is the host root the PAM service is readied under; tests point it
// at a directory.
var pamRoot = "/"

// readySessionPAM installs the localport PAM service for root on the system
// layout; the caller holds the service-definition lock. The agent-host image
// uses the host's own service. A failed write only warns: sessions are
// refused with AG185 until the file exists, and the next up, service upgrade
// or run --system tries again.
func readySessionPAM(file config.LocalConfigFile) error {
	if hostmode.Enabled() {
		return nil
	}
	path := filepath.Join(pamRoot, pamservice.ServiceFile)
	record := filepath.Join(filepath.Dir(file.Path), pamservice.RecordName)
	outcome, err := pamservice.Ready(pamRoot, record)
	switch {
	case err != nil && serviceDefined():
		// The service is defined; a record or .new write failed.
		fmt.Fprintf(os.Stderr, "  warning: %s: %s\n", path, userText(err))
	case err != nil:
		fmt.Fprintf(os.Stderr, "  warning: %s: %s\n  the file localport writes there:\n%s", userText(errcode.New(errcode.PAMServiceMissing).With(nil, path+" was not written")), userText(err), pamservice.Choose(pamRoot))
	case outcome == pamservice.Edited:
		fmt.Fprintf(os.Stderr, "  warning: %s has local edits and is kept; the current localport PAM service is in %s.new\n", path, path)
	}
	return nil
}

// serviceDefined reports, after a failed step, whether Linux-PAM finds the
// localport service as sessions resolve it (a symlinked file included), so
// the warning says AG185 only when sessions would be refused.
func serviceDefined() bool {
	ok, err := hostmode.DefinesPAMService(pamRoot, launcher.PAMService)
	return err == nil && ok
}
