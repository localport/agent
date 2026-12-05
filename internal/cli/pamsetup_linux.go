package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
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
	case err != nil && serviceFileExists(path):
		// The service is defined; a record or .new write failed.
		fmt.Fprintf(os.Stderr, "  warning: %s: %v\n", path, err)
	case err != nil:
		fmt.Fprintf(os.Stderr, "  warning: %s: %v\n  the file localport writes there:\n%s", userText(errcode.New(errcode.PAMServiceMissing).With(nil, path+" was not written")), err, pamservice.Choose(pamRoot))
	case outcome == pamservice.Edited:
		fmt.Fprintf(os.Stderr, "  warning: %s has local edits and is kept; the current localport PAM service is in %s.new\n", path, path)
	}
	return nil
}

// serviceFileExists reports whether path names a regular file after a
// failed step, so the warning says what is missing.
func serviceFileExists(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}
