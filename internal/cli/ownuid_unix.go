//go:build !windows

package cli

import (
	"log"
	"os"

	"github.com/localport/agent/internal/childproc"
	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/sessionhelper"
)

// OwnUIDCommand is the hidden command an unprivileged run starts its
// session helpers with, as its own user; main runs it (RunOwnUID) before
// any other command:
//
//	localport __session helper                    one session; fd 3 channel, fd 4 control
//	localport __session files-server <access> <privacy>    one file session, started by that helper
const (
	OwnUIDCommand    = "__session"
	ownUIDHelperMode = "helper"
)

// RunOwnUID runs one mode of OwnUIDCommand, args being the words after it,
// and returns its exit status.
func RunOwnUID(args []string) int {
	logger := log.New(os.Stderr, "", 0)
	logf := func(format string, args ...any) { logger.Printf("localport "+OwnUIDCommand+": "+format, args...) }
	switch {
	case len(args) == 1 && args[0] == ownUIDHelperMode:
		return sessionhelper.RunOwnUID([]string{"localport", OwnUIDCommand}, logf)
	case len(args) > 0 && args[0] == sessionhelper.OwnUIDFilesServerMode:
		return sessionhelper.FilesServerMain(args[1:], logf)
	}
	return 2
}

// serveOwnSessions makes the in-process custody c start sessions as this
// process's user, through an in-process launcher whose helper is this
// binary's OwnUIDCommand. Its devices then admit terminal, ssh and files
// certificates only from their owner.
func (c *deviceCustody) serveOwnSessions(file config.LocalConfigFile) error {
	s, err := ownSessionServer(file)
	if err != nil {
		return err
	}
	c.starts = c.served.ServeStarts(s)
	c.ownerOnly = true
	return nil
}

// ownSessionServer is the in-process launcher of serveOwnSessions. Its
// helper is this process's image (childproc.Self), never the file now at
// its path, which an upgrade may have replaced.
func ownSessionServer(file config.LocalConfigFile) (*launcher.Server, error) {
	exe, err := childproc.Self()
	if err != nil {
		return nil, err
	}
	return &launcher.Server{
		LoadConfig: func() (*config.LocalConfig, error) { return config.LoadLocal(file) },
		HelperPath: exe,
		HelperArgs: []string{"localport", OwnUIDCommand, ownUIDHelperMode},
		Probe:      func() launcher.Probe { return launcher.Probe{} },
		Log:        logEventf,
	}, nil
}
