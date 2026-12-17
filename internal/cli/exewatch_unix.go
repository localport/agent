//go:build !windows

package cli

import (
	"path/filepath"

	"github.com/localport/agent/internal/launcher"
)

// watchOwnExecutable restarts an unprivileged run (runStop.upgrade) once an
// upgrade replaces its executable. The returned stop ends the watch and waits
// for it. A watch that cannot start is logged and the run goes on without it.
func watchOwnExecutable(run *runStop) (stop func()) {
	if run.exeErr != nil {
		logEventf("upgrade watch: not started: %v", run.exeErr)
		return func() {}
	}
	stop, err := watchExecutable(run.exe, run.upgrade)
	if err != nil {
		logEventf("upgrade watch: not started: %v", err)
		return func() {}
	}
	return stop
}

// replacedCheck returns a check that path holds a different file than at the
// start. A missing path is no trigger: a package manager's rename leaves the
// new file there.
func replacedCheck(path string) (func() bool, error) {
	start, err := launcher.StatFileID(path)
	if err != nil {
		return nil, err
	}
	return func() bool {
		now, err := launcher.StatFileID(path)
		return err == nil && now != start
	}, nil
}

// checkExecutable is executableReady; tests replace it to act during a check.
var checkExecutable = executableReady

// readyGate returns a check that the replacement at path is ready to run. Only
// the first failure is logged, so a slow copy does not flood the log.
func readyGate(path string) func() bool {
	logged := false
	return func() bool {
		err := checkExecutable(path)
		if err != nil && !logged {
			logged = true
			logEventf("upgrade watch: the new file is not ready yet; the run keeps serving: %v", err)
		}
		return err == nil
	}
}

// watchedDir is the directory and entry name the watch observes for path.
func watchedDir(path string) (dir, name string) {
	return filepath.Dir(path), filepath.Base(path)
}
