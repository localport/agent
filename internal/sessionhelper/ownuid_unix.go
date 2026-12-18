//go:build linux || darwin

package sessionhelper

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/childproc"
	"github.com/localport/agent/internal/launcher"
)

// RunOwnUID serves one session as the user running this process: the own-uid
// helper of an unprivileged agent, started by its in-process launcher
// (launcher.InProcess.ServeStarts) with the session channel on fd 3 and the
// control socket on fd 4. It refuses a login other than the running user and
// every kind but terminal, exec and sftp, and opens no PAM session, login
// record or audit session. self is the argv prefix that runs this binary's
// file server. It returns the helper's exit status: 0 after a session ran, 1
// when it did not start.
func RunOwnUID(self []string, log func(string, ...any)) int {
	unix.CloseOnExec(channelFD)
	unix.CloseOnExec(controlFD)
	control, err := pollableFile(controlFD, "launcher-control")
	if err != nil {
		log("sessionhelper: control descriptor: %v", err)
		return 1
	}
	req, err := launcher.ReadHelperRequest(control)
	if err != nil {
		log("sessionhelper: read the request: %v", err)
		return 1
	}
	channel, err := pollableFile(channelFD, "session-channel")
	if err != nil {
		log("sessionhelper: channel descriptor: %v", err)
		return 1
	}
	refuse := func(code string, err error) int {
		log("sessionhelper: %s for %q: %v", code, req.Login, err)
		_ = launcher.WriteHelperReply(control, launcher.HelperReply{Refused: code})
		return 1
	}
	if req.Kind != launcher.KindTerminal && req.Kind != launcher.KindExec && req.Kind != launcher.KindSFTP {
		return refuse(launcher.CodeUnsupportedKind, errors.New(req.Kind))
	}
	a, err := currentAccount()
	if err != nil {
		return refuse(launcher.CodeAccountUnavailable, err)
	}
	if err := ownLogin(req, a); err != nil {
		return refuse(launcher.CodeAccountRefused, err)
	}
	if a.UID == 0 && !req.AllowRootLogin {
		return refuse(launcher.CodeRootLoginNotAllowed, fmt.Errorf("%s has uid 0 and the device does not set allow_root_login", a.Name))
	}
	shell := a.Shell
	if shell == "" {
		shell = "/bin/sh"
	}
	if err := shellUsable(shell); err != nil {
		return refuse(launcher.CodeAccountRefused, err)
	}
	reply := launcher.HelperReply{Started: true}
	plan := spawnPlan{
		path: shell,
		args: shellArgs(shell, req),
		env:  sessionEnv(a, shell, req.Term, loginDefsPath(a.UID), req.ClientAddr, nil, req.Env),
		dir:  workDir(a.Home),
	}
	if req.Kind == launcher.KindSFTP {
		if plan.path, err = childproc.Self(); err != nil {
			return refuse(launcher.CodeSpawnFailed, err)
		}
		access := FilesAccess{Download: req.FilesDownload, Upload: req.FilesUpload}
		args, env, v, err := filesSession(access, req.Root, a.Home, req.FullDiskAccess)
		if err != nil {
			if errors.Is(err, errProtectedRoot) {
				return refuse(launcher.CodeFullDiskAccessRequired, err)
			}
			return refuse(launcher.CodeSpawnFailed, err)
		}
		// Replaces argv[0] and FilesServerMode.
		plan.args = append(append(slices.Clone(self), OwnUIDFilesServerMode), args[2:]...)
		plan.env = withEnv(plan.env, env...)
		plan.events = true
		reply.Confined, reply.Home, reply.WholeDisk = v.Confined, v.Home, v.WholeDisk
	}
	var master, slave *os.File
	if req.Kind == launcher.KindTerminal || (req.Kind == launcher.KindExec && req.Cols > 0) {
		if master, slave, err = openPTY(uint16(req.Cols), uint16(req.Rows)); err != nil {
			return refuse(launcher.CodeSpawnFailed, err)
		}
	}
	return relaySession(channel, control, req, plan, master, slave, reply, nil, func() {}, refuse, log)
}

// ownLogin refuses a request for any login but a, the running user, and a
// session account request.
func ownLogin(req launcher.HelperRequest, a account) error {
	switch {
	case req.SessionAccount:
		return errors.New("an unprivileged agent has no session account")
	case req.Login != a.Name:
		return fmt.Errorf("login %q is not %q, the user running the agent", req.Login, a.Name)
	}
	return nil
}
