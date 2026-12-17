package security

import (
	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/errcode"
)

// System files are the root-owned device config directory and the files in it
// that the agent account, sole member of AgentGroup, reads through the group:
// the directory 0750, agent.yaml 0640 and run.lock 0660, all root:AgentGroup
// (the device service runs as the agent account and takes the run lock), and
// the root-only config lock (agent.yaml.lock.d 0700 with a 0600 marker).
// StatusGroup reaches none of them. Every check runs on a descriptor opened
// without following a symlink. Windows guards the same set with DACLs
// (systemfile_windows.go) and ignores the gid arguments.

// AgentGroup is the group of the agent account, the only group besides root
// that reaches the system files.
const AgentGroup = agentaccount.Name

// StatusGroup is the status-reader group: its members may read the device
// status from the launcher's status socket and reach nothing else.
const StatusGroup = agentaccount.Status

// ErrGroupMissing means a localport system group does not exist on this
// host: `localport service install` creates it.
var ErrGroupMissing = errcode.New(errcode.SystemGroupMissing)

// systemOwner is the uid every system file and directory must be owned by.
var systemOwner = 0

// OverrideSystemOwner makes uid the required owner of system files until the
// returned restore runs. Only tests call it, so an unprivileged test can
// create and check system files with its own uid.
func OverrideSystemOwner(uid int) (restore func()) {
	prev := systemOwner
	systemOwner = uid
	return func() { systemOwner = prev }
}

// SystemOwner is the uid that owns the system files: root outside tests.
func SystemOwner() int { return systemOwner }
