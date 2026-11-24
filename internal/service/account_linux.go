package service

import (
	"context"
	"errors"
	"os"
	"os/user"
)

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// lookupGroup is groupExists; tests replace it.
var lookupGroup = groupExists

// groupExists reports whether the group name exists.
func groupExists(name string) (bool, error) {
	_, err := user.LookupGroup(name)
	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		return false, nil
	}
	return err == nil, err
}

// accountRemoval is the host tool's delete commands: userdel and groupdel, or
// BusyBox deluser and delgroup, for each account and the status group.
func accountRemoval() []Removal {
	tool, shadow := accountTool(fileExists)
	out := []Removal{{Name: AgentAccount}, {Name: SessionAccount}, {Name: StatusGroup}}
	if tool == "" {
		return out
	}
	out[0].Commands = deleteCommandsFor(tool, shadow, AgentAccount)
	out[1].Commands = deleteCommandsFor(tool, shadow, SessionAccount)
	out[2].Commands = [][]string{deleteGroupCommandFor(tool, shadow, StatusGroup)}
	return out
}

// checkAccountShape is linuxAccountShape (account_shape.go).
func checkAccountShape(_ context.Context, _ runner, sa systemAccount, acct Account) error {
	return linuxAccountShape(sa, acct)
}

// errNoTool is a host with neither useradd nor adduser: OpenWrt, whose
// localport package creates the accounts and the group.
var errNoTool = errors.New("no useradd or adduser on this host; install the localport package, which creates the accounts")

// createAccount creates the group, when missing, and the user sa with the
// host's tool. The identity directory does not choose the ids: useradd
// --system and the packages pick them.
func createAccount(ctx context.Context, run runner, sa systemAccount, _ string) error {
	tool, shadow := accountTool(fileExists)
	if tool == "" {
		return errNoTool
	}
	hasGroup, err := lookupGroup(sa.name)
	if err != nil {
		return err
	}
	group, usr := commandsFor(tool, shadow, hasGroup, nologin(fileExists), sa)
	if group != nil {
		if _, err := run(ctx, group[0], group[1:]...); err != nil {
			// A concurrent install or package postinstall may have created
			// the group since the check; the user is still to be created.
			if exists, lookupErr := lookupGroup(sa.name); lookupErr != nil || !exists {
				return err
			}
		}
	}
	_, err = run(ctx, usr[0], usr[1:]...)
	return err
}

// createGroup creates the system group name with the host's tool.
func createGroup(ctx context.Context, run runner, name string) error {
	tool, shadow := accountTool(fileExists)
	if tool == "" {
		return errNoTool
	}
	cmd := groupCommandFor(tool, shadow, name)
	_, err := run(ctx, cmd[0], cmd[1:]...)
	return err
}
