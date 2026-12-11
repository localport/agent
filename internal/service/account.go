package service

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"strings"

	"github.com/localport/agent/internal/agentaccount"
	"github.com/localport/agent/internal/errcode"
)

// errAccount is a failure to create, look up or inspect a system account.
var errAccount = errcode.New(errcode.AccountNotChanged)

// Account is a system account's ids.
type Account struct {
	UID, GID int
}

// SessionAccount is the account sessions of a session_account device run as
// here: it owns nothing and belongs only to its own group.
const SessionAccount = agentaccount.Session

// StatusGroup is the group whose members may read the device status here.
const StatusGroup = agentaccount.Status

// systemAccount is a user localport creates with a same-named primary group.
// Both accounts have one shape (locked password, nologin shell, no home), and
// the session account belongs to no other group.
type systemAccount struct {
	name        string
	description string
	// ownGroupOnly refuses membership in any group but the primary one.
	ownGroupOnly bool
}

// accountHome is the Linux accounts' home, which does not exist.
// packaging/nfpm/sysusers.conf and postinstall.sh create the same accounts.
const accountHome = "/nonexistent"

var (
	agentAccount   = systemAccount{name: AgentAccount, description: "Localport agent"}
	sessionAccount = systemAccount{name: SessionAccount, description: "Localport sessions", ownGroupOnly: true}
)

// EnsureAccount creates the system group and user AgentAccount when missing
// (no login shell, no home), checks the account's shape and returns its ids.
// stateDir, the agent state directory, is the only directory the account owns:
// on macOS a recreated account takes its owner's ids when they are free
// (createAccount). An account that can log in or reaches other users' files is
// refused with SystemAccountUnsafe on Linux and macOS. Like the packages'
// postinstall, which creates the same account, it is idempotent.
func EnsureAccount(ctx context.Context, stateDir string) (Account, error) {
	return ensureAccount(ctx, execRun, hostAccounts{}, agentAccount, stateDir)
}

// EnsureSessionAccount creates the system group and user SessionAccount when
// missing, in the agent account's shape, checks its shape (and that it
// belongs to no other group) and returns its ids. Refusals are
// SystemAccountUnsafe naming the account. StatusGroup must exist first:
// macOS dsmemberutil fails on a group that does not exist.
func EnsureSessionAccount(ctx context.Context) (Account, error) {
	return ensureAccount(ctx, execRun, hostAccounts{}, sessionAccount, "")
}

// EnsureStatusGroup creates the system group StatusGroup when missing, with
// no members, and returns its gid. Operators add status readers to it.
func EnsureStatusGroup(ctx context.Context) (int, error) {
	return ensureGroup(ctx, execRun, hostGroups{}, StatusGroup)
}

// ErrPasswordUnchecked is CheckAccount on Linux for a caller that cannot read
// /etc/shadow: every other rule passed, and only root can check the password.
var ErrPasswordUnchecked = errors.New("the account's password can be checked only as root")

// LookupAccount returns the agent account's ids, or an error naming it when
// it does not exist.
func LookupAccount() (Account, error) { return lookupAccount(hostAccounts{}, AgentAccount) }

// LookupSessionAccount returns the session account's ids, or AccountMissing
// when it does not exist.
func LookupSessionAccount() (Account, error) { return lookupAccount(hostAccounts{}, SessionAccount) }

// CheckAccount looks up the agent account and checks its shape as
// EnsureAccount does, changing nothing: AccountMissing when it does not
// exist, SystemAccountUnsafe (Linux and macOS) when it can log in or reaches
// other users' files, and on Linux ErrPasswordUnchecked when only the
// password could not be checked because the caller cannot read /etc/shadow.
func CheckAccount(ctx context.Context) (Account, error) {
	acct, err := lookupAccount(hostAccounts{}, AgentAccount)
	if err != nil {
		return Account{}, err
	}
	if err := checkShape(ctx, execRun, agentAccount, acct); errors.Is(err, ErrPasswordUnchecked) {
		return acct, err
	} else if err != nil {
		return Account{}, err
	}
	return acct, nil
}

// CheckSessionAccount looks up the session account and checks its shape as
// EnsureSessionAccount does, changing nothing: AccountMissing when it does
// not exist, SystemAccountUnsafe naming the account when it can log in,
// reaches other users' files or belongs to any group but its own. The
// launcher calls it as root before each session-account session, so a
// password it cannot check is an error.
func CheckSessionAccount(ctx context.Context) (Account, error) {
	return checkSessionAccount(ctx, execRun, hostAccounts{})
}

func checkSessionAccount(ctx context.Context, run runner, db accounts) (Account, error) {
	acct, err := lookupAccount(db, SessionAccount)
	if err != nil {
		return Account{}, err
	}
	if err := checkShape(ctx, run, sessionAccount, acct); errors.Is(err, ErrPasswordUnchecked) {
		return Account{}, errAccount.With(err, "read /etc/shadow")
	} else if err != nil {
		return Account{}, err
	}
	return acct, nil
}

// accounts reads the local account database; tests replace it.
type accounts interface {
	lookup(name string) (uid, gid int, found bool, err error)
}

// hostAccounts reads the account database through os/user: /etc/passwd on
// Linux without cgo (system accounts are local on every host the agent runs
// on), Directory Services through libSystem on macOS.
type hostAccounts struct{}

func (hostAccounts) lookup(name string) (int, int, bool, error) {
	u, err := user.Lookup(name)
	if _, ok := errors.AsType[user.UnknownUserError](err); ok {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 31)
	if err != nil {
		return 0, 0, false, fmt.Errorf("account %s: uid %q: %w", name, u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 31)
	if err != nil {
		return 0, 0, false, fmt.Errorf("account %s: gid %q: %w", name, u.Gid, err)
	}
	return int(uid), int(gid), true, nil
}

// groups reads the local group database; tests replace it.
type groups interface {
	lookupGroup(name string) (gid int, found bool, err error)
}

// hostGroups reads the group database through os/user.
type hostGroups struct{}

func (hostGroups) lookupGroup(name string) (int, bool, error) {
	g, err := user.LookupGroup(name)
	if _, ok := errors.AsType[user.UnknownGroupError](err); ok {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 31)
	if err != nil {
		return 0, false, fmt.Errorf("group %s: gid %q: %w", name, g.Gid, err)
	}
	return int(gid), true, nil
}

func lookupAccount(db accounts, name string) (Account, error) {
	uid, gid, found, err := db.lookup(name)
	if err != nil {
		return Account{}, errAccount.With(err, "look up "+name)
	}
	if !found {
		return Account{}, errcode.New(errcode.AccountMissing).With(nil, name)
	}
	return Account{UID: uid, GID: gid}, nil
}

// checkShape is checkAccountShape; tests of the create path replace it.
var checkShape = checkAccountShape

func ensureAccount(ctx context.Context, run runner, db accounts, sa systemAccount, stateDir string) (Account, error) {
	acct, err := findOrCreateAccount(ctx, run, db, sa, stateDir)
	if err != nil {
		return Account{}, err
	}
	if err := checkShape(ctx, run, sa, acct); errors.Is(err, ErrPasswordUnchecked) {
		// Root reads /etc/shadow; a denial here is a policy refusing root.
		return Account{}, errAccount.With(err, "read /etc/shadow")
	} else if err != nil {
		return Account{}, err
	}
	return acct, nil
}

func findOrCreateAccount(ctx context.Context, run runner, db accounts, sa systemAccount, stateDir string) (Account, error) {
	if _, _, found, err := db.lookup(sa.name); err != nil {
		return Account{}, errAccount.With(err, "look up "+sa.name)
	} else if !found {
		if err := createAccount(ctx, run, sa, stateDir); err != nil {
			// A concurrent install or package postinstall may have created
			// it between the lookup and the create.
			if acct, lookupErr := lookupAccount(db, sa.name); lookupErr == nil {
				return acct, nil
			}
			return Account{}, errAccount.With(err, "create "+sa.name)
		}
	}
	return lookupAccount(db, sa.name)
}

func ensureGroup(ctx context.Context, run runner, db groups, name string) (int, error) {
	if gid, found, err := db.lookupGroup(name); err != nil {
		return 0, errAccount.With(err, "look up the group "+name)
	} else if found {
		return gid, nil
	}
	if err := createGroup(ctx, run, name); err != nil {
		// A concurrent install or package postinstall may have created it.
		if gid, found, lookupErr := db.lookupGroup(name); lookupErr == nil && found {
			return gid, nil
		}
		return 0, errAccount.With(err, "create the group "+name)
	}
	gid, found, err := db.lookupGroup(name)
	switch {
	case err != nil:
		return 0, errAccount.With(err, "look up the group "+name)
	case !found:
		return 0, errAccount.With(nil, "the group "+name+" is missing after its creation")
	}
	return gid, nil
}

// Removal is the commands that delete one account or group localport
// created, for an administrator who wants it gone; Commands is nil where the
// host has no tool for it (OpenWrt's default BusyBox; its package owns it).
type Removal struct {
	Name     string
	Commands [][]string
}

// AccountRemoval returns the removal of the agent account, the session
// account (each user, then its group) and the status group. localport never
// deletes them, as distributions and systemd-sysusers do not: a file one owns
// outside localport's directories would pass to a later account that reuses
// the uid or gid.
func AccountRemoval() []Removal { return accountRemoval() }

// deleteCommandsFor are the commands that delete the user name and its
// group, the counterparts of commandsFor.
func deleteCommandsFor(tool string, shadow bool, name string) [][]string {
	if shadow {
		dir := strings.TrimSuffix(tool, "useradd")
		return [][]string{{dir + "userdel", name}, {dir + "groupdel", name}}
	}
	dir := strings.TrimSuffix(tool, "adduser")
	return [][]string{{dir + "deluser", name}, {dir + "delgroup", name}}
}

// deleteGroupCommandFor is the command that deletes the group name.
func deleteGroupCommandFor(tool string, shadow bool, name string) []string {
	if shadow {
		return []string{strings.TrimSuffix(tool, "useradd") + "groupdel", name}
	}
	return []string{strings.TrimSuffix(tool, "adduser") + "delgroup", name}
}

// accountTool picks the first tool present: shadow's useradd, or BusyBox
// adduser (Alpine without shadow). OpenWrt's default BusyBox has neither.
func accountTool(exists func(string) bool) (string, bool) {
	for _, p := range []string{"/usr/sbin/useradd", "/sbin/useradd"} {
		if exists(p) {
			return p, true
		}
	}
	for _, p := range []string{"/usr/sbin/adduser", "/sbin/adduser", "/bin/adduser"} {
		if exists(p) {
			return p, false
		}
	}
	return "", false
}

// nologin is the accounts' shell: the first of the hosts' nologin paths.
func nologin(exists func(string) bool) string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if exists(p) {
			return p
		}
	}
	return "/bin/false"
}

// commandsFor are the commands that create the group sa.name (nil when it
// exists) and the user sa.name with tool.
func commandsFor(tool string, shadow, groupExists bool, shell string, sa systemAccount) (group, usr []string) {
	if shadow {
		if !groupExists {
			group = groupCommandFor(tool, shadow, sa.name)
		}
		return group, []string{tool, "--system", "--gid", sa.name, "--no-create-home", "--home-dir", accountHome,
			"--shell", shell, "--comment", sa.description, sa.name}
	}
	if !groupExists {
		group = groupCommandFor(tool, shadow, sa.name)
	}
	return group, []string{tool, "-S", "-D", "-H", "-h", accountHome, "-s", shell, "-G", sa.name, "-g", sa.description, sa.name}
}

// groupCommandFor is the command that creates the system group name.
func groupCommandFor(tool string, shadow bool, name string) []string {
	if shadow {
		return []string{strings.TrimSuffix(tool, "useradd") + "groupadd", "--system", name}
	}
	return []string{strings.TrimSuffix(tool, "adduser") + "addgroup", "-S", name}
}
