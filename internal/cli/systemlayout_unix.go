//go:build !windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/pamservice"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

// needsSystemLayout reports whether this process is root acting on the
// system config, which prepareSystemLayout readies.
func needsSystemLayout(file config.LocalConfigFile) bool { return needsAgentChild(file) }

// prepareSystemLayout readies the machine-wide state as root, before the
// agent service runs or root touches the store: the agent account, status
// group and session account, the device directory with run.lock, the identity
// directory (closed to the agent account) and the agent state directory
// (owned by it), then, under the service-definition lock unless
// serviceLockHeld, the PAM services sessions open. An unsafe account is
// refused before any file is written. It is idempotent. Tests that must not
// create host accounts replace it.
var prepareSystemLayout = func(ctx context.Context, file config.LocalConfigFile, serviceLockHeld bool) error {
	deviceDir := filepath.Dir(file.Path)
	stateDir := systemStateDir(deviceDir)
	acct, err := service.EnsureAccount(ctx, stateDir)
	if err != nil {
		return err
	}
	if _, err := service.EnsureStatusGroup(ctx); err != nil {
		return err
	}
	if _, err := service.EnsureSessionAccount(ctx); err != nil {
		return err
	}
	if err := config.EnsureSystemRunLock(file); err != nil {
		return err
	}
	if err := ensureIdentityDir(filepath.Join(deviceDir, "identity")); err != nil {
		return err
	}
	if err := ensureStateDir(stateDir, acct); err != nil {
		return err
	}
	// After EnsureSystemRunLock: the lock lives in the device directory.
	return readySessionPAMLocked(ctx, file, serviceLockHeld)
}

// readySessionPAMLocked runs readySessionPAM under the service-definition
// lock, taking it unless serviceLockHeld, so two setup steps never interleave
// the PAM file's read, compare, write and record.
func readySessionPAMLocked(ctx context.Context, file config.LocalConfigFile, serviceLockHeld bool) error {
	if !serviceLockHeld {
		unlock, err := lockServiceDefinitions(ctx)
		if err != nil {
			return err
		}
		defer unlock()
	}
	return readySessionPAM(file)
}

// ensureStateDir creates the agent state directory owned by acct, mode
// 0700, or accepts an existing one acct owns with that mode. An existing
// empty directory owned by root (a crash between Mkdir and Fchown) is given
// to acct. It refuses any other owner, group or other access, and a link,
// rather than narrowing them: what such a directory holds cannot be trusted.
func ensureStateDir(path string, acct service.Account) error {
	unusable := errcode.New(errcode.AgentStateUnusable)
	created := true
	if err := os.Mkdir(path, 0o700); errors.Is(err, fs.ErrExist) {
		created = false
	} else if err != nil {
		return unusable.With(err, "create "+path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return errcode.New(errcode.UntrustedPath).With(err, path+" is not a directory; move it aside, then run the command again")
	}
	if err != nil {
		return unusable.With(err, "open "+path)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return unusable.With(err, "inspect "+path)
	}
	if int(st.Uid) != acct.UID {
		rootOwned := int(st.Uid) == security.SystemOwner()
		adopt := rootOwned && created
		if rootOwned && !created {
			// Whoever can write the directory could plant an entry in it
			// between the emptiness check and the chown.
			if st.Mode&0o022 != 0 {
				return errcode.New(errcode.UntrustedPath).With(nil, fmt.Sprintf("%s is owned by root with mode %#o, writable by group or others; move it aside, then run the command again", path, st.Mode&0o7777))
			}
			if adopt, err = dirEmpty(fd, path); err != nil {
				return err
			}
		}
		if !adopt {
			return errcode.New(errcode.UntrustedPath).With(nil, fmt.Sprintf("%s is owned by uid %d, not the account %s; move it aside, then run the command again", path, st.Uid, service.AgentAccount))
		}
		if err := unix.Fchown(fd, acct.UID, acct.GID); err != nil {
			return unusable.With(err, "chown "+path)
		}
		if err := unix.Fchmod(fd, 0o700); err != nil {
			return unusable.With(err, "secure "+path)
		}
		return nil
	}
	if st.Mode&0o077 != 0 {
		return errcode.New(errcode.UntrustedPath).With(nil, fmt.Sprintf("%s has mode %#o, not 0700; move it aside, then run the command again", path, st.Mode&0o7777))
	}
	return nil
}

// ensureIdentityDir creates the system identity directory owned by root, mode
// 0700, or narrows an existing root-owned one to 0700. It refuses another
// owner, a link, a non-directory, and a non-empty directory that group or
// others could write, since its contents cannot be trusted.
func ensureIdentityDir(path string) error {
	unusable := errcode.New(errcode.CredentialStoreUnusable)
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return unusable.With(err, "create "+path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return errcode.New(errcode.UntrustedPath).With(err, path+" is not a directory; move it aside, then enrol again")
	}
	if err != nil {
		return unusable.With(err, "open "+path)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return unusable.With(err, "inspect "+path)
	}
	if int(st.Uid) != security.SystemOwner() {
		return errcode.New(errcode.UntrustedPath).With(nil, fmt.Sprintf("%s is owned by uid %d, not root; move it aside, then enrol again", path, st.Uid))
	}
	if st.Mode&0o022 != 0 {
		empty, err := dirEmpty(fd, path)
		if err != nil {
			return err
		}
		if !empty {
			return errcode.New(errcode.UntrustedPath).With(nil, fmt.Sprintf("%s has mode %#o, writable by group or others; move it aside, then enrol again", path, st.Mode&0o7777))
		}
	}
	if st.Mode&0o7777 != 0o700 {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			return unusable.With(err, "secure "+path)
		}
	}
	return nil
}

// dirEmpty reports whether the directory open as fd has no entries. It reads
// through a duplicate close-on-exec descriptor, so fd stays open for the
// caller and a concurrent exec does not inherit the copy.
func dirEmpty(fd int, path string) (bool, error) {
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return false, errcode.New(errcode.CredentialStoreUnusable).With(err, "inspect "+path)
	}
	dir := os.NewFile(uintptr(dup), path)
	defer dir.Close()
	switch _, err := dir.Readdirnames(1); {
	case errors.Is(err, io.EOF):
		return true, nil
	case err != nil:
		return false, errcode.New(errcode.CredentialStoreUnusable).With(err, "inspect "+path)
	}
	return false, nil
}

// removeSetupRecords removes the launcher socket digest and the PAM service
// file's digest from the device directory during `service uninstall --purge`,
// under the service-definition lock and run.lock. The PAM service file stays:
// a package may have adopted it.
func removeSetupRecords(file config.LocalConfigFile) error {
	for _, name := range []string{service.SocketDigestName, pamservice.RecordName} {
		path := filepath.Join(filepath.Dir(file.Path), name)
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errcode.New(errcode.StoreNotPurged).With(err, "remove "+path)
		}
	}
	return nil
}

// removeAgentDirs removes the identity directory, the agent state directory
// (emptied by the purge) and logDir after `service uninstall --purge`. All
// stay while the identity directory holds non-device credentials. The
// accounts and the status group always stay; the notice names the commands
// that remove them.
func removeAgentDirs(file config.LocalConfigFile, logDir string) error {
	deviceDir := filepath.Dir(file.Path)
	idDir := filepath.Join(deviceDir, "identity")
	switch err := os.Remove(idDir); {
	case err == nil, errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, syscall.ENOTEMPTY), errors.Is(err, syscall.EEXIST):
		fmt.Fprintf(os.Stderr, "  kept %s: it holds credentials that are not device credentials\n", idDir)
		return nil
	default:
		return errcode.New(errcode.StoreNotPurged).With(err, "remove "+idDir)
	}
	stateDir := systemStateDir(deviceDir)
	if err := os.Remove(stateDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errcode.New(errcode.StoreNotPurged).With(err, "remove "+stateDir)
	}
	// Its parent, /var/log, is writable by root only; RemoveAll unlinks a
	// link instead of following it.
	if err := os.RemoveAll(logDir); err != nil {
		return errcode.New(errcode.StoreNotPurged).With(err, "remove "+logDir)
	}
	for _, r := range service.AccountRemoval() {
		fmt.Fprintf(os.Stderr, "  %s\n", keptAccountNotice(r))
	}
	return nil
}

// keptAccountNotice tells the administrator that the account or group r
// names stays and how to remove it: r.Commands are service.AccountRemoval's
// commands, nil where the host's package owns it.
func keptAccountNotice(r service.Removal) string {
	if r.Commands == nil {
		return fmt.Sprintf("kept %s: the package that created it owns it", r.Name)
	}
	cmds := make([]string, len(r.Commands))
	for i, c := range r.Commands {
		cmds[i] = "sudo " + strings.Join(c, " ")
	}
	return fmt.Sprintf("kept %s (it may own files elsewhere); to remove it: %s", r.Name, strings.Join(cmds, ", then "))
}
