// Package service installs, restarts and removes the fleet device service and
// its session launcher: systemd units, OpenRC or OpenWrt procd init scripts on
// Linux, launchd daemons on macOS and Windows services. It is the single
// source of their definitions and of the Windows Event Log source. Device
// service definitions run `<binary> run --service` and launcher definitions
// `<binary> __launcher` (on macOS the Localport.app executable), by absolute
// path, never via PATH.
//
// A definition this package writes records ManagedBy: an exact marker line in
// a unit file, plist or init script, or the ManagedBy value of the service's
// Parameters registry key on Windows. A definition under the same name without
// it is someone else's and is never overwritten or removed (ErrForeignUnit).
package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
)

// ManagedBy is the owner every definition this package writes records. It
// is a fixed token, independent of command names and help text.
const ManagedBy = "localport"

// The marker line of each definition format, matched as a whole line.
// systemd ignores keys prefixed X-; the others are comments.
const (
	systemdMarker = "X-Managed-By=" + ManagedBy
	scriptMarker  = "# Managed-By: " + ManagedBy
	plistMarker   = "<!-- Managed-By: " + ManagedBy + " -->"
)

// StopBudget is how long every service manager lets the agent stop after
// SIGTERM, a Windows stop or a Windows preshutdown before it kills it. It
// exceeds tunnel.StopBound, the agent's longest graceful stop.
const StopBudget = 30 * time.Second

// stopBudgetSeconds is StopBudget as the integer the definitions carry.
const stopBudgetSeconds = int(StopBudget / time.Second)

// agentOpenFiles is the agent's soft and hard RLIMIT_NOFILE on the Linux
// managers: every forwarded port, session and recording upload holds
// descriptors, and systemd's system call filter stops Go raising its own.
const agentOpenFiles = 65536

// Manager controls the device service of one platform.
type Manager interface {
	// Name is the service's name in its service manager.
	Name() string
	// StopCommand is the service manager's own command that stops the
	// service until it is started again, for a remedy an administrator runs
	// (with sudo on Linux and macOS, elevated on Windows).
	StopCommand() string
	// RestartCommand is the service manager's own command that restarts the
	// running service, for a remedy an administrator runs (with sudo on
	// Linux and macOS, elevated on Windows).
	RestartCommand() string
	// Check refuses with ErrForeignUnit a definition under the service's name
	// (on macOS also a PAM service file the install writes) without the
	// ManagedBy marker, and what keeps the service from running exe. It changes
	// nothing. It returns what install accepts and lists: the systemd drop-ins
	// and `systemctl edit --full` copies that extend or replace the definition.
	Check(exe string) (dropIns []string, err error)
	// Installed reports whether the device service is set up: a definition
	// recording ManagedBy exists, or, for units a package ships (systemd), any
	// of them is enabled or runs.
	Installed() (bool, error)
	// StatusPathOwned reports whether the service manager serves the status
	// socket path: the launcher's definition is ours (systemd: as Installed,
	// without refusing the package's own binaries). A foreground run's
	// per-run launcher binds the path only when it is not; uninstall removes
	// the manager's leftover sockets only when it is. Windows reports the
	// launcher service, which only the purge gate reads.
	StatusPathOwned() (bool, error)
	// MainPID is the process ID of the service's main process while the
	// manager reports it running, and 0 otherwise: stopped, not installed,
	// or in a transient state (starting, stopping, waiting to restart).
	MainPID(ctx context.Context) (int, error)
	// Install writes the definition running exe, enables the service and
	// starts it, or restarts it when it already runs.
	Install(ctx context.Context, exe string) error
	// Running lists the service manager's names of the running or restarting
	// agent and launcher jobs.
	Running(ctx context.Context) ([]string, error)
	// Upgrade writes the definitions for exe and restarts the jobs in running,
	// which the caller read from Running before it changed anything. The agent
	// stops before the launcher restarts and starts after it, so no session
	// start spans two releases. Enablement and other jobs stay as they were.
	// A stopped agent is started again even when a later step fails; the error
	// joins every failure. After a failure the new definitions may be in place
	// and the launcher stopped.
	Upgrade(ctx context.Context, exe string, running []string) error
	// Restart restarts the installed service.
	Restart(ctx context.Context) error
	// Reload makes the running service re-read its config: SIGHUP on Linux
	// and macOS, SERVICE_CONTROL_PARAMCHANGE on Windows.
	Reload(ctx context.Context) error
	// Uninstall stops the service and removes its definition (units a
	// package ships stay for the package manager). It returns
	// ErrNotInstalled when there is none.
	Uninstall(ctx context.Context) error
}

var (
	// ErrForeignUnit refuses a definition under the device service's name
	// that this package did not write.
	ErrForeignUnit = errcode.New(errcode.ForeignUnit)
	// ErrMaskedUnit is the cause of an ErrForeignUnit whose only foreign
	// units are masked (systemd loads them from /dev/null). Upgrade leaves a
	// masked unit stopped, so `service upgrade` accepts it; install refuses it.
	ErrMaskedUnit = errors.New("the unit is masked")
	// ErrStaleOverride is the cause of an ErrForeignUnit for an
	// administrator's `systemctl edit --full` copy of a systemd unit that runs
	// another binary than the one installed: systemd would keep running it, so
	// install and upgrade refuse it.
	ErrStaleOverride = errors.New("an edit --full copy of the unit runs another binary")
	// ErrNotInstalled means no device service is installed.
	ErrNotInstalled = errcode.New(errcode.NotInstalled)
	// ErrUnsupported means the agent supports no service manager on this platform.
	ErrUnsupported = errcode.New(errcode.Unsupported)
	// ErrMarkedForDelete means the Windows device service is deleted but
	// stays registered until every handle to it closes.
	ErrMarkedForDelete = errcode.New(errcode.MarkedForDelete)
	// ErrUnsafeExecutable refuses an executable path the definition cannot
	// carry verbatim. It is security.ErrUnsafeExecutable, the error for a
	// binary someone other than root could replace.
	ErrUnsafeExecutable = security.ErrUnsafeExecutable

	// errManager is a service manager command, query or call that failed.
	errManager = errcode.New(errcode.ServiceManagerFailed)
	// errDefinition is a definition file that could not be read, written or deleted.
	errDefinition = errcode.New(errcode.ServiceDefinitionFailed)
	// errInstallBusy is a session app install lock held by another run.
	errInstallBusy = errcode.New(errcode.ServiceInstallBusy)
)

// ExitError ends the process with Code: the process exit status, or the
// Windows service-specific exit code under the service control manager.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

// CommandError is a failed command: a service manager command or an account
// tool (useradd, adduser, dscl).
type CommandError struct {
	Command string
	// ExitCode is the command's exit status, or -1 when it did not exit
	// (not found, timed out).
	ExitCode int
	Output   string
	Err      error
}

func (e *CommandError) Error() string {
	if e.Output == "" {
		return fmt.Sprintf("%s: %v", e.Command, e.Err)
	}
	return fmt.Sprintf("%s: %v: %s", e.Command, e.Err, e.Output)
}

func (e *CommandError) Unwrap() error { return e.Err }

// commandTimeout bounds each command, so a hung systemctl, launchctl or
// useradd never stalls up, set or uninstall. A variable for tests.
var commandTimeout = 60 * time.Second

// runner runs one service manager or account tool command, given by absolute
// path, and returns its standard output; tests replace it.
type runner func(ctx context.Context, name string, args ...string) (string, error)

func execRun(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	return runCommand(ctx, name, args...)
}

// runCommand is execRun without commandTimeout: ctx alone bounds the command.
func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), nil
	}
	code := -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && ctx.Err() == nil {
		code = exitErr.ExitCode()
	}
	output := strings.TrimSpace(stderr.String())
	if output == "" {
		output = strings.TrimSpace(stdout.String())
	}
	return "", &CommandError{
		Command:  strings.Join(append([]string{name}, args...), " "),
		ExitCode: code,
		Output:   output,
		Err:      err,
	}
}

// managerRun is execRun for the service managers: a failed command is AG135
// with the command as detail. The account tools use execRun, under AG138.
func managerRun(ctx context.Context, name string, args ...string) (string, error) {
	return asManagerError(execRun(ctx, name, args...))
}

// asManagerError makes a failed command AG135 with the command as detail.
func asManagerError(out string, err error) (string, error) {
	if cmdErr, ok := errors.AsType[*CommandError](err); ok {
		return out, errManager.With(err, cmdErr.Command)
	}
	return out, err
}

// Executable is the real path of the running binary, every symlink resolved,
// which the service definition runs and security.CheckServiceBinary checks:
// the check judges the file that executes, not a package manager's link.
func Executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", errcode.New(errcode.ExecutableUnknown).With(err, "")
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", errcode.New(errcode.ExecutableUnknown).With(err, exe)
	}
	return filepath.Abs(real)
}

// AgentAccount is the system account the device service runs as here. Each
// service definition names its own platform's account (agentaccount.Linux or
// agentaccount.MacOS), so it renders the same on every build.
const AgentAccount = launcher.AgentAccount

// AgentLogDir is the agent's own log directory under launchd and OpenRC,
// owned by AgentAccount.
const AgentLogDir = "/var/log/localport"

// anyOwned reports whether any of paths is a definition recording marker.
func anyOwned(marker string, paths ...string) (bool, error) {
	for _, p := range paths {
		exists, err := owned(p, marker)
		if err != nil || exists {
			return exists, err
		}
	}
	return false, nil
}

// owned reports whether path exists, refusing one without the line marker.
func owned(path, marker string) (bool, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errDefinition.With(err, "read "+path)
	}
	if !hasLine(content, marker) {
		return true, ErrForeignUnit.With(nil, fmt.Sprintf("%s; move it aside or remove it, then run the command again", path))
	}
	return true, nil
}

// hasLine reports whether content holds line as a whole LF or CRLF terminated line.
func hasLine(content []byte, line string) bool {
	for l := range bytes.Lines(content) {
		if string(bytes.TrimRight(l, "\r\n")) == line {
			return true
		}
	}
	return false
}

// checkOwned refuses, before anything is written, when any of paths exists
// without the line marker, so an install never leaves a partial set.
func checkOwned(marker string, paths ...string) error {
	for _, p := range paths {
		if _, err := owned(p, marker); err != nil {
			return err
		}
	}
	return nil
}

// writeOwned replaces path with content, mode 0644, after owned accepts it.
func writeOwned(path, marker string, content []byte) error {
	return writeOwnedMode(path, marker, content, 0o644)
}

// writeOwnedMode replaces path with content and mode after owned accepts it.
// The write goes through a temporary file in the same directory and a rename,
// so the service manager never reads a partial definition.
func writeOwnedMode(path, marker string, content []byte, mode os.FileMode) error {
	if _, err := owned(path, marker); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".localport-device-*")
	if err != nil {
		return errDefinition.With(err, "write "+path)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return errDefinition.With(err, "write "+path)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return errDefinition.With(err, "write "+path)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return errDefinition.With(err, "write "+path)
	}
	if err := tmp.Close(); err != nil {
		return errDefinition.With(err, "write "+path)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return errDefinition.With(err, "write "+path)
	}
	return nil
}

// removeEach calls remove for each name in order and stops at its first
// error. It returns ErrNotInstalled only when remove found none of them, so
// removing what a partial install or removal left counts as an uninstall.
func removeEach(names []string, remove func(name string) (found bool, err error)) error {
	foundAny := false
	for _, name := range names {
		found, err := remove(name)
		if err != nil {
			return err
		}
		foundAny = foundAny || found
	}
	if !foundAny {
		return ErrNotInstalled
	}
	return nil
}

// removeOwned deletes path after owned accepts it; ErrNotInstalled when it
// does not exist.
func removeOwned(path, marker string) error {
	exists, err := owned(path, marker)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotInstalled
	}
	if err := os.Remove(path); err != nil {
		return errDefinition.With(err, "remove "+path)
	}
	return nil
}

// scriptProgram is the first word after prefix in the init script at path,
// without quotes; "" when the script is missing or not ours.
func scriptProgram(path, prefix string) (string, error) {
	ours, err := owned(path, scriptMarker)
	if err != nil || !ours {
		return "", err
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", errDefinition.With(err, "read "+path)
	}
	for line := range strings.Lines(string(content)) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok {
			if fields := strings.Fields(rest); len(fields) > 0 {
				return strings.Trim(fields[0], `"`), nil
			}
		}
	}
	return "", nil
}

// packageInstalled reports whether the package's binary is there and only root
// can change it; tests replace it.
var packageInstalled = func() bool { return security.CheckServiceBinary(PackageExecutable) == nil }

// uninstallCommand returns the command to remove the binary install at program.
// When program was deleted, a downloaded localport can.
func uninstallCommand(program string) string {
	if _, err := os.Lstat(program); errors.Is(err, fs.ErrNotExist) {
		return "sudo ./localport service uninstall from a downloaded localport (" + program + " is missing)"
	}
	return "sudo " + program + " service uninstall"
}

// checkPackageOwns returns ErrOtherInstall when a package is installed but the
// init scripts run program, a binary install's. Both installs use the same
// script names, so the first to write them keeps the service.
func checkPackageOwns(program string) error {
	if program == "" || program == PackageExecutable || !packageInstalled() {
		return nil
	}
	return errcode.WithRemedy(ErrOtherInstall.With(nil, fmt.Sprintf("the localport package is installed, and the device service runs %s", program)),
		fmt.Sprintf("to use the package, run %s, then sudo %s service install; to keep that binary, remove the localport package", uninstallCommand(program), PackageExecutable))
}

// checkPackageRuns returns ErrOtherInstall when a package is installed and the
// init scripts are to run an exe not the package's.
func checkPackageRuns(exe string) error {
	if exe == PackageExecutable || !packageInstalled() {
		return nil
	}
	return errcode.WithRemedy(ErrOtherInstall.With(nil, fmt.Sprintf("the localport package is installed, so the device service runs %s, not %s", PackageExecutable, exe)),
		"use "+PackageExecutable+", or remove the localport package before installing the service from another binary")
}

// leftToBinary is Uninstall's error when it leaves the service at path to the
// binary install that owns it.
func leftToBinary(path, binary string) error {
	return ErrNotInstalled.With(ErrOtherInstall, fmt.Sprintf("the device service at %s runs %s and was left as it is; to remove it, run %s", path, binary, uninstallCommand(binary)))
}
