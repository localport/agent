package cli

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/service"
)

// elevatedChild is *elevate.Child; tests replace it.
type elevatedChild interface {
	HasChannel() bool
	ExpectsToken() bool
	Login() (string, bool)
	Token() (string, error)
}

// elevation is set in a process an unprivileged localport elevated.
var elevation elevatedChild

func isElevatedChild() bool { return elevation != nil }

// tokenOverChannel reports whether the parent sends the join token of `up`.
func tokenOverChannel() bool { return elevation != nil && elevation.ExpectsToken() }

// runElevated is elevate.Run; tests replace it.
var runElevated = elevate.Run

// elevatedCommands are the commands an unprivileged localport elevates.
var elevatedCommands = []string{"up", "down", "service", installCommand}

// JoinElevation connects an elevated child to its parent and returns the
// command to run. Call end after the command's error is reported: on Windows
// the report goes through the parent.
func JoinElevation(args []string) (command []string, end func(), err error) {
	child, command, err := elevate.Join(args)
	if err != nil {
		return nil, nil, err
	}
	if err := checkElevatedCommand(command); err != nil {
		_ = child.Close()
		return nil, nil, err
	}
	elevation = child
	return command, func() { _ = child.Close() }, nil
}

func checkElevatedCommand(command []string) error {
	name := command
	for len(name) > 0 && strings.TrimLeft(name[0], "-") == "verbose" {
		name = name[1:]
	}
	if len(name) == 0 || !slices.Contains(elevatedCommands, name[0]) {
		return errcode.New(errcode.ElevationChannel).With(nil, fmt.Sprintf("%q is not a command localport elevates", strings.Join(command, " ")))
	}
	return nil
}

// elevateCommand says why it needs root or an Administrator and runs command as
// one. A join token goes in token, never in command. When it cannot ask for the
// privilege it exits 77 with remedy.
func elevateCommand(command []string, token, why, remedy string) error {
	fmt.Fprintf(os.Stderr, "  %s needs %s; asking for it\n", why, adminName())
	if verbose {
		command = append([]string{"--verbose"}, command...)
	}
	req := elevate.Request{Command: command, Token: token}
	if token != "" && runtime.GOOS == "windows" {
		req.Login, _ = processLogin()
	}
	err := runElevated(req)
	if errors.Is(err, errcode.New(errcode.ElevationUnavailable)) {
		return &service.ExitError{Code: elevate.StatusUnavailable, Err: errcode.WithRemedy(err, remedy)}
	}
	return err
}

func adminName() string {
	if runtime.GOOS == "windows" {
		return "an Administrator"
	}
	return "root"
}

// applyElevation sets who to the account of the unprivileged localport, never
// to root, $SUDO_USER or the Administrator approving the prompt.
func (who *invoker) applyElevation() {
	if elevation == nil || !elevation.HasChannel() {
		return
	}
	login, ok := elevation.Login()
	who.current, who.sudoUser, who.lookupLogin, who.noDefault = login, "", nil, ""
	if !ok {
		who.noDefault = "the account that started localport gets no default login; name the accounts terminal and files sessions may use with --logins"
	}
}
