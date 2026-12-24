package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/localport/agent/internal/cli"
	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/sessionmain"
)

// Populated via -ldflags at build time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	// First, since every mode holds secrets a core dump or a same-user
	// debugger would expose: credentials, device keys, PAM state.
	security.HardenProcess()

	if len(args) > 0 && strings.HasPrefix(args[0], hiddenPrefix) {
		return runHidden(os.Stderr, args[0], args[1:])
	}
	app := cli.New(version, commit, date)
	if err := app.Run(args); err != nil {
		return report(os.Stderr, app, err)
	}
	return 0
}

// hiddenPrefix starts the modes that only localport itself, service managers
// and the package and install scripts run. Help and completion omit them.
const hiddenPrefix = "__"

// runHidden runs mode and returns its exit status, 2 when it is unknown.
func runHidden(w io.Writer, mode string, args []string) int {
	switch {
	case sessionmain.IsMode(mode):
		return sessionmain.Run(version, mode, args)
	case mode == cli.OwnUIDCommand:
		return cli.RunOwnUID(args)
	case mode == elevate.Command:
		return runElevated(args)
	case cli.IsHiddenCommand(mode):
		app := cli.New(version, commit, date)
		if err := app.Run(append([]string{mode}, args...)); err != nil {
			return report(w, app, err)
		}
		return 0
	}
	fmt.Fprintf(w, "localport: unknown mode %q\n", mode)
	return 2
}

// runElevated runs the command an unprivileged localport elevated.
func runElevated(args []string) int {
	command, end, err := cli.JoinElevation(args)
	// After the join, which on Windows replaces the os.Stderr New keeps.
	app := cli.New(version, commit, date)
	if err != nil {
		return report(os.Stderr, app, err)
	}
	defer end()
	if err := app.Run(command); err != nil {
		return report(os.Stderr, app, err)
	}
	return 0
}

// report prints err as the user sees it (cli.App.ErrorText), its codes
// included, and returns the exit status: a positive ExitError Code, else 1.
// -h has printed the usage already and exits 0. An elevated child has printed
// its own error, and only its status passes through.
func report(w io.Writer, app *cli.App, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if status, ok := errors.AsType[*elevate.ExitStatus](err); ok {
		if status.Err != nil {
			fmt.Fprintln(w, "error:", app.ErrorText(status.Err))
		}
		return status.Code
	}
	fmt.Fprintln(w, "error:", app.ErrorText(err))
	var exitErr *service.ExitError
	if errors.As(err, &exitErr) && exitErr.Code > 0 {
		return exitErr.Code
	}
	return 1
}
