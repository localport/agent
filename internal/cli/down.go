package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/status"
)

// runDown pauses the selected devices in the system config and makes the
// serving run apply the change. The pause lasts across restarts until up.
func runDown(args []string) error { return runPause("down", args, true) }

// runPause runs down (pause) and up without a join token (resume). It writes
// the system config, so it needs root, and logs its outcome to the system log.
func runPause(command string, args []string, pause bool) (err error) {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	all := fs.Bool("all", false, "act on every enrolled device")
	fs.Usage = func() { usagePause(command, fs) }
	selector, rest := "", args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		selector, rest = args[0], args[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return errcode.UsageError(err)
	}
	if selector == "" && fs.NArg() > 0 {
		selector = fs.Arg(0)
		rest = fs.Args()[1:]
	} else {
		rest = fs.Args()
	}
	if len(rest) > 0 {
		fs.Usage()
		return errExtraArgument.With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(rest[0])))
	}
	if *all && selector != "" {
		return errExtraArgument.With(nil, "name a device or give --all, not both")
	}

	who := currentInvoker(false)
	if !who.privileged {
		return errcode.WithRemedy(config.ErrSystemNotRoot.With(nil, command), "run it "+elevatedCommand(command))
	}
	// The reload can end the localport session this command runs in.
	ignoreHangup()
	defer func() { logOutcome(append([]string{command}, args...), err, true) }()
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	changed, unchanged, err := setPaused(file, who, selector, *all, pause)
	if err != nil {
		return err
	}
	for _, ref := range unchanged {
		fmt.Fprintf(os.Stderr, "  %s is already %s\n", ref, pausedWord(pause))
	}
	if len(changed) == 0 && pause {
		return nil
	}
	for _, ref := range changed {
		fmt.Fprintf(os.Stderr, "  %s %s in %s\n", ref, pausedWord(pause), file.Path)
	}
	// up also retries parked devices and starts a stopped service, so it
	// applies even when no entry changed.
	applied := time.Now()
	target, err := applyConfig(!pause)
	if err != nil || target == appliedNowhere {
		return err
	}
	selected := append(slices.Clone(changed), unchanged...)
	awaitDeviceStates(os.Stderr, selected, pause, applied, target)
	return nil
}

// elevatedLocalport is how an administrator starts localport on this OS.
func elevatedLocalport() string {
	if runtime.GOOS == "windows" {
		return "localport"
	}
	return "sudo localport"
}

// elevatedNote is the help text's hint to run elevated, empty on Unix where
// sudo says it.
func elevatedNote() string {
	if runtime.GOOS == "windows" {
		return " (from an elevated prompt)"
	}
	return ""
}

// elevatedStop is how an administrator stops the device service m.
func elevatedStop(m service.Manager) string {
	if runtime.GOOS == "windows" {
		return m.StopCommand() + elevatedNote()
	}
	return "sudo " + m.StopCommand()
}

// elevatedRestart is how an administrator restarts the device service m.
func elevatedRestart(m service.Manager) string {
	if runtime.GOOS == "windows" {
		return m.RestartCommand() + elevatedNote()
	}
	return "sudo " + m.RestartCommand()
}

// elevatedCommand names how to run command with the privilege this OS needs.
func elevatedCommand(command string) string {
	if runtime.GOOS == "windows" {
		return "from an elevated prompt: localport " + command
	}
	return "with sudo: sudo localport " + command
}

// Polling of the status endpoint after up or down.
const (
	awaitStatesFor   = 10 * time.Second
	awaitStatesEvery = 250 * time.Millisecond
)

// readDocument is status.Read; tests replace it.
var readDocument = status.Read

// awaitDeviceStates waits up to awaitStatesFor for each device in refs to
// reach its new state, then prints the states, noting a timeout. After up, a
// parked device counts only when parked again after applied, so the refusal
// shown is from up's retry. A foreground run without the launcher the device
// service installs publishes no status, so this points to its terminal.
func awaitDeviceStates(w io.Writer, refs []identity.Ref, pause bool, applied time.Time, target applyTarget) {
	if len(refs) == 0 {
		return
	}
	deadline := time.Now().Add(awaitStatesFor)
	var doc *status.Document
	var err error
	for {
		doc, err = readDocument(context.Background())
		if err == nil && statesSettled(doc, refs, pause, applied) {
			break
		}
		if target == appliedByForegroundRun && errors.Is(err, launcher.ErrUnavailable) {
			fmt.Fprintf(w, "  the foreground run shows the devices' states in its terminal\n")
			return
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(awaitStatesEvery)
	}
	if err != nil {
		fmt.Fprintf(w, "  state unknown: %s\n", statusUnavailable(err))
		return
	}
	for _, ref := range refs {
		fmt.Fprintf(w, "  %s %s\n", ref, describeRow(rowOf(doc, ref)))
	}
	if !statesSettled(doc, refs, pause, applied) {
		fmt.Fprintf(w, "  the run has not applied it yet; check with: localport status\n")
	}
}

func statesSettled(doc *status.Document, refs []identity.Ref, pause bool, applied time.Time) bool {
	for _, ref := range refs {
		row := rowOf(doc, ref)
		switch {
		case row == nil || row.State == status.StateConnecting:
			return false
		case pause:
			if row.State != status.StatePaused {
				return false
			}
		case row.State == status.StatePaused:
			return false
		case row.State == status.StateParked && row.Since.Before(applied):
			// up retries a parked device; until then the row is the old refusal.
			return false
		}
	}
	return true
}

func rowOf(doc *status.Document, ref identity.Ref) *status.Device {
	for i := range doc.Devices {
		if doc.Devices[i].Identity == ref.Identity {
			return &doc.Devices[i]
		}
	}
	return nil
}

func pausedWord(pause bool) string {
	if pause {
		return "paused"
	}
	return "resumed"
}

// applyTarget is the run that applied a config change.
type applyTarget int

const (
	appliedNowhere applyTarget = iota // applies at the devices' next start
	appliedByService
	appliedByForegroundRun
)

// requestReload is launcher.RequestReload; tests replace it.
var requestReload = launcher.RequestReload

// untrustedControlRemedy is the remedy for launcher.ErrControlUntrusted.
const untrustedControlRemedy = "the foreground run's control endpoint must belong to root (SYSTEM or Administrators on Windows); find what created this one and remove it"

// applyConfig makes the run serving the system devices apply a config change.
// A foreground run is asked through its control endpoint first, so a stopped
// service is never started beside it; one that holds run.lock but has not yet
// read the config reads the change with it, so it applies when the run starts
// serving (launcher.ErrRunStarting). Otherwise the installed device service
// is reloaded; a stopped one is started when start is set (up) and otherwise
// left to apply the change when it starts. It prints what it did and returns
// the run that applies the change now.
func applyConfig(start bool) (applyTarget, error) {
	var svc serviceQuery
	switch err := askStartingRun(context.Background(), requestReload, &svc); {
	case err == nil:
		fmt.Fprintf(os.Stderr, "  reloaded the foreground run\n")
		return appliedByForegroundRun, nil
	case errors.Is(err, launcher.ErrRunStarting):
		fmt.Fprintf(os.Stderr, "  saved; the foreground run applies it when it starts\n")
		return appliedNowhere, nil
	case errors.Is(err, launcher.ErrReloadNotApplied):
		return appliedNowhere, errcode.WithRemedy(errcode.New(errcode.SettingsNotApplied).With(err, "the foreground run's reload"),
			fmt.Sprintf("the run did not apply the change within %s or could not read the config; check its terminal and: localport status", launcher.ControlReloadWait))
	case errors.Is(err, errStartingRunCheck):
		return appliedNowhere, startingRunUnknown(err)
	case errors.Is(err, launcher.ErrControlUntrusted):
		return appliedNowhere, errcode.WithRemedy(errcode.New(errcode.SettingsNotApplied).With(err, "ask the foreground run to reload"),
			untrustedControlRemedy)
	case !errors.Is(err, launcher.ErrNoForegroundRun):
		return appliedNowhere, errcode.WithRemedy(errcode.New(errcode.SettingsNotApplied).With(err, "ask the foreground run to reload"),
			"stop the foreground run and start it again")
	}
	// Reuses the starting-run check's read of the service when it made one.
	m, installed, pid, err := svc.state(context.Background())
	if err != nil {
		return appliedNowhere, err
	}
	if !installed {
		fmt.Fprintf(os.Stderr, "  no device service is installed and no foreground run serves the devices; it applies when they next run (install the service with: %s)\n", serviceInstallCommand)
		return appliedNowhere, nil
	}
	switch {
	case pid == 0 && !start:
		fmt.Fprintf(os.Stderr, "  the device service is not running; it applies this when it starts\n")
		return appliedNowhere, nil
	case pid == 0:
		if err := m.Restart(context.Background()); err != nil {
			return appliedNowhere, notApplied(err)
		}
		fmt.Fprintf(os.Stderr, "  started the device service\n")
		return appliedByService, nil
	}
	if err := m.Reload(context.Background()); err != nil {
		return appliedNowhere, notApplied(err)
	}
	fmt.Fprintf(os.Stderr, "  reloaded the device service\n")
	return appliedByService, nil
}

// notApplied wraps a service start or reload that failed after the save.
func notApplied(err error) error {
	return errcode.WithRemedy(errcode.New(errcode.SettingsNotApplied).With(err, ""), "apply them with: "+serviceInstallCommand)
}

// setPaused sets paused on the selected devices and returns the devices it
// changed and the selected ones already in that state. A terminal choice is
// asked with no lock held, then applied to the config read again under the
// lock, so an open prompt never blocks up, set or a purge.
func setPaused(file config.LocalConfigFile, who invoker, selector string, all, pause bool) (changed, unchanged []identity.Ref, err error) {
	command := "up"
	if pause {
		command = "down"
	}
	var chosen []identity.Ref
	for {
		changed, unchanged, err = pauseLocked(file, who, selector, all, pause, command, chosen)
		var ask *choiceNeeded
		if !errors.As(err, &ask) {
			return changed, unchanged, err
		}
		idx, err := askDevices(ask.devices, ask.facts)
		if err != nil {
			return nil, nil, err
		}
		chosen = make([]identity.Ref, 0, len(idx))
		for _, i := range idx {
			chosen = append(chosen, ask.devices[i].Identity)
		}
	}
}

// askDevices asks the terminal which devices to act on; tests replace it.
var askDevices = func(devices []config.LocalDevice, facts map[identity.Ref]deviceFact) ([]int, error) {
	return chooseDevices(os.Stdin, os.Stderr, devices, facts)
}

// choiceNeeded carries what pauseLocked read for the terminal's choice.
type choiceNeeded struct {
	devices []config.LocalDevice
	facts   map[identity.Ref]deviceFact
}

func (*choiceNeeded) Error() string { return errChoiceNeeded.Error() }

// pauseLocked is one pass of setPaused under the config lock. It acts on
// chosen when set, else on selectDevices' answer, and returns *choiceNeeded
// when the terminal must choose.
func pauseLocked(file config.LocalConfigFile, who invoker, selector string, all, pause bool, command string, chosen []identity.Ref) (changed, unchanged []identity.Ref, err error) {
	unlock, err := config.LockLocal(file)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	local, err := config.LoadLocal(file)
	if err != nil {
		return nil, nil, err
	}
	var idx []int
	if chosen != nil {
		idx, err = indexesOf(local.Devices, chosen)
	} else {
		idx, err = selectDevices(local.Devices, selector, all, command)
	}
	if errors.Is(err, errChoiceNeeded) {
		facts, err := readFacts(who, local.Devices)
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, &choiceNeeded{devices: local.Devices, facts: facts}
	}
	if err != nil {
		return nil, nil, err
	}
	for _, i := range idx {
		d := &local.Devices[i]
		// A device being removed is refused alone and skipped among several.
		if d.Removing {
			if len(idx) == 1 {
				return nil, nil, removalPending(d.Identity)
			}
			continue
		}
		if d.Paused == pause {
			unchanged = append(unchanged, d.Identity)
			continue
		}
		d.Paused = pause
		changed = append(changed, d.Identity)
	}
	if len(changed) == 0 {
		return nil, unchanged, nil
	}
	if err := config.WriteLocal(file, local, identity.Ref{}); err != nil {
		return nil, nil, err
	}
	return changed, unchanged, nil
}

// indexesOf returns the index in devices of each ref, or DeviceNotFound.
func indexesOf(devices []config.LocalDevice, refs []identity.Ref) ([]int, error) {
	idx := make([]int, 0, len(refs))
	for _, ref := range refs {
		i := slices.IndexFunc(devices, func(d config.LocalDevice) bool { return d.Identity == ref })
		if i < 0 {
			return nil, errcode.New(errcode.DeviceNotFound).With(nil, fmt.Sprintf("%s left the local config while it was chosen", ref))
		}
		idx = append(idx, i)
	}
	return idx, nil
}

// deviceFact is what a command shows about a configured device, read from its
// credential: its public address and team name.
type deviceFact struct {
	Ref  string
	Host string
	Team string
}

// Bounds on a fact's strings, which the control plane sets, so the output of a
// full config (config.MaxDevices) fits maxDeviceFacts.
const (
	maxHostName    = 253 // a DNS name
	maxTeamDisplay = 128
)

// validHostName reports whether host is 1 to maxHostName DNS name characters.
func validHostName(host string) bool {
	if host == "" || len(host) > maxHostName {
		return false
	}
	for i := range len(host) {
		switch c := host[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

// truncateDisplay cuts s to at most n bytes on a rune boundary, marking a cut
// with an ellipsis.
func truncateDisplay(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// storeFact reads ref's fact from store; an unreadable credential has none.
func storeFact(store *identity.Store, ref identity.Ref) deviceFact {
	f := deviceFact{Ref: ref.String()}
	m, err := store.Load(ref)
	if err != nil {
		return f
	}
	if m.Meta.Device != nil && validHostName(m.Meta.Device.Host) {
		f.Host = m.Meta.Device.Host
	}
	team := security.SanitizeDisplay(strings.ToValidUTF8(m.Meta.DisplayTeam(), ""))
	f.Team = truncateDisplay(team, maxTeamDisplay)
	return f
}

// readFacts is readDeviceFacts; tests replace it to observe the lock held.
var readFacts = readDeviceFacts

// readDeviceFacts returns the facts of devices from who's store.
func readDeviceFacts(who invoker, devices []config.LocalDevice) (map[identity.Ref]deviceFact, error) {
	store, err := who.store()
	if err != nil {
		return nil, err
	}
	facts := make(map[identity.Ref]deviceFact, len(devices))
	for _, d := range devices {
		facts[d.Identity] = storeFact(store, d.Identity)
	}
	return facts, nil
}

func usagePause(command string, fs *flag.FlagSet) {
	verb := "Pause"
	detail := "Its tunnel stops and it stays offline across restarts until `localport up`."
	if command == "up" {
		verb, detail = "Resume", "A paused device connects again, and a device the agent stopped after a refusal retries."
	}
	fmt.Fprintf(os.Stderr, `Usage: %[4]s %[1]s [<device> | --all]%[5]s

  %[2]s an enrolled device and apply it at once: a localport run or up
  --foreground in a terminal reloads, else the running device service does.
  up starts a stopped service; down leaves it to apply the pause when it
  starts.
  %[3]s
  With one device enrolled, it acts on that one. With several, name it by
  its identity, <team>/<prefix>, or a unique prefix; in a terminal with no
  argument, it asks which.

Flags:
`, command, verb, detail, elevatedLocalport(), elevatedNote())
	fs.PrintDefaults()
}
