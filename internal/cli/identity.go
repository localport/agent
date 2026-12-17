package cli

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/status"
	"github.com/localport/agent/internal/ui"
)

// identityEnv selects a credential when a machine holds several.
const identityEnv = "LOCALPORT_IDENTITY"

func runIdentity(args []string) error {
	if len(args) == 0 {
		usageIdentity()
		return errcode.InvalidArgf("identity: subcommand required")
	}
	switch args[0] {
	case "list":
		return runIdentityList(args[1:])
	case "renew":
		return runIdentityRenew(args[1:])
	case "remove":
		return runIdentityRemove(args[1:])
	case "help", "--help", "-h":
		usageIdentity()
		return nil
	default:
		usageIdentity()
		return errcode.InvalidArgf("identity: unknown subcommand %q", args[0])
	}
}

// runIdentityList prints the stored credentials to stdout, notes to stderr.
func runIdentityList(args []string) error {
	fs := flag.NewFlagSet("identity list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	selector := fs.String("identity", "", "narrow to one credential")
	fs.Usage = usageIdentity
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}

	store, err := currentInvoker(false).store()
	if err != nil {
		return err
	}
	sel, err := identity.ParseSelector(firstNonEmpty(*selector, os.Getenv(identityEnv)))
	if err != nil {
		return err
	}
	refs, skipped, err := store.ListWithSkipped()
	if err != nil {
		return err
	}

	now := time.Now()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "IDENTITY\tKIND\tTEAM\tSOURCE\tEXPIRES\tRENEWS")
	shown := 0
	for _, ref := range refs {
		if !sel.Matches(ref) {
			continue
		}
		m, loadErr := store.Load(ref)
		if loadErr != nil {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", ref, userText(loadErr))
			continue
		}
		shown++

		renews := "never"
		if due, ok := m.Meta.NextRenewal(); ok {
			renews = humanUntil(now, due)
		}
		// Identity and team name come from the control plane.
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			security.SanitizeDisplay(ref.Identity), ref.Kind.Label(),
			security.SanitizeDisplay(m.Meta.DisplayTeam()),
			m.Meta.Source, humanUntil(now, m.Meta.NotAfter), renews)
	}
	if err := w.Flush(); err != nil {
		return err
	}

	if shown == 0 {
		if len(refs) == 0 {
			fmt.Fprintf(os.Stderr, "\n  no credential on this machine\n")
			fmt.Fprintf(os.Stderr, "  run: localport login, or localport setup <TOKEN>\n")
		} else {
			fmt.Fprintf(os.Stderr, "\n  no credential matches; this machine holds:\n")
			for _, ref := range refs {
				fmt.Fprintf(os.Stderr, "    %s\n", ref)
			}
		}
	}
	// An unreadable directory is reported so it is not taken for a missing
	// one; the exit status stays 0.
	for _, s := range skipped {
		fmt.Fprintf(os.Stderr, "  skipped %s: %s\n", s.Path, userText(s.Reason))
	}
	return nil
}

func runIdentityRenew(args []string) error {
	fs := flag.NewFlagSet("identity renew", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	selector := fs.String("identity", "", "credential to renew")
	fs.Usage = usageIdentity
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}

	store, err := currentInvoker(false).store()
	if err != nil {
		return err
	}
	// Not interactive. Renewal also runs from timers, where a prompt hangs.
	ref, err := resolveCredential(store, firstNonEmpty(*selector, os.Getenv(identityEnv)), false, false)
	if err != nil {
		return err
	}

	ctx, cancel := signalContext(nil)
	defer cancel()

	renewer := &identity.Renewer{Store: store, Ref: ref}
	if cur, err := store.Load(ref); err != nil {
		return err
	} else if cur.Meta.Kind == identity.KindDevice {
		// A device key is used only through a holder; this process can open
		// the store, so it holds the key itself.
		holder := launcher.NewStoreHolder(store, logEventf)
		defer holder.Close()
		renewer = &identity.Renewer{Device: identity.NewCustodyDevice(holder, ref), Ref: ref}
	}
	material, err := renewer.RenewOnce(ctx)
	if errors.Is(err, identity.ErrRenewalInProgress) {
		fmt.Fprintf(os.Stderr, "  %s is already being renewed by another process\n", ref)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "  renewed %s, valid until %s\n", ref, material.Meta.NotAfter.Format(time.RFC3339))
	return nil
}

// runIdentityRemove deletes a credential from this machine.
func runIdentityRemove(args []string) error {
	fs := flag.NewFlagSet("identity remove", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = usageIdentity
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}
	if fs.NArg() != 1 {
		usageIdentity()
		return errcode.InvalidArgf("identity remove: name exactly one credential")
	}

	who := currentInvoker(false)
	home, err := who.deviceHome()
	if err != nil {
		return err
	}
	store := home.store
	// No default to the only credential: a delete names its target.
	ref, err := resolveCredential(store, fs.Arg(0), false, false)
	if err != nil {
		return err
	}

	dir := store.Dir(ref)
	ctx, cancel := signalContext(nil)
	defer cancel()
	if ref.Kind == identity.KindDevice {
		err = removeDeviceIdentity(ctx, who, home, ref)
	} else {
		err = removeIdentity(ctx, home, ref)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "  removed %s\n", ref)
	fmt.Fprintf(os.Stderr, "  deleted %s\n", dir)
	fmt.Fprintf(os.Stderr, "\n  the certificate is still valid until it is revoked in the dashboard\n")
	return nil
}

// deviceDropWait bounds awaitDeviceDropped like a foreground run's reload;
// tests shorten it.
var deviceDropWait = launcher.ControlReloadWait

// awaitDeviceDropped waits up to deviceDropWait until the run holding file's
// run.lock drops ref from its status, once it ended the device's sessions and
// deleted its state directory. A row still listed at the bound is
// DeviceRemovalPending; a row still listed because an up enrolled ref again
// ends the wait at once with DeviceEnrolledAgain.
//
// While no status is published (no launcher, or a launcher without a
// publisher, as while the device service restarts) it tries run.lock on each
// poll: when the run has ended it returns the lock's release, and the caller
// deletes the state itself. With no launcher a foreground run never
// publishes, so with one holding the lock it stops at once. A launcher
// without a publisher is waited out: a foreground run publishes once it has
// started, or again after the launcher restarted, and the service may be
// restarting. Any other status error, or no status at the bound, is
// SettingsNotApplied.
func awaitDeviceDropped(ctx context.Context, file config.LocalConfigFile, ref identity.Ref) (release func() error, err error) {
	deadline := time.Now().Add(deviceDropWait)
	tryLock := func() (func() error, error) {
		_, release, err := config.LockRunFile(ctx, file, 0)
		if errors.Is(err, config.ErrRunLocked) {
			return nil, nil
		}
		return release, err
	}
	for {
		doc, err := readDocument(ctx)
		if err == nil && rowOf(doc, ref) == nil {
			return nil, nil
		}
		if err == nil {
			// An up that enrolled ref again keeps it served, so its row stays.
			if again, checkErr := enrolledAgain(file, ref); checkErr != nil || again {
				return nil, cmp.Or(checkErr, errEnrolledAgain(ref))
			}
		}
		switch {
		case errors.Is(err, launcher.ErrUnavailable), errors.Is(err, status.ErrNoDocument):
			if release, lockErr := tryLock(); release != nil || lockErr != nil {
				return release, lockErr
			}
			if errors.Is(err, launcher.ErrUnavailable) && runLockHeldByForegroundRun(file) {
				// The holder may have exited after the try, leaving its PID.
				if release, lockErr := tryLock(); release != nil || lockErr != nil {
					return release, lockErr
				}
				return nil, statusUnreadable(err)
			}
		case err != nil:
			return nil, statusUnreadable(err)
		}
		if time.Now().After(deadline) {
			if err == nil {
				return nil, errcode.New(errcode.DeviceRemovalPending).With(nil, fmt.Sprintf("%s after %s", ref, deviceDropWait))
			}
			return nil, statusUnreadable(err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(awaitStatesEvery):
		}
	}
}

// statusUnreadable is the refusal when the serving run's status cannot be read.
func statusUnreadable(err error) error {
	return errcode.WithRemedy(errcode.New(errcode.SettingsNotApplied).With(err, "read the status of the run serving the devices"),
		"stop the run serving the devices and run the command again, which then deletes the device's files itself")
}

// runLockHeldByForegroundRun reports whether run.lock of file, held by
// another process, is held by a foreground run: no service manager is
// supported here, no device service of ours is installed, or the service's
// main process is another one. It reports false when that cannot be told (a
// failed check, the service starting or stopping with no main process), so
// the caller keeps waiting.
func runLockHeldByForegroundRun(file config.LocalConfigFile) bool {
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		return true
	}
	if err != nil {
		return false
	}
	installed, err := m.Installed()
	if errors.Is(err, service.ErrOtherInstall) || errors.Is(err, service.ErrForeignUnit) {
		installed, err = false, nil
	}
	if err != nil {
		return false
	}
	holder, err := config.RunLockHolder(file)
	if err != nil || holder == 0 {
		return false
	}
	if !installed {
		return true
	}
	mainPID, err := m.MainPID(context.Background())
	return err == nil && mainPID != 0 && holder != mainPID
}

// removeDeviceIdentity marks ref's entry in the invoker's config removing,
// deletes the device's state directory, then deletes the credential and drops
// the entry together. No run serves a removing entry, and up <device>, down,
// set and the session helper refuse it. An up <join-token> that enrols ref
// again clears the mark and wins: the removal stops with DeviceEnrolledAgain.
// A failure after the mark keeps it and names the command to finish.
//
// An unprivileged run has no control endpoint, so as a user the command
// refuses while a run holds run.lock, and holds the lock until it finishes.
func removeDeviceIdentity(ctx context.Context, who invoker, home deviceHome, ref identity.Ref) (retErr error) {
	file, err := who.localConfigFile()
	if err != nil {
		return err
	}
	if who.privileged {
		ignoreHangup()
		defer func() { logOutcome([]string{"identity", "remove", ref.String()}, retErr, true) }()
	} else {
		_, release, err := config.LockRunFile(ctx, file, 0)
		if errors.Is(err, config.ErrRunLocked) {
			return errcode.WithRemedy(err, runServesConfig(file)+": stop it, then run localport identity remove "+ref.String()+" again")
		}
		if err != nil {
			return err
		}
		defer func() { retErr = errors.Join(retErr, release()) }()
	}
	listed, err := markDeviceRemoving(file, ref)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		// A stuck or overtaken removal carries its own steps.
		if !listed || errors.Is(err, errcode.New(errcode.DeviceRemovalPending)) || errors.Is(err, errcode.New(errcode.DeviceEnrolledAgain)) {
			return err
		}
		command := "localport"
		if who.privileged {
			command = elevatedLocalport()
		}
		return errcode.WithRemedy(err, fmt.Sprintf("%s is partly removed and not served. Fix the problem above, then finish the removal:\n         %s identity remove %s",
			ref.Identity, command, ref))
	}
	if listed && who.privileged {
		if _, err := applyConfig(false); err != nil {
			return fail(err)
		}
	}
	if who.privileged {
		err = removeDeviceState(ctx, home, file, ref)
	} else {
		// This unprivileged command holds run.lock, so no run serves the device.
		err = home.state.Remove(ref)
	}
	if err != nil {
		return fail(err)
	}
	dropped, err := finishRemoval(ctx, home, file, ref)
	if err != nil {
		return fail(err)
	}
	if dropped {
		fmt.Fprintf(os.Stderr, "  removed %s from %s\n", ref, file.Path)
	}
	return nil
}

// markDeviceRemoving marks ref's entry in file removing under the config lock
// and reports whether file lists ref. A missing config lists nothing.
func markDeviceRemoving(file config.LocalConfigFile, ref identity.Ref) (bool, error) {
	unlock, err := config.LockLocal(file)
	if err != nil {
		return false, err
	}
	defer unlock()
	local, err := loadLocalOrEmpty(file)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(local.Devices, func(d config.LocalDevice) bool { return d.Identity == ref })
	if i < 0 {
		return false, nil
	}
	if local.Devices[i].Removing {
		return true, nil
	}
	local.Devices[i].Removing = true
	if err := writeLocal(file, local, identity.Ref{}); err != nil {
		return false, err
	}
	return true, nil
}

// removeDeviceState deletes the state directory of ref, whose entry is marked
// removing or absent. A run holding run.lock owns the state: this waits until
// its status drops ref, the run having deleted the directory. A row still
// listed at the bound means ref was enrolled again (DeviceEnrolledAgain) or a
// session outlived the run's close (removalStuck). With run.lock free, at the
// start or once the run ends during the wait, the directory is deleted under
// the lock, so no run starts meanwhile.
func removeDeviceState(ctx context.Context, home deviceHome, file config.LocalConfigFile, ref identity.Ref) (retErr error) {
	_, release, err := config.LockRunFile(ctx, file, 0)
	switch {
	case errors.Is(err, config.ErrRunLocked):
		release, err = awaitDeviceDropped(ctx, file, ref)
		if release != nil {
			break
		}
		if !errors.Is(err, errcode.New(errcode.DeviceRemovalPending)) {
			return err
		}
		if again, checkErr := enrolledAgain(file, ref); checkErr != nil || again {
			return cmp.Or(checkErr, errEnrolledAgain(ref))
		}
		return removalStuck(file, ref)
	case err != nil:
		return err
	}
	defer func() { retErr = errors.Join(retErr, release()) }()
	return home.state.Remove(ref)
}

// finishRemoval deletes ref's credential and drops its marked entry under the
// config lock, and reports whether an entry was dropped. An entry without the
// mark means up enrolled ref again since the removal began; up writes the
// credential and the entry under the same lock. The newer enrolment wins:
// nothing is deleted and it returns DeviceEnrolledAgain. A user config without
// devices is absent, so dropping its last entry deletes the file.
func finishRemoval(ctx context.Context, home deviceHome, file config.LocalConfigFile, ref identity.Ref) (bool, error) {
	unlock, err := config.LockLocal(file)
	if err != nil {
		return false, err
	}
	defer unlock()
	local, err := loadLocalOrEmpty(file)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(local.Devices, func(d config.LocalDevice) bool { return d.Identity == ref })
	if i >= 0 && !local.Devices[i].Removing {
		return false, errEnrolledAgain(ref)
	}
	if err := home.store.Remove(ctx, ref); err != nil {
		return false, err
	}
	if i < 0 {
		return false, nil
	}
	local.Devices = slices.Delete(local.Devices, i, i+1)
	if len(local.Devices) == 0 && !file.System {
		if err := os.Remove(file.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, errcode.New(errcode.LocalConfigNotWritten).With(err, file.Path)
		}
		return true, nil
	}
	if err := writeLocal(file, local, identity.Ref{}); err != nil {
		return false, err
	}
	return true, nil
}

// enrolledAgain reports whether file lists ref without the removing mark.
func enrolledAgain(file config.LocalConfigFile, ref identity.Ref) (bool, error) {
	unlock, err := config.LockLocal(file)
	if err != nil {
		return false, err
	}
	defer unlock()
	local, err := loadLocalOrEmpty(file)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(local.Devices, func(d config.LocalDevice) bool { return d.Identity == ref && !d.Removing }), nil
}

// errEnrolledAgain ends a removal that an up enrolling ref again overtook.
func errEnrolledAgain(ref identity.Ref) error {
	return errcode.WithRemedy(
		errcode.New(errcode.DeviceEnrolledAgain).With(nil, ref.Identity+" was enrolled again while it was being removed, so it was kept"),
		fmt.Sprintf("To remove it, run this command again:\n         %s identity remove %s", localportCommand(), ref))
}

// removalStuck refuses a removal of ref whose sessions outlasted the run's
// wait, with the steps that finish it: restart what serves the devices, whose
// start deletes the device's state, then run the command again.
func removalStuck(file config.LocalConfigFile, ref identity.Ref) error {
	restart := "Stop the localport run that serves your devices (Ctrl-C in its terminal),\n" +
		"       then start it again. This ends every open session on this machine."
	if foreground, err := foregroundRunServes(file); err == nil && !foreground {
		if m, err := newServiceManager(); err == nil {
			restart = "Restart the device service. This ends every open session on this machine:\n" +
				"         " + elevatedRestart(m)
		}
	}
	return errcode.WithRemedy(
		errcode.New(errcode.DeviceRemovalPending).With(nil, ref.Identity+" still has an open session"),
		fmt.Sprintf("To finish removing %s:\n    1. %s\n    2. Run this command again:\n         %s identity remove %s",
			ref.Identity, restart, localportCommand(), ref))
}

// localportCommand is how the user who runs this process types localport for
// the config it acts on: with sudo (elevated on Windows) when privileged.
func localportCommand() string {
	if privilegedProcess() {
		return elevatedLocalport()
	}
	return "localport"
}

// runServesConfig names the process holding file's run.lock.
func runServesConfig(file config.LocalConfigFile) string {
	if pid, err := config.RunLockHolder(file); err == nil && pid != 0 {
		return fmt.Sprintf("a localport run (pid %d) serves the devices of %s", pid, file.Path)
	}
	return "a localport run serves the devices of " + file.Path
}

// removeIdentity deletes ref's credential and, for a device, its state
// directory first, so a refused state removal leaves both for a retry.
func removeIdentity(ctx context.Context, home deviceHome, ref identity.Ref) error {
	if ref.Kind == identity.KindDevice {
		if err := home.state.Remove(ref); err != nil {
			return err
		}
	}
	return home.store.Remove(ctx, ref)
}

// printCredential reports a credential and its path.
func printCredential(store *identity.Store, ref identity.Ref, meta identity.Meta) {
	fmt.Fprintf(os.Stderr, "  identity   %s\n", security.SanitizeDisplay(meta.SpiffeID))
	team := ref.Team
	if meta.TeamName != "" {
		team = fmt.Sprintf("%s (%s)", security.SanitizeDisplay(meta.TeamName), ref.Team)
	}
	fmt.Fprintf(os.Stderr, "  team       %s\n", team)
	fmt.Fprintf(os.Stderr, "  stored in  %s\n", store.Dir(ref))
	fmt.Fprintf(os.Stderr, "  expires    %s\n", meta.NotAfter.Format(time.RFC3339))
}

// humanUntil renders a deadline relative to now: "overdue" once passed,
// "unknown" when zero.
func humanUntil(now, t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	// now comes from the caller so all rows of a listing agree.
	if d := t.Sub(now); d > 0 {
		return "in " + ui.HumanDuration(d)
	}
	return "overdue"
}

func resolveAPIURL(flagValue string) string {
	if v := strings.TrimSpace(flagValue); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv(identity.APIURLEnv)); v != "" {
		return v
	}
	return identity.DefaultAPIURL
}

// renewalLoops holds the credentials that have a renewal loop in this process.
// A loop per target sharing a credential would spend its live-certificate cap.
var renewalLoops sync.Map

// signInNotices holds the credentials whose sign-in expiry was printed, so it
// prints once however many targets use the credential.
var signInNotices sync.Map

// noteSignInExpiry prints when the sign-in expires and how to renew it.
func noteSignInExpiry(ref identity.Ref, meta identity.Meta) {
	if _, seen := signInNotices.LoadOrStore(ref, true); seen {
		return
	}
	fmt.Fprintf(os.Stderr, "  signed in as %s\n", security.SanitizeDisplay(meta.SpiffeID))
	fmt.Fprintf(os.Stderr, "  sign-in expires %s (%s)\n",
		meta.NotAfter.Format(time.RFC3339), humanUntil(time.Now(), meta.NotAfter))
	fmt.Fprintf(os.Stderr, "  it does not renew; run `localport login` again to sign back in\n")
}

// startIdentityRenewal runs the renewal loop alongside a long-lived command, so
// a months-long `localport access` needs no separate timer.
func startIdentityRenewal(ctx context.Context, store *identity.Store, ref identity.Ref) {
	if _, running := renewalLoops.LoadOrStore(ref, true); running {
		return
	}
	renewer := &identity.Renewer{
		Store:   store,
		Ref:     ref,
		OnEvent: func(line string) { fmt.Fprintf(os.Stderr, "  [identity] %s\n", line) },
	}
	go renewer.Run(ctx)
}

func usageIdentity() {
	fmt.Fprint(os.Stderr, `Usage: localport identity list   [--identity <selector>]
       localport identity renew  [--identity <selector>]
       localport identity remove <selector>

  Inspect and manage the credentials this machine holds.

  Credentials come from "localport up <join-token>" (a device), "localport
  setup <TOKEN>" (a machine, renews itself) or "localport login" (you,
  short-lived). They live under <root>/identity/<team>/, one directory per
  identity, 0700 with keys 0600. As root or Administrator, <root> is the
  machine-wide config directory and LOCALPORT_HOME is ignored; otherwise it is
  $LOCALPORT_HOME, or ~/.localport when it is unset.

  A SELECTOR names one credential, in any of these forms:

    gw-01                     a bare identity
    <team>/gw-01              narrowed to one team
    <team>/client/gw-01       fully qualified

  The shortest form that matches exactly one is enough; when several match, the
  error lists the full form of each. `+identityEnv+` sets a default.

  list    every credential with its team, source, expiry and next renewal.
  renew   renew now. "localport access" renews on its own; run this from a
          daily timer on a machine that is not always connected.
  remove  delete a credential from this machine. Its certificate stays valid
          until it is revoked in the dashboard.
`)
}
