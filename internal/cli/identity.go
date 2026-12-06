package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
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

// awaitDeviceDropped waits, up to deviceDropWait, until the device service's
// status does not list ref: the service has ended the device and released
// its state directory. It refuses with SettingsNotApplied when the bound
// passes or the status cannot be read.
func awaitDeviceDropped(ctx context.Context, ref identity.Ref) error {
	deadline := time.Now().Add(deviceDropWait)
	for {
		doc, err := readDocument(ctx)
		if err == nil && rowOf(doc, ref) == nil {
			return nil
		}
		if time.Now().After(deadline) {
			cause := err
			if cause == nil {
				cause = fmt.Errorf("the device service still serves %s", ref)
			}
			return errcode.WithRemedy(errcode.New(errcode.SettingsNotApplied).With(cause, "the device service's reload"),
				fmt.Sprintf("the device service did not end the device within %s; check: localport status", deviceDropWait))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(awaitStatesEvery):
		}
	}
}

// removeDeviceIdentity removes device ref from this machine: its entry in the
// invoker's local config, then its state directory and credential
// (removeIdentity). For a privileged invoker the config change is applied
// first and waited for: a foreground run answers once it ended the device,
// and the device service is waited for until its status does not list the
// device (awaitDeviceDropped), so a running server never writes into a
// removed state directory; when that does not happen in time nothing is
// deleted. The command then survives the end of a
// terminal session the reload closes, as down does. An unprivileged run has
// no control endpoint, so the command refuses while a run holds the user
// config's run.lock, and holds that lock itself until it finishes so no run
// starts meanwhile. Once the entry is gone, a failure names the command that
// finishes the removal.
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
	dropped, err := dropDeviceEntry(file, ref)
	if err != nil {
		return err
	}
	finish := func(err error) error {
		command := "localport"
		if who.privileged {
			command = elevatedLocalport()
		}
		return errcode.WithRemedy(err, fmt.Sprintf("%s is not in %s; once that change is applied, delete its credential with: %s identity remove %s", ref, file.Path, command, ref))
	}
	if dropped {
		fmt.Fprintf(os.Stderr, "  removed %s from %s\n", ref, file.Path)
		if who.privileged {
			target, err := applyConfig(false)
			if err != nil {
				return finish(err)
			}
			// A foreground run answers once it applied the change; the
			// service only got SIGHUP, so wait for it to drop the device.
			if target == appliedByService {
				if err := awaitDeviceDropped(ctx, ref); err != nil {
					return finish(err)
				}
			}
		}
	}
	if err := removeIdentity(ctx, home, ref); err != nil {
		if dropped {
			return finish(err)
		}
		return err
	}
	return nil
}

// runServesConfig names the process holding file's run.lock.
func runServesConfig(file config.LocalConfigFile) string {
	if pid, err := config.RunLockHolder(file); err == nil && pid != 0 {
		return fmt.Sprintf("a localport run (pid %d) serves the devices of %s", pid, file.Path)
	}
	return "a localport run serves the devices of " + file.Path
}

// writeLocalConfig is config.WriteLocal; tests replace it.
var writeLocalConfig = config.WriteLocal

// dropDeviceEntry removes ref's entry from file under the config lock and
// reports whether it had one. A missing config has none.
func dropDeviceEntry(file config.LocalConfigFile, ref identity.Ref) (bool, error) {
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
	local.Devices = slices.Delete(local.Devices, i, i+1)
	if err := writeLocalConfig(file, local, identity.Ref{}); err != nil {
		return false, err
	}
	return true, nil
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

  Credentials arrive from "localport setup <TOKEN>" (a machine, renews itself)
  or "localport login" (you, short-lived). They live under
  <root>/identity/<team>/, one directory per identity, 0700 with keys 0600.
  Run as root or Administrator, <root> is the machine-wide config directory and
  LOCALPORT_HOME is ignored; otherwise it is $LOCALPORT_HOME, or ~/.localport
  when it is unset.

  A SELECTOR names one credential, in any of these forms:

    gw-01                     a bare identity
    <team>/gw-01              narrowed to one team
    <team>/client/gw-01       fully qualified

  The shortest form that matches exactly one is enough; when several match, the
  error lists the full form of each so it can be pasted back. `+identityEnv+` sets
  a default.

  list    every credential, with team, source, expiry and when it renews.
          Prints to stdout so it can be piped.
  renew   force a renewal now. Renewal normally happens on its own inside
          "localport access"; run this from a daily timer for a machine that is
          not always connected.
  remove  delete a credential from this machine. It does not revoke anything.
          The certificate stays valid until it is revoked in the dashboard.
`)
}
