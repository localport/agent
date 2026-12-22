package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
	"github.com/localport/agent/internal/status"
)

// runStatus prints the device service state. An account that can read the
// system config (root or an elevated Administrator) also sees the devices,
// their key fingerprints and the launcher's state; a member of
// security.StatusGroup sees the devices' states from the status document.
// File permissions decide who reads what.
func runStatus(args []string) error {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "Usage: localport status")
		return errExtraArgument.With(nil, fmt.Sprintf("%q", security.SanitizeDisplay(args[0])))
	}
	return printStatus(context.Background(), os.Stdout)
}

func printStatus(ctx context.Context, w io.Writer) error {
	if err := printStatusHeader(ctx, w); err != nil {
		return err
	}
	return printStatusDevices(ctx, w)
}

// printStatusHeader prints the service state and, on Linux and macOS, the
// agent account's check.
func printStatusHeader(ctx context.Context, w io.Writer) error {
	if err := printServiceState(ctx, w); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		printAccount(ctx, w)
	}
	return nil
}

// printStatusDevices prints the config, its devices and the launcher's state.
// Without access to the system config it prints only the devices of the status
// document.
func printStatusDevices(ctx context.Context, w io.Writer) error {
	file, err := systemLocalConfig()
	if err != nil {
		return err
	}
	cfg, err := config.LoadLocal(file)
	switch {
	case errors.Is(err, fs.ErrPermission):
		fmt.Fprintf(w, "config     %s is readable by %s only\n", file.Path, systemConfigReaders)
		printReportedDevices(ctx, w)
		return nil
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(w, "config     none at %s\n", file.Path)
		return nil
	case err != nil:
		return err
	}
	fmt.Fprintf(w, "config     %s\n", file.Path)
	reply, readErr := readReply(ctx)
	doc, docErr := reply.Document, readErr
	if docErr == nil && doc == nil {
		docErr = status.ErrNoDocument
	}
	if docErr != nil && len(cfg.Devices) > 0 {
		fmt.Fprintf(w, "states     %s; showing the config's\n", statusUnavailable(docErr))
	}
	for _, d := range cfg.Devices {
		enable := make([]string, len(d.Enable))
		for i, c := range d.Enable {
			enable[i] = string(c)
		}
		fmt.Fprintf(w, "device     %s\n  state    %s\n  enable   %s\n  logins   %s\n  session_account %t\n",
			d.Identity, deviceState(doc, d), listOrNone(enable), listOrNone(d.Logins), d.SessionAccount)
		if slices.Contains(d.Enable, config.CapabilityForwarding) {
			fmt.Fprintf(w, "  permit_open %s\n", cmp.Or(d.PermitOpen.String(), "default (all but link-local and cloud metadata addresses)"))
		}
		if d.AdminLogins != nil {
			fmt.Fprintf(w, "  admin_logins %s\n", listOrNone(d.AdminLogins))
		}
		if len(d.PasswordLogins) > 0 {
			fmt.Fprintf(w, "  password_logins %s\n", listOrNone(d.PasswordLogins))
		}
	}
	if privilegedProcess() {
		// Root or an elevated Administrator owns the system store.
		printFingerprints(w, cfg.Devices)
	}
	printLauncherFacts(w, reply.Facts, readErr, time.Now())
	return nil
}

// readReply is status.ReadReply; tests replace it.
var readReply = status.ReadReply

// printLauncherFacts prints the launcher's facts from its status reply with
// their age at now; status never asks the launcher to probe. A fact the
// launcher could not give prints unknown with the reason.
func printLauncherFacts(w io.Writer, facts *launcher.StatusFacts, readErr error, now time.Time) {
	var reason string
	switch {
	case readErr != nil && facts == nil:
		reason = statusUnavailable(readErr)
	case facts == nil:
		reason = "the session launcher sent no facts to this account"
	case facts.CheckedAt.IsZero():
		reason = "the session launcher has not finished its first check"
	}
	if reason != "" {
		fmt.Fprintf(w, "launcher   session auth unknown (%s)\n", reason)
		return
	}
	age := fmt.Sprintf("checked %s ago", max(now.Sub(facts.CheckedAt), 0).Round(time.Second))
	p := sessionProbeOf(facts.Probe)
	auth := p.sessionAuth
	if auth == "" {
		auth = "unknown (the session launcher could not tell)"
	}
	fmt.Fprintf(w, "launcher   session auth %s (%s)\n", auth, age)
	if p.fullDiskAccess != "" {
		fmt.Fprintf(w, "launcher   full disk access %s (%s)\n", p.fullDiskAccess, age)
		printFullDiskAccessStep(w, p.fullDiskAccess)
	}
	for _, r := range facts.Probe.Refusals {
		fmt.Fprintf(w, "launcher   %s refused %s: %s (%s)\n", refusedSessions(r.Scope), security.SanitizeDisplay(r.Code), refusalText(r), age)
	}
}

// printFullDiskAccessStep prints how to grant Full Disk Access, which stays
// optional, when macOS denies it to the launcher.
func printFullDiskAccessStep(w io.Writer, fullDiskAccess string) {
	if fullDiskAccess != launcher.FullDiskAccessDenied {
		return
	}
	fmt.Fprint(w, "  sessions cannot open Desktop, Documents, Downloads and other folders macOS protects\n"+
		"  to allow it: System Settings > Privacy & Security > Full Disk Access, click +, choose Localport in Applications\n")
}

// refusalCodes maps the launcher's probe refusal codes to the catalog codes
// whose text and remedy status prints.
var refusalCodes = map[string]errcode.Code{
	launcher.CodePAMServiceMissing:    errcode.PAMServiceMissing,
	launcher.CodePAMUnavailable:       errcode.PAMUnavailable,
	launcher.CodePAMConfigUnreadable:  errcode.PAMConfigUnreadable,
	launcher.CodeSessionAccountUnsafe: errcode.SystemAccountUnsafe,
}

// refusalText returns a probe refusal's catalog text and remedy; the launcher's
// detail names local paths, so only --verbose shows it.
func refusalText(r launcher.ProbeRefusal) string {
	detail := security.SanitizeDisplay(r.Detail)
	code, ok := refusalCodes[r.Code]
	if !ok {
		if verbose {
			return detail
		}
		return "run `localport --verbose status` for the cause"
	}
	e := errcode.New(code)
	text := e.Msg
	if e.Remedy != "" {
		text += "; " + e.Remedy
	}
	text += " [" + string(e.Code) + "]"
	if verbose {
		text += "; launcher: " + detail
	}
	return text
}

// refusedSessions names the sessions a probe refusal refuses.
func refusedSessions(scope string) string {
	switch scope {
	case launcher.RefusalScopeAll:
		return "all sessions"
	case launcher.RefusalScopeLogin:
		return "sessions as a named login"
	case launcher.RefusalScopeSessionAccount:
		return "session-account sessions"
	}
	return "sessions (" + security.SanitizeDisplay(scope) + ")"
}

// printReportedDevices prints each device the service's status document
// reports with its state, for a status reader that cannot read the config.
func printReportedDevices(ctx context.Context, w io.Writer) {
	doc, err := readDocument(ctx)
	if err != nil {
		fmt.Fprintf(w, "states     %s\n", statusUnavailable(err))
		return
	}
	for i := range doc.Devices {
		fmt.Fprintf(w, "device     %s\n  state    %s\n", security.SanitizeDisplay(doc.Devices[i].Identity), describeRow(&doc.Devices[i]))
	}
}

// printServiceState prints whether the device service is installed, and its main process.
func printServiceState(ctx context.Context, w io.Writer) error {
	m, err := newServiceManager()
	if errors.Is(err, service.ErrUnsupported) {
		fmt.Fprintln(w, "service    no supported service manager")
		return nil
	}
	if err != nil {
		return err
	}
	installed, err := m.Installed()
	if errors.Is(err, service.ErrOtherInstall) {
		fmt.Fprintf(w, "service    %s, %s\n", m.Name(), userText(err))
		return nil
	}
	if err != nil {
		return err
	}
	if !installed {
		fmt.Fprintf(w, "service    %s, not installed\n", m.Name())
		return nil
	}
	pid, err := m.MainPID(ctx)
	if err != nil {
		return err
	}
	if pid == 0 {
		fmt.Fprintf(w, "service    %s, installed, not running\n", m.Name())
		return nil
	}
	fmt.Fprintf(w, "service    %s, running, pid %d%s\n", m.Name(), pid, standbyNote(pid))
	return nil
}

// standbyNote returns ", waiting: ..." when the service with main process
// servicePID stands by because another process holds the run lock, else "",
// also when this account cannot tell. The holder's pid counts only while the
// lock is held, since a dead holder leaves its pid behind.
func standbyNote(servicePID int) string {
	file, err := systemLocalConfig()
	if err != nil {
		return ""
	}
	if held, err := config.RunLockHeld(file); err != nil || !held {
		return ""
	}
	holder, err := config.RunLockHolder(file)
	if err != nil || holder == servicePID {
		return ""
	}
	if holder == 0 {
		return ", waiting: another process serves the devices"
	}
	return fmt.Sprintf(", waiting: a foreground run (pid %d) serves the devices", holder)
}

// checkAccount is service.CheckAccount; tests replace it.
var checkAccount = service.CheckAccount

// printAccount prints the agent account and whether it is safe to run the
// device service as.
func printAccount(ctx context.Context, w io.Writer) {
	acct, err := checkAccount(ctx)
	if errors.Is(err, service.ErrPasswordUnchecked) {
		fmt.Fprintf(w, "account    %s, uid %d, ok except the password, which only root can check\n", service.AgentAccount, acct.UID)
		return
	}
	if err != nil {
		fmt.Fprintf(w, "account    %s: %s\n", service.AgentAccount, userText(err))
		return
	}
	fmt.Fprintf(w, "account    %s, uid %d, ok\n", service.AgentAccount, acct.UID)
}

// deviceState is d's state from the service's document when it reports d,
// else from the config: paused or configured.
func deviceState(doc *status.Document, d config.LocalDevice) string {
	if doc != nil {
		if row := rowOf(doc, d.Identity); row != nil {
			return describeRow(row)
		}
	}
	if d.Removing {
		return "being removed, not served; finish the removal " + elevatedCommand("identity remove "+d.Identity.String())
	}
	if d.Paused {
		return describeRow(&status.Device{Identity: d.Identity.String(), State: status.StatePaused})
	}
	return "configured"
}

// describeRow names a state for a person, with its remedy.
func describeRow(row *status.Device) string {
	if row == nil {
		return "not reported by the device service"
	}
	refusal := "refused"
	if code := security.SanitizeDisplay(row.Code); code != "" {
		refusal = "refused with " + code
	}
	retry := ""
	if row.NextRetry != nil {
		retry = ", next try " + row.NextRetry.Local().Format(time.TimeOnly)
	}
	switch row.State {
	case status.StateRunning:
		return "running"
	case status.StateConnecting:
		return "connecting"
	case status.StatePaused:
		return "paused; resume it " + elevatedCommand(strings.TrimSpace("up "+security.SanitizeDisplay(row.Identity)))
	case status.StateDraining:
		return "disconnected by an admin, ending its sessions"
	case status.StateDisconnected:
		return "disconnected by an admin; reconnect it in the dashboard" + retry
	case status.StateWaiting:
		return "waiting: " + refusal + "; it retries on its own" + retry
	case status.StateParked:
		return "stopped: " + refusal + "; fix the cause, then retry " + elevatedCommand(strings.TrimSpace("up "+security.SanitizeDisplay(row.Identity)))
	case status.StateExpired:
		return "expired: its certificate expired and its renewal was " + refusal + "; enrol it again " + elevatedCommand("up <join-token>")
	case status.StateRemoving:
		return "being removed: its open sessions are ending"
	case status.StateRemoved:
		return "removed: " + refusal + " (removed or enrolled again); its registration retries on its own" + retry + "; to replace its credential, enrol it again " + elevatedCommand("up <join-token>")
	}
	return security.SanitizeDisplay(row.State)
}

// statusReaders names who may read the device status.
const statusReaders = "root or group " + security.StatusGroup + "; an elevated prompt on Windows"

// statusUnavailable explains a failed status read.
func statusUnavailable(err error) string {
	switch {
	case errors.Is(err, status.ErrNoDocument):
		return "the device service is not running, or this account may not read its status (" + statusReaders + ")"
	case errors.Is(err, launcher.ErrStatusDenied):
		return "this account may not read the device status (" + statusReaders + ")"
	case errors.Is(err, launcher.ErrStatusVersion):
		return "status unavailable: the running session launcher is from another localport release, as during an upgrade"
	case errors.Is(err, launcher.ErrUnavailable):
		return "status unavailable: the session launcher is not running"
	}
	return "status unavailable: " + userText(err)
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ",")
}

func valueOrUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}
