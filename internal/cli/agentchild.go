package cli

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/service"
)

// agentChildCommand is the first argument of a process root re-executes as
// the agent account. Root owns the system identity store but never serves the
// devices or writes into the agent-owned state directory: a root foreground
// run and the desktop pin reset of `set` run in this child. Root only deletes
// state there (identity remove, up's forgetUnrecorded, purge). The command
// grants nothing the OS does not.
const agentChildCommand = "__agent"

// asAgentChild is set in a process root started as the agent account; it
// makes currentInvoker privileged, so the command uses the system paths.
var asAgentChild bool

// agentChildCommands are the commands a child runs: run whole, with root's
// argv, and set-pins, the agent state part of `set`.
var agentChildCommands = []string{"run", "set-pins"}

// partCommands are the agentChildCommands that are a part of a root command,
// never a command of their own.
var partCommands = []string{"set-pins"}

// needsAgentChild reports whether root works on the system config, so devices
// are served and agent state written through the agent account. Never on
// Windows: the elevated Administrator writes the state directory itself.
func needsAgentChild(file config.LocalConfigFile) bool {
	return file.System && agentChildRoot()
}

// agentChildRoot reports euid 0; tests pin it false to stay in process.
var agentChildRoot = func() bool { return os.Geteuid() == 0 }

// currentEUID is os.Geteuid; tests set the euid runAgentChild sees.
var currentEUID = os.Geteuid

// lookupAgentAccount is service.LookupAccount; tests name their own uid.
var lookupAgentAccount = service.LookupAccount

// rootRunsAsAgent reports whether command, run whole, re-executes itself as
// the agent account: root, on a platform with the system layout.
func rootRunsAsAgent(command string) bool {
	if !slices.Contains(agentChildCommands, command) || slices.Contains(partCommands, command) {
		return false
	}
	file, err := systemLocalConfig()
	return err == nil && needsAgentChild(file)
}

// runAgentChild runs a command in a process root started as the agent
// account. It refuses unless the process runs as that account, so the hidden
// command is no shortcut for anyone else.
func runAgentChild(app *App, args []string) error {
	acct, err := lookupAgentAccount()
	if err != nil {
		return err
	}
	if euid := currentEUID(); euid != acct.UID || euid == 0 {
		return errcode.New(errcode.AgentChildOnly).With(nil, fmt.Sprintf("run as uid %d", euid))
	}
	if len(args) == 0 || !slices.Contains(agentChildCommands, args[0]) {
		return errcode.New(errcode.AgentChildOnly).With(nil, "unknown command")
	}
	asAgentChild = true
	if args[0] == "set-pins" {
		return runSetPinsChild(args[1:])
	}
	return app.dispatch(args)
}

// runSetPinsChild forgets the desktop server keys of a device in the system
// store: args are the device's ref and one or more of rdp and vnc. set, as
// root, runs it as `set-pins <ref> <kind>...`.
func runSetPinsChild(args []string) error {
	if len(args) < 2 {
		return errcode.New(errcode.AgentChildOnly).With(nil, "set-pins needs a device and a kind")
	}
	ref, err := identity.ParseDeviceRef(args[0])
	if err != nil {
		return errcode.New(errcode.AgentChildOnly).With(err, "set-pins")
	}
	for _, kind := range args[1:] {
		if _, ok := desktopKeyNames[kind]; !ok {
			return errcode.New(errcode.AgentChildOnly).With(nil, fmt.Sprintf("set-pins: unknown kind %q", kind))
		}
	}
	return resetDesktopPins(currentInvoker(false), ref, args[1:])
}

// enrolRequest is the join token up spends, the API it spends it at and how
// long it waits for the control plane.
type enrolRequest struct {
	JoinToken string
	APIURL    string
	Wait      time.Duration
}

// enrolResult is the enrolled credential's ref and public host.
type enrolResult struct {
	Ref  identity.Ref
	Host string
}

// enrolInStore readies the store, spends the join token, saves the issued
// credential and its session CA keys, and prints the credential. As root on
// the system layout it writes the root-owned store; the join token never
// leaves this process.
func enrolInStore(home deviceHome, req enrolRequest) (enrolResult, error) {
	store := home.store
	if err := store.EnsureRoot(); err != nil {
		return enrolResult{}, err
	}
	client, err := identity.NewClient(req.APIURL)
	if err != nil {
		return enrolResult{}, err
	}
	ctx, cancel := signalContext(nil)
	defer cancel()
	notice := func(attempt int, in time.Duration, err error) {
		fmt.Fprintf(os.Stderr, "  control plane unreachable (attempt %d), retrying in %s\n", attempt, in.Round(time.Second))
	}
	material, err := enrolDevice(client, ctx, req.JoinToken, req.Wait, notice)
	if err != nil {
		// The error may quote the request; keep the token out of terminals and logs.
		err = security.RedactError(err, req.JoinToken)
		if mayHaveSpent(err) {
			return enrolResult{}, errcode.WithRemedy(err, "if the control plane redeemed the token before this failure, "+joinTokenSpent)
		}
		return enrolResult{}, err
	}
	ref, err := saveIssued(store, ctx, *material)
	if err != nil {
		return enrolResult{}, errcode.New(errcode.CredentialNotSaved).With(err, joinTokenSpent)
	}
	// A repeat enrolment gets a new enrolment value, and the serving process
	// resets the device's state when it claims it, so nothing here deletes
	// state a live server holds.
	storeEnrolledKeys(store, ref, material.DeviceKeys)
	fmt.Fprintf(os.Stderr, "\n  enrolled\n")
	printCredential(store, ref, material.Meta)
	res := enrolResult{Ref: ref}
	if material.Meta.Device != nil {
		res.Host = material.Meta.Device.Host
	}
	return res, nil
}

// purgeStore deletes the device credentials of home's store, the contents of
// its agent state directory and the team directories left empty, printing
// each deletion. It waits a bounded time for a running `identity renew`.
func purgeStore(home deviceHome) error {
	store := home.store
	removed, err := store.PurgeDevices(context.Background(), func() error {
		if err := home.state.Purge(); err != nil {
			return err
		}
		return removeEmptyTeamDirs(store.Root)
	})
	for _, d := range removed {
		fmt.Fprintf(os.Stderr, "  deleted %s\n", d)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "  emptied %s; other credentials in %s remain\n", home.state.Root, store.Root)
	return nil
}

func removeEmptyTeamDirs(root string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", root, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(root, e.Name())
		left, err := os.ReadDir(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if len(left) > 0 {
			continue
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

// keyFingerprint returns the SHA-256 of the leaf's public key as `sha256:<hex>`.
func keyFingerprint(certPEM []byte) (string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// printFingerprints prints the key fingerprint of each device whose
// credential this process can read: root, which owns the system store.
func printFingerprints(w io.Writer, devices []config.LocalDevice) {
	store, err := currentInvoker(false).store()
	if err != nil {
		return
	}
	for _, d := range devices {
		m, err := store.Load(d.Identity)
		if err != nil {
			continue
		}
		if fp, err := keyFingerprint(m.CertPEM); err == nil {
			fmt.Fprintf(w, "key        %s %s\n", d.Identity, fp)
		}
	}
}

// IsHiddenCommand reports whether name is a hidden command App.Run serves.
func IsHiddenCommand(name string) bool {
	return name == agentChildCommand || name == packageHookCommand || (name == installCommand && servesInstall) ||
		(name == upgradeCheckCommand && servesUpgradeCheck)
}
