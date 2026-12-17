package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// runLogin signs a person in with the OAuth device flow, which works over SSH,
// and stores a short-lived certificate that does not renew.
func runLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	apiURL := fs.String("api", "", "control plane base URL (default "+identity.DefaultAPIURL+")")
	fingerprint := fs.String("fingerprint", "", "team signing root fingerprint the answer must match (or "+teamFingerprintEnv+")")
	fs.Usage = usageLogin
	if err := fs.Parse(args); err != nil {
		return errcode.UsageError(err)
	}
	pin, err := teamFingerprint(*fingerprint)
	if err != nil {
		return err
	}

	client, err := identity.NewClient(resolveAPIURL(*apiURL))
	if err != nil {
		return err
	}
	store, err := currentInvoker(false).store()
	if err != nil {
		return err
	}
	// Checked before the one-time secret is spent, so a bad store directory
	// does not cost it.
	if err := store.EnsureRoot(); err != nil {
		return err
	}

	ctx, cancel := signalContext(nil)
	defer cancel()

	material, err := client.Login(ctx, func(p identity.LoginPrompt) {
		// stderr keeps stdout pipeable. The bare address and code serve a
		// browser on another device and let the user match the approval screen.
		fmt.Fprintf(os.Stderr, "\n  Open %s\n", p.VerificationURIComplete)
		fmt.Fprintf(os.Stderr, "  or go to %s and enter  %s\n\n", p.VerificationURI, p.UserCode)
		fmt.Fprintf(os.Stderr, "  Waiting for you to sign in...\n")
	}, identity.RootPins{Fingerprint: pin, FingerprintVar: fingerprintVar(*fingerprint), Store: store})
	if err != nil {
		return err
	}
	ref, err := store.SaveIssued(ctx, *material)
	if err != nil {
		return errcode.WithRemedy(errcode.New(errcode.CredentialNotKept).With(err, ""), "sign in again with localport login")
	}

	fmt.Fprintf(os.Stderr, "\n  signed in\n")
	printCredential(store, ref, material.Meta)
	if root, err := identity.ParseRootKey(material.Meta.SigningRoot); err == nil {
		fmt.Fprintf(os.Stderr, "  team root  %s (compare with the dashboard team settings)\n", identity.Pin(root))
	}
	fmt.Fprintf(os.Stderr, "  renews     never; run `localport login` again when it expires\n")
	fmt.Fprintf(os.Stderr, "\n  next: localport access <device>-<fleet>.<region>.localport.dev -L 5020:502\n")
	fmt.Fprintf(os.Stderr, "        one -L per port, <local>:<device>. The device's allowed ports are in the dashboard.\n")
	return nil
}

// teamFingerprintEnv sets the team signing root fingerprint for login and the
// CI workload identity when --fingerprint is not given.
const teamFingerprintEnv = "LOCALPORT_TEAM_FINGERPRINT"

// teamFingerprint returns the configured team fingerprint, flag before
// environment, lowercased; empty when neither is set.
func teamFingerprint(flagValue string) (string, error) {
	value := strings.ToLower(firstNonEmpty(flagValue, os.Getenv(teamFingerprintEnv)))
	if value != "" && !identity.ValidPin(value) {
		return "", errcode.InvalidArgf("the team fingerprint must be 64 hex digits (--fingerprint or %s)", teamFingerprintEnv)
	}
	return value, nil
}

// fingerprintVar names teamFingerprintEnv when it, not the flag, supplies
// the fingerprint; "" otherwise.
func fingerprintVar(flagValue string) string {
	if flagValue == "" && os.Getenv(teamFingerprintEnv) != "" {
		return teamFingerprintEnv
	}
	return ""
}

func usageLogin() {
	fmt.Fprint(os.Stderr, `Usage: localport login [flags]

Sign in and receive a short-lived client certificate for reaching devices.

Prints a link and a code to approve in any browser; the certificate is then
stored on this machine. Nothing is copied here first, so it works over SSH.

Flags:
  --fingerprint <hex>   team signing root fingerprint from the dashboard team
                        settings; the sign-in is refused unless the control
                        plane's root matches it (or `+teamFingerprintEnv+`)
  --api <url>           control plane base URL (advanced)

The first sign-in trusts the team signing root the control plane sends and
prints its fingerprint. Later sign-ins accept only that root or a rotation it
signed. Any other root is refused with its fingerprint: check it in the
dashboard team settings and accept it with --fingerprint <new>.

The certificate expires in hours. Run this again when it does.
For a machine that should renew itself, use `+"`localport setup`"+` instead.
`)
}
