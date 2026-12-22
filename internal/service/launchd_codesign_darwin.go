package service

import (
	"context"
	"fmt"
)

// releaseCertSHA1 is the SHA-1 fingerprint of the Localport release signing
// certificate, set by release builds (-ldflags -X). Empty in local and CI
// builds, whose bundles are ad-hoc signed and checked by identifier only.
var releaseCertSHA1 string

// codesignVerify strictly checks bundle's signature against the session app's codeRequirement.
func codesignVerify(ctx context.Context, bundle string) error {
	req, err := codeRequirement(AppBundleID, releaseCertSHA1)
	if err != nil {
		return err
	}
	if _, err := execRun(ctx, codesignPath, "--verify", "--strict", "-R="+req, bundle); err != nil {
		return errAppInvalid.With(err, fmt.Sprintf("%s is not signed by Localport", bundle))
	}
	return nil
}

// codesignIdentify strictly checks that bundle is signed as the session app, by any certificate.
func codesignIdentify(ctx context.Context, bundle string) error {
	req, err := codeRequirement(AppBundleID, "")
	if err != nil {
		return err
	}
	_, err = execRun(ctx, codesignPath, "--verify", "--strict", "-R="+req, bundle)
	return err
}

// VerifyCLI checks the signature of the CLI file at path, strictly, against
// the CLI's codeRequirement. A file still being written fails it.
func VerifyCLI(ctx context.Context, path string) error {
	req, err := codeRequirement(CLIIdentifier, releaseCertSHA1)
	if err != nil {
		return err
	}
	if _, err := execRun(ctx, codesignPath, "--verify", "--strict", "-R="+req, path); err != nil {
		return fmt.Errorf("%s is not a complete localport signed by Localport: %w", path, err)
	}
	return nil
}
