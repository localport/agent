//go:build cgo && ((pam && linux) || darwin)

package sessionhelper

import (
	"errors"
	"testing"
)

// withPAMLoad sets the process's libpam load result for the test.
func withPAMLoad(t *testing.T, err error) {
	t.Helper()
	prev := pamLoad
	t.Cleanup(func() { pamLoad = prev })
	pamLoad = func() error { return err }
}

// A login gets sshd's account checks when libpam did not load, and none of
// them when it did: PAM's account stack decides then.
func TestLoginAccountChecksRunOnlyWithoutPAM(t *testing.T) {
	refused := errors.New("refused by the account checks")
	check := func(account) error { return refused }
	a := account{Name: "someone", UID: 1000}

	withPAMLoad(t, errors.New("load libpam.so.0: not found"))
	if err := loginAccountChecks(a, check); !errors.Is(err, refused) {
		t.Fatalf("without libpam: %v, want the account checks' refusal", err)
	}
	if PAMAvailable() {
		t.Fatal("PAMAvailable is true although libpam did not load")
	}

	withPAMLoad(t, nil)
	if err := loginAccountChecks(a, check); err != nil {
		t.Fatalf("with libpam: %v, want PAM's account stack to decide", err)
	}
	if !PAMAvailable() {
		t.Fatal("PAMAvailable is false although libpam loaded")
	}
}
