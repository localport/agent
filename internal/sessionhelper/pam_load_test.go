//go:build cgo && ((pam && linux) || darwin)

package sessionhelper

import (
	"errors"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// withPAMLoad sets the process's libpam load result for the test.
func withPAMLoad(t *testing.T, err error) {
	t.Helper()
	prev := pamLoad
	t.Cleanup(func() { pamLoad = prev })
	pamLoad = func() error { return err }
}

// A helper whose libpam did not load refuses the session on a host with a PAM
// configuration (AG191) or one it cannot read (AG195), and serves it on a
// host without one; a loaded libpam never refuses.
func TestPAMLoadFailureRefusesOnAPAMHost(t *testing.T) {
	host := func(ok bool, err error) func(string) (bool, error) {
		return func(string) (bool, error) { return ok, err }
	}
	unreadable := errcode.New(errcode.PAMConfigUnreadable).With(errors.New("permission denied"), "")
	withPAMLoad(t, errors.New("load libpam.so.0: not found"))
	if err := pamLoadRefusal(host(true, nil)); !hasCode(err, errcode.PAMUnavailable) {
		t.Fatalf("PAM host without libpam: %v, want AG191", err)
	}
	if err := pamLoadRefusal(host(false, unreadable)); !hasCode(err, errcode.PAMConfigUnreadable) {
		t.Fatalf("unreadable PAM configuration without libpam: %v, want AG195", err)
	}
	if err := pamLoadRefusal(host(false, nil)); err != nil {
		t.Fatalf("host without PAM: %v, want the session served with the account checks", err)
	}
	withPAMLoad(t, nil)
	if err := pamLoadRefusal(host(true, nil)); err != nil {
		t.Fatalf("libpam loaded: %v", err)
	}
}

func hasCode(err error, code errcode.Code) bool {
	c, ok := errors.AsType[*errcode.Error](err)
	return ok && c.Code == code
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
