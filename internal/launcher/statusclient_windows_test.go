//go:build windows

package launcher

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/security"
)

// The status client trusts a pipe owned by SYSTEM or Administrators whose
// allow entries name only SYSTEM, Administrators and the device service.
func TestCheckStatusPipe(t *testing.T) {
	service := security.ServiceSID(security.WindowsServiceName)
	other := security.ServiceSID("another-service")
	for _, c := range []struct {
		name, sddl string
		ok         bool
	}{
		{"the launcher's descriptor", "O:SYD:P(A;;GA;;;SY)(A;;0x12008b;;;BA)(A;;0x12008b;;;" + service + ")", true},
		{"administrators owner", "O:BAD:P(A;;GA;;;SY)(A;;0x12008b;;;BA)(A;;0x12008b;;;" + service + ")", true},
		{"owned by the device service", "O:" + service + "D:P(A;;GA;;;SY)", false},
		{"owned by a user", "O:S-1-5-21-1-2-3-1001D:P(A;;GA;;;SY)", false},
		{"grants everyone", "O:SYD:P(A;;GA;;;SY)(A;;0x120081;;;WD)", false},
		{"grants a user", "O:SYD:P(A;;GA;;;SY)(A;;0x120081;;;S-1-5-21-1-2-3-1001)", false},
		{"grants another service", "O:SYD:P(A;;GA;;;SY)(A;;0x12008b;;;" + other + ")", false},
		{"no DACL", "O:SY", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(c.sddl)
			if err != nil {
				t.Fatal(err)
			}
			err = checkStatusPipe(sd)
			if c.ok && err != nil {
				t.Fatalf("checkStatusPipe = %v, want nil", err)
			}
			if !c.ok && !errors.Is(err, ErrStatusUntrusted) {
				t.Fatalf("checkStatusPipe = %v, want ErrStatusUntrusted", err)
			}
		})
	}
}

// The control pipe check trusts SYSTEM and Administrators only: a grant to
// the device service, which the status pipe admits, is refused there.
func TestCheckControlPipeRefusesTheDeviceService(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;" + security.ServiceSID(security.WindowsServiceName) + ")")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAdminPipe(sd, ErrControlUntrusted); !errors.Is(err, ErrControlUntrusted) {
		t.Fatalf("checkAdminPipe = %v, want ErrControlUntrusted", err)
	}
}
