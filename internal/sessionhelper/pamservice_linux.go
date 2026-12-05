package sessionhelper

import (
	"fmt"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/hostmode"
)

// pamRoot is the host root CheckPAMService reads; tests point it elsewhere.
var pamRoot = "/"

// CheckPAMService refuses with AG185 when Linux-PAM on this host would not
// find service: no file in a service directory (hostmode.PAMDirs), or, when
// neither directory exists, no /etc/pam.conf entry (hostmode.DefinesPAMService).
func CheckPAMService(service string) error {
	ok, err := hostmode.DefinesPAMService(pamRoot, service)
	if err != nil {
		return errcode.New(errcode.PAMServiceMissing).With(err, "read the PAM configuration")
	}
	if !ok {
		return errcode.New(errcode.PAMServiceMissing).With(nil, fmt.Sprintf("the PAM service %s is not defined in /etc/pam.d, /usr/lib/pam.d or /etc/pam.conf", service))
	}
	return nil
}
