package sessionhelper

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/localport/agent/internal/errcode"
)

// pamDir is the directory CheckPAMService reads; tests point it elsewhere.
var pamDir = "/etc/pam.d"

// CheckPAMService refuses with AG185 when service is not a regular file in
// /etc/pam.d. OpenPAM also reads /usr/local/etc/pam.d, which it does not
// check for ownership and an admin user often owns, so a service found only
// there counts as missing.
func CheckPAMService(service string) error {
	fi, err := os.Lstat(filepath.Join(pamDir, service))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errcode.New(errcode.PAMServiceMissing).With(nil, fmt.Sprintf("the PAM service %s is not defined in %s", service, pamDir))
	case err != nil:
		return errcode.New(errcode.PAMServiceMissing).With(err, "read the PAM configuration")
	case !fi.Mode().IsRegular():
		return errcode.New(errcode.PAMServiceMissing).With(nil, fmt.Sprintf("%s is not a regular file", filepath.Join(pamDir, service)))
	}
	return nil
}
