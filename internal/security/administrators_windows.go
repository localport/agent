package security

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// HoldsAdministrators reports whether token's account is in Administrators. A
// deny-only group counts: UAC leaves it in an administrator's unelevated token.
func HoldsAdministrators(token windows.Token) (bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, fmt.Errorf("the Administrators SID: %w", err)
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false, fmt.Errorf("read the token's groups: %w", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.Equals(admins) {
			return true, nil
		}
	}
	return false, nil
}
