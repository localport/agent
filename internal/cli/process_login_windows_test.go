//go:build windows

package cli

import (
	"testing"

	"golang.org/x/sys/windows"
)

// Every spelling a session accepts for this account matches it. Another account
// and an unknown name do not.
func TestSameAccount(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name, domain, _, err := user.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	host, err := windows.ComputerName()
	if err != nil {
		t.Fatal(err)
	}
	if domain != host {
		t.Skipf("%s\\%s is not a local account", domain, name)
	}
	for _, login := range []string{name, `.\` + name, host + `\` + name} {
		if !sameAccount(login, name) {
			t.Errorf("sameAccount(%q, %q) = false", login, name)
		}
	}
	for _, login := range []string{"Guest", "localport-no-such-account"} {
		if sameAccount(login, name) {
			t.Errorf("sameAccount(%q, %q) = true", login, name)
		}
	}
}
