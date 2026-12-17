//go:build windows

package sessionhelper

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/testroot"
)

// TestRootPasswordLogon logs LOCALPORT_TEST_LOGIN, a local account, on with
// LOCALPORT_TEST_PASSWORD through the helper's password logon: the token is
// the account's, and a wrong password is an account refusal. CI creates the
// account with a generated password.
func TestRootPasswordLogon(t *testing.T) {
	name, password := os.Getenv("LOCALPORT_TEST_LOGIN"), os.Getenv("LOCALPORT_TEST_PASSWORD")
	if name == "" || password == "" {
		testroot.Require(t, "set LOCALPORT_TEST_LOGIN and LOCALPORT_TEST_PASSWORD to a local test account")
	}
	l, err := parseLogin(name)
	if err != nil {
		t.Fatal(err)
	}
	want, _, _, err := windows.LookupSID("", name)
	if err != nil {
		t.Fatal(err)
	}

	token, err := passwordLogonToken(l, []byte(password))
	if err != nil {
		t.Fatalf("password logon: %v", err)
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if !tu.User.Sid.Equals(want) {
		t.Fatalf("token user %s, want %s", tu.User.Sid, want)
	}
	// CI's test account is a standard user.
	if admin, err := holdsAdministrators(token); err != nil || admin {
		t.Fatalf("holdsAdministrators(%s) = %v, %v; want false", name, admin, err)
	}
	if code, err := rootLoginRefusal(token, name, false); err != nil {
		t.Fatalf("rootLoginRefusal(%s) = %s, %v; want the standard user admitted", name, code, err)
	}

	_, err = passwordLogonToken(l, []byte(password+"-wrong"))
	if !errors.Is(err, errAccount) || !errors.Is(err, windows.ERROR_LOGON_FAILURE) {
		t.Fatalf("wrong password = %v, want errAccount wrapping ERROR_LOGON_FAILURE", err)
	}
}

// holdsAdministrators agrees with whoami on this process's token, whose
// Administrators SID is enabled when elevated and deny-only when filtered.
func TestHoldsAdministratorsMatchesWhoami(t *testing.T) {
	out, err := exec.Command("whoami", "/groups", "/fo", "csv").Output()
	if err != nil {
		t.Fatalf("whoami: %v", err)
	}
	want := strings.Contains(string(out), `"S-1-5-32-544"`)
	got, err := holdsAdministrators(windows.GetCurrentProcessToken())
	if err != nil || got != want {
		t.Fatalf("holdsAdministrators = %v, %v; whoami lists Administrators: %v", got, err, want)
	}
}

// A password logon of LOCALPORT_TEST_ADMIN_LOGIN, a local Administrators
// member, is refused root_login_not_allowed unless allow_root_login is set.
// Its token is filtered unless the host turns remote UAC off, as GitHub's
// runners do.
func TestRootPasswordLogonOfAnAdministratorNeedsAllowRootLogin(t *testing.T) {
	name, password := os.Getenv("LOCALPORT_TEST_ADMIN_LOGIN"), os.Getenv("LOCALPORT_TEST_ADMIN_PASSWORD")
	if name == "" || password == "" {
		testroot.Require(t, "set LOCALPORT_TEST_ADMIN_LOGIN and LOCALPORT_TEST_ADMIN_PASSWORD to a local Administrators account")
	}
	l, err := parseLogin(name)
	if err != nil {
		t.Fatal(err)
	}
	token, err := passwordLogonToken(l, []byte(password))
	if err != nil {
		t.Fatalf("password logon: %v", err)
	}
	defer token.Close()
	if filters := remoteUACFilters(t); token.IsElevated() == filters {
		t.Fatalf("the password logon of an Administrators member: elevated %v, remote UAC filters %v", token.IsElevated(), filters)
	}
	req := launcher.HelperRequest{Kind: launcher.KindExec, Login: name, Command: "exit"}
	if _, got, code, err := admitLogon(req, token); code != launcher.CodeRootLoginNotAllowed || err == nil || got != 0 {
		t.Fatalf("an Administrators password logon: token %v, %q, %v; want refused %q", got, code, err, launcher.CodeRootLoginNotAllowed)
	}
	req.AllowRootLogin = true
	if _, got, code, err := admitLogon(req, token); err != nil || code != "" || got != token {
		t.Fatalf("with allow_root_login: token %v, %q, %v; want the token admitted", got, code, err)
	}
}

// A session whose inherited logon token holds Administrators (a copy of this
// elevated process's token; CI runs elevated) is refused
// root_login_not_allowed without allow_root_login and admitted with it.
func TestRootAdministratorsTokenNeedsAllowRootLogin(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		testroot.Require(t, "needs an elevated Administrator")
	}
	var own, token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &own); err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if err := windows.DuplicateTokenEx(own, windows.TOKEN_ALL_ACCESS, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	req := launcher.HelperRequest{Kind: launcher.KindExec, Login: "admin", Command: "exit"}
	if _, got, code, err := admitLogon(req, token); code != launcher.CodeRootLoginNotAllowed || err == nil || got != 0 {
		t.Fatalf("without allow_root_login: token %v, %q, %v; want refused %q", got, code, err, launcher.CodeRootLoginNotAllowed)
	}
	req.AllowRootLogin = true
	if _, got, code, err := admitLogon(req, token); err != nil || got != token {
		t.Fatalf("with allow_root_login: token %v, %q, %v; want the inherited token admitted", got, code, err)
	}
}

func TestParseLogin(t *testing.T) {
	for in, want := range map[string]login{
		"alice":              {User: "alice"},
		`CORP\alice`:         {User: "alice", Domain: "CORP"},
		"alice@corp.example": {User: "alice", UPN: "alice@corp.example"},
	} {
		got, err := parseLogin(in)
		if err != nil || got != want {
			t.Errorf("parseLogin(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{`\alice`, `CORP\`, `CORP\a\b`, `CORP\a@b`, "@corp", "alice@", "a@b@c"} {
		if _, err := parseLogin(bad); err == nil {
			t.Errorf("parseLogin(%q) must fail", bad)
		}
	}
	if !(login{User: "alice"}).local() || (login{User: "alice", UPN: "alice@corp"}).local() || !(login{User: "a", Domain: "."}).local() {
		t.Error("local() misclassifies a login")
	}
}

// A password logon zeroes the password on every path, a refusal included.
// The valid password reaches LogonUserW, which refuses the unknown account
// as an account refusal; the invalid one is refused before the call.
func TestPasswordLogonZeroesThePassword(t *testing.T) {
	for _, tc := range []struct {
		pw         []byte
		reachedAPI bool
	}{{[]byte("Not-the-password-1é"), true}, {[]byte("bad-\x00"), false}} {
		pw := tc.pw
		_, err := passwordLogonToken(login{User: "localport-no-such-user"}, pw)
		if !errors.Is(err, errAccount) {
			t.Errorf("logon with %d-byte password = %v, want errAccount", len(pw), err)
		}
		// Only a call that reached LogonUserW carries its error.
		if got := errors.Is(err, windows.ERROR_LOGON_FAILURE); got != tc.reachedAPI {
			t.Errorf("logon with %d-byte password = %v; reached LogonUserW %v, want %v", len(pw), err, got, tc.reachedAPI)
		}
		for _, b := range pw {
			if b != 0 {
				t.Fatalf("password not zeroed: %q", pw)
			}
		}
	}
}

// remoteUACFilters reports whether a local administrator's network logon gets
// a filtered token.
func remoteUACFilters(t *testing.T) bool {
	t.Helper()
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open the UAC policy key: %v", err)
	}
	defer k.Close()
	value := func(name string, missing uint64) uint64 {
		v, _, err := k.GetIntegerValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return missing
		}
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return v
	}
	return value("EnableLUA", 1) != 0 && value("LocalAccountTokenFilterPolicy", 0) != 1
}
