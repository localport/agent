package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

type fakeAccounts struct {
	uid, gid int
	found    bool
	err      error
}

func (f *fakeAccounts) lookup(string) (int, int, bool, error) { return f.uid, f.gid, f.found, f.err }

// skipShapeCheck makes ensureAccount accept any account until the test ends;
// the shape check has tests of its own (account_darwin_test.go).
func skipShapeCheck(t *testing.T) {
	prev := checkShape
	checkShape = func(context.Context, runner, systemAccount, Account) error { return nil }
	t.Cleanup(func() { checkShape = prev })
}

func TestEnsureAccountCreatesOnlyWhenMissing(t *testing.T) {
	skipShapeCheck(t)
	db := &fakeAccounts{uid: 990, gid: 990, found: true}
	created := false
	run := func(context.Context, string, ...string) (string, error) { created = true; return "", nil }
	acct, err := ensureAccount(context.Background(), run, db, agentAccount, "")
	if err != nil || acct != (Account{UID: 990, GID: 990}) || created {
		t.Fatalf("existing account: %v, %v, created %v", acct, err, created)
	}

	db.err = errors.New("nss down")
	if _, err := ensureAccount(context.Background(), run, db, agentAccount, ""); err == nil {
		t.Fatal("a lookup failure was ignored")
	}
}

// ensureAccount refuses the account the shape check refuses, whether it
// found the account or created it, and returns no ids with the refusal.
func TestEnsureAccountRunsTheShapeCheck(t *testing.T) {
	unsafe := errcode.New(errcode.SystemAccountUnsafe).With(nil, "it is a member of staff")
	prev := checkShape
	var checked []Account
	checkShape = func(_ context.Context, _ runner, _ systemAccount, acct Account) error {
		checked = append(checked, acct)
		return unsafe
	}
	t.Cleanup(func() { checkShape = prev })
	run := func(context.Context, string, ...string) (string, error) { return "", nil }
	for name, db := range map[string]accounts{
		"found":   &fakeAccounts{uid: 460, gid: 460, found: true},
		"created": &seqAccounts{found: []bool{false, true}},
	} {
		checked = nil
		acct, err := ensureAccount(context.Background(), run, db, agentAccount, "")
		if !errors.Is(err, unsafe) || acct != (Account{}) || len(checked) != 1 {
			t.Errorf("%s: ensureAccount = %v, %v after %d checks, want the AG147 refusal after one", name, acct, err, len(checked))
		}
	}
}

// CheckSessionAccount checks the session account with its own rule (no
// group but its own), refuses what that check refuses, creates nothing, and
// treats a password it could not check as a failure.
func TestCheckSessionAccountRunsTheSessionRule(t *testing.T) {
	prev := checkShape
	t.Cleanup(func() { checkShape = prev })
	run := func(context.Context, string, ...string) (string, error) {
		t.Fatal("CheckSessionAccount ran a command")
		return "", nil
	}
	db := &fakeAccounts{uid: 461, gid: 461, found: true}
	unsafe := errcode.New(errcode.SystemAccountUnsafe).With(nil, SessionAccount+": it is a member of wheel")
	for name, tc := range map[string]struct {
		shape error
		want  error
	}{
		"own group only":       {nil, nil},
		"another group":        {unsafe, unsafe},
		"password not checked": {ErrPasswordUnchecked, ErrPasswordUnchecked},
	} {
		var checked []systemAccount
		checkShape = func(_ context.Context, _ runner, sa systemAccount, _ Account) error {
			checked = append(checked, sa)
			return tc.shape
		}
		acct, err := checkSessionAccount(context.Background(), run, db)
		if len(checked) != 1 || checked[0] != sessionAccount {
			t.Fatalf("%s: checked %v, want the session account's rule once", name, checked)
		}
		if tc.want == nil {
			if err != nil || acct != (Account{UID: 461, GID: 461}) {
				t.Errorf("%s: %v, %v", name, acct, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) || acct != (Account{}) {
			t.Errorf("%s: %v, %v; want %v and no ids", name, acct, err, tc.want)
		}
	}
	_, err := checkSessionAccount(context.Background(), run, &fakeAccounts{})
	wantCode(t, err, errcode.AccountMissing)
}

// seqAccounts answers each lookup from found in turn, repeating the last.
type seqAccounts struct{ found []bool }

func (s *seqAccounts) lookup(string) (int, int, bool, error) {
	f := s.found[0]
	if len(s.found) > 1 {
		s.found = s.found[1:]
	}
	return 990, 990, f, nil
}

// A create that fails because a concurrent installer created the account
// first returns that account; a create failure with the account still
// missing is the create's error.
func TestEnsureAccountAfterAConcurrentCreate(t *testing.T) {
	skipShapeCheck(t)
	exists := errors.New("the user already exists")
	run := func(context.Context, string, ...string) (string, error) { return "", exists }
	acct, err := ensureAccount(context.Background(), run, &seqAccounts{found: []bool{false, true}}, agentAccount, "")
	if err != nil || acct != (Account{UID: 990, GID: 990}) {
		t.Fatalf("raced create = %v, %v, want the account the other installer created", acct, err)
	}
	if _, err := ensureAccount(context.Background(), run, &seqAccounts{found: []bool{false}}, agentAccount, ""); err == nil {
		t.Fatal("a failed create with no account was accepted")
	}
}

// The packages' sysusers.d lines and postinstall fallback define the
// accounts and group createAccount and createGroup create on Linux: same
// names, descriptions, home and nologin shell.
func TestPackagedAccountsMatchCreateAccount(t *testing.T) {
	if runtime.GOOS == "linux" && (AgentAccount != "localport" || SessionAccount != "localport-session" || StatusGroup != "localport-status") {
		t.Fatalf("Linux names = %q, %q, %q", AgentAccount, SessionAccount, StatusGroup)
	}
	const agent, session, status = "localport", "localport-session", "localport-status"
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "nfpm", "sysusers.conf"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		fmt.Sprintf("u %s - %q %s -", agent, agentAccount.description, accountHome),
		fmt.Sprintf("u %s - %q %s -", session, sessionAccount.description, accountHome),
		"g " + status + " -",
	}
	var got []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			got = append(got, strings.Join(strings.Fields(line), " "))
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sysusers.conf directives = %q, want %q", got, want)
	}
	post, err := os.ReadFile(filepath.Join("..", "..", "packaging", "nfpm", "postinstall.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, fallback := range []string{
		"--home-dir " + accountHome + ` \`,
		`--comment "$2" "$1"`,
		"-h " + accountHome + ` -s "$nologin"`,
		`-g "$2" "$1"`,
		`account ` + agent + ` "` + agentAccount.description + `"`,
		`account ` + session + ` "` + sessionAccount.description + `"`,
		`group ` + status,
	} {
		if !strings.Contains(string(post), fallback) {
			t.Errorf("postinstall.sh lacks %q", fallback)
		}
	}
	mk, err := os.ReadFile(filepath.Join("..", "..", "packaging", "openwrt", "localport", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if line := "USERID:=" + agent + ":" + agent + " " + session + ":" + session + " :" + status; !strings.Contains(string(mk), line) {
		t.Errorf("the OpenWrt Makefile lacks %q", line)
	}
}

func TestAccountTool(t *testing.T) {
	has := func(paths ...string) func(string) bool {
		return func(p string) bool { return slices.Contains(paths, p) }
	}
	if tool, shadow := accountTool(has("/usr/sbin/useradd", "/usr/sbin/adduser")); tool != "/usr/sbin/useradd" || !shadow {
		t.Errorf("shadow host: %q, %v", tool, shadow)
	}
	if tool, shadow := accountTool(has("/usr/sbin/adduser")); tool != "/usr/sbin/adduser" || shadow {
		t.Errorf("BusyBox host: %q, %v", tool, shadow)
	}
	if tool, _ := accountTool(has()); tool != "" {
		t.Errorf("no tool: %q", tool)
	}
	if got := nologin(has("/sbin/nologin")); got != "/sbin/nologin" {
		t.Errorf("nologin = %q", got)
	}
	if got := nologin(has()); got != "/bin/false" {
		t.Errorf("nologin fallback = %q", got)
	}
}

func TestCommandsFor(t *testing.T) {
	for _, sa := range []systemAccount{agentAccount, sessionAccount} {
		group, usr := commandsFor("/usr/sbin/useradd", true, false, "/usr/sbin/nologin", sa)
		if !slices.Equal(group, []string{"/usr/sbin/groupadd", "--system", sa.name}) {
			t.Errorf("%s: groupadd = %q", sa.name, group)
		}
		if !slices.Equal(usr, []string{"/usr/sbin/useradd", "--system", "--gid", sa.name, "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--comment", sa.description, sa.name}) {
			t.Errorf("%s: useradd = %q", sa.name, usr)
		}
		group, usr = commandsFor("/usr/sbin/adduser", false, true, "/sbin/nologin", sa)
		if group != nil {
			t.Errorf("%s: addgroup ran for an existing group: %q", sa.name, group)
		}
		if !slices.Equal(usr, []string{"/usr/sbin/adduser", "-S", "-D", "-H", "-h", "/nonexistent", "-s", "/sbin/nologin", "-G", sa.name, "-g", sa.description, sa.name}) {
			t.Errorf("%s: adduser = %q", sa.name, usr)
		}
	}
	if got := groupCommandFor("/usr/sbin/adduser", false, StatusGroup); !slices.Equal(got, []string{"/usr/sbin/addgroup", "-S", StatusGroup}) {
		t.Errorf("addgroup = %q", got)
	}
}

func TestDeleteCommandsFor(t *testing.T) {
	got := deleteCommandsFor("/usr/sbin/useradd", true, SessionAccount)
	if want := [][]string{{"/usr/sbin/userdel", SessionAccount}, {"/usr/sbin/groupdel", SessionAccount}}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("shadow: %q", got)
	}
	got = deleteCommandsFor("/usr/sbin/adduser", false, AgentAccount)
	if want := [][]string{{"/usr/sbin/deluser", AgentAccount}, {"/usr/sbin/delgroup", AgentAccount}}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("BusyBox: %q", got)
	}
	if got := deleteGroupCommandFor("/usr/sbin/useradd", true, StatusGroup); !slices.Equal(got, []string{"/usr/sbin/groupdel", StatusGroup}) {
		t.Errorf("groupdel = %q", got)
	}
}

// fakeGroups answers each group lookup from found in turn, repeating the last.
type fakeGroups struct {
	found []bool
	err   error
}

func (f *fakeGroups) lookupGroup(string) (int, bool, error) {
	g := f.found[0]
	if len(f.found) > 1 {
		f.found = f.found[1:]
	}
	return 4242, g, f.err
}

// ensureGroup creates the group only when missing, accepts one a concurrent
// installer created, and refuses a create that left no group.
func TestEnsureGroup(t *testing.T) {
	var ran []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		ran = append(ran, name)
		return "", nil
	}
	if gid, err := ensureGroup(context.Background(), run, &fakeGroups{found: []bool{true}}, StatusGroup); err != nil || gid != 4242 || ran != nil {
		t.Fatalf("existing group = %d, %v, ran %q", gid, err, ran)
	}
	if _, err := ensureGroup(context.Background(), run, &fakeGroups{found: []bool{true}, err: errors.New("nss down")}, StatusGroup); err == nil {
		t.Fatal("a lookup failure was ignored")
	}
	if runtime.GOOS == "windows" {
		return
	}
	failing := func(context.Context, string, ...string) (string, error) { return "", errors.New("exists") }
	if gid, err := ensureGroup(context.Background(), failing, &fakeGroups{found: []bool{false, true}}, StatusGroup); err != nil || gid != 4242 {
		t.Fatalf("raced create = %d, %v, want the group the other installer created", gid, err)
	}
	if _, err := ensureGroup(context.Background(), failing, &fakeGroups{found: []bool{false}}, StatusGroup); err == nil {
		t.Fatal("a failed create with no group was accepted")
	}
}
