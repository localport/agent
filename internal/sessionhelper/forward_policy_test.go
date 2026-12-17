package sessionhelper

import (
	"os"
	"slices"
	"testing"
)

// The helper sets the forward server's permit_open over any login variable
// of the name, and the server reads its policy only from it: no arguments,
// and an absent variable refuses to serve.
func TestForwardServerPolicyFromTheEnvironment(t *testing.T) {
	env := forwardServerEnv([]string{"HOME=/home/pi", "LOCALPORT_PERMIT_OPEN=*:*", "localport_full_disk_access=granted"}, []string{"db.internal:5432", "*:443"}, "denied")
	if want := []string{"HOME=/home/pi", "LOCALPORT_PERMIT_OPEN=db.internal:5432,*:443", "LOCALPORT_FULL_DISK_ACCESS=denied"}; !slices.Equal(env, want) {
		t.Fatalf("forwardServerEnv = %q, want %q", env, want)
	}
	if env := forwardServerEnv(nil, nil, ""); !slices.Equal(env, []string{"LOCALPORT_PERMIT_OPEN=", "LOCALPORT_FULL_DISK_ACCESS="}) {
		t.Fatalf("forwardServerEnv without entries = %q", env)
	}

	t.Setenv(PermitOpenEnvVar, "db.internal:5432,*:443")
	policy, err := forwardServerPolicy(nil)
	if err != nil || !slices.Equal(policy.Strings(), []string{"db.internal:5432", "*:443"}) {
		t.Fatalf("forwardServerPolicy = %v, %v", policy, err)
	}
	if _, err := forwardServerPolicy([]string{"*:*"}); err == nil {
		t.Fatal("forwardServerPolicy took an argument")
	}
	t.Setenv(PermitOpenEnvVar, "")
	if policy, err := forwardServerPolicy(nil); err != nil || policy != nil {
		t.Fatalf("empty variable = %v, %v; want the default policy", policy, err)
	}
	t.Setenv(PermitOpenEnvVar, "not an entry")
	if _, err := forwardServerPolicy(nil); err == nil {
		t.Fatal("forwardServerPolicy accepted a malformed entry")
	}
}

func TestForwardServerPolicyAbsentRefuses(t *testing.T) {
	t.Setenv(PermitOpenEnvVar, "") // restores the variable after the test
	if err := os.Unsetenv(PermitOpenEnvVar); err != nil {
		t.Fatal(err)
	}
	if _, err := forwardServerPolicy(nil); err == nil {
		t.Fatal("a forward server without the variable would serve")
	}
}
