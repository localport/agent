package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
)

// hangupSentinelToken is a join token no up system log record may hold.
const hangupSentinelToken = "lpj_hangup-sentinel"

// recordSystemLog captures the system log records of the test's commands.
func recordSystemLog(t *testing.T) *[]string {
	t.Helper()
	var lines []string
	systemLog = func(_ bool, line string) { lines = append(lines, line) }
	return &lines
}

// A hangup-safe command records its outcome only when it runs as root: a
// non-root run, and a root run refused at its flags, leave no record.
func TestHangupSafeCommandsLogOnlyAsRoot(t *testing.T) {
	for _, c := range []struct {
		name string
		root bool
		run  func() error
		want []string
	}{
		{name: "non-root service install", run: func() error { return runService("test", []string{"install"}) }},
		{name: "non-root service uninstall", run: func() error { return runService("test", []string{"uninstall"}) }},
		{name: "set flag error", root: true, run: func() error { return runSet([]string{"factory.gw-01", "--bogus"}) }},
		{name: "service flag error", root: true, run: func() error { return runService("test", []string{"uninstall", "--bogus"}) }},
		{name: "root service install", root: true, run: func() error { return runService("test", []string{"install"}) }, want: []string{"localport service install: failed: "}},
	} {
		t.Run(c.name, func(t *testing.T) {
			asRoot(t, &fakeManager{})
			if !c.root {
				privilegedProcess = func() bool { return false }
			}
			lines := recordSystemLog(t)
			if err := c.run(); err == nil {
				t.Fatal("the command succeeded, want a refusal")
			}
			if len(*lines) != len(c.want) {
				t.Fatalf("system log %q, want %d records", *lines, len(c.want))
			}
			for i, prefix := range c.want {
				if !strings.HasPrefix((*lines)[i], prefix) {
					t.Fatalf("system log %q, want %q first", (*lines)[i], prefix)
				}
			}
		})
	}
}

// A record holds no control character from the arguments or the cause, so
// neither can forge another log line or a terminal escape.
func TestOutcomeRecordIsSanitized(t *testing.T) {
	lines := recordSystemLog(t)
	t.Cleanup(func() { systemLog = writeSystemLog })
	logOutcome([]string{"set", "gw\nlocalport up: completed"}, errors.New("bad\x1b[2J\rvalue"), true)
	if len(*lines) != 1 || strings.ContainsAny((*lines)[0], "\n\r\x1b") {
		t.Fatalf("system log %q, want one record without control characters", *lines)
	}
}

// The record carries the remedy on the same line: after a hangup the journal
// is the only place the user reads how to finish the command.
func TestOutcomeRecordCarriesTheRemedy(t *testing.T) {
	lines := recordSystemLog(t)
	t.Cleanup(func() { systemLog = writeSystemLog })
	const remedy = "restart the device service, then run localport identity remove gw01 again"
	logOutcome([]string{"identity", "remove", "gw01"}, errcode.WithRemedy(errors.New("gw01 still has an open session"), remedy), true)
	want := "localport identity remove gw01: failed: gw01 still has an open session; " + remedy
	if len(*lines) != 1 || (*lines)[0] != want {
		t.Fatalf("system log %q, want %q", *lines, want)
	}
}

// The record of a failed privileged up names only the command and outcome,
// never the join token or the error text, which can quote the arguments.
func TestUpRecordHoldsNoArgument(t *testing.T) {
	asRoot(t, &fakeManager{})
	lines := recordSystemLog(t)
	fakeEnrol(t, deviceRef("factory.gw-01"))
	enrolDevice = func(_ *identity.Client, _ context.Context, token string, _ time.Duration, _ identity.RetryNotice) (*identity.Material, error) {
		return nil, errors.New("refused " + token)
	}
	if err := runUp("test", append([]string{hangupSentinelToken, "--logins", "root"}, upArgs[1:]...)); err == nil {
		t.Fatal("up succeeded, want the enrolment failure")
	}
	if len(*lines) != 1 || (*lines)[0] != "localport up: failed" {
		t.Fatalf("system log %q, want only %q", *lines, "localport up: failed")
	}
}
