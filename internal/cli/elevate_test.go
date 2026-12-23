package cli

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/elevate"
	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/identity"
	"github.com/localport/agent/internal/service"
)

// fakeElevated is the hand-off of an elevated child.
type fakeElevated struct {
	channel bool
	// outputOnly is the Windows channel of a command without a token.
	outputOnly bool
	login      string
	hasLogin   bool
	admin      bool
	token      string
	tokenErr   error
	asked      int // calls of Token
}

func (f *fakeElevated) HasChannel() bool      { return f.channel }
func (f *fakeElevated) ExpectsToken() bool    { return f.channel && !f.outputOnly }
func (f *fakeElevated) Login() (string, bool) { return f.login, f.hasLogin }
func (f *fakeElevated) Administrator() bool   { return f.admin }
func (f *fakeElevated) Token() (string, error) {
	f.asked++
	return f.token, f.tokenErr
}

// setElevation runs the test as the elevated child with hand-off e.
func setElevation(t *testing.T, e elevatedChild) {
	t.Helper()
	prev := elevation
	t.Cleanup(func() { elevation = prev })
	elevation = e
}

// stubElevation makes each elevation return result and records its request.
func stubElevation(t *testing.T, result error) *[]elevate.Request {
	t.Helper()
	prev := runElevated
	t.Cleanup(func() { runElevated = prev })
	var reqs []elevate.Request
	runElevated = func(req elevate.Request) error {
		reqs = append(reqs, req)
		return result
	}
	return &reqs
}

// A non-root up <token> elevates without the token in argv: only the channel
// gets it. The API URL from the environment becomes a flag.
func TestUpElevatesWithTheTokenOffArgv(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	calls := fakeEnrol(t, gw01)
	cases := []struct {
		name    string
		args    []string
		env     map[string]string
		command []string
		token   string
	}{
		{name: "leading token, --api given",
			args:    []string{"lpj_lead", "--enable", "terminal", "--api", "https://a.example"},
			command: []string{"up", "--enable", "terminal", "--api", "https://a.example"}, token: "lpj_lead"},
		{name: "token after the flags, API from the environment",
			args: []string{"--enable", "terminal", "--rdp=false", "lpj_last"}, env: map[string]string{identity.APIURLEnv: "https://env.example"},
			command: []string{"up", "--api=https://env.example", "--enable", "terminal", "--rdp=false"}, token: "lpj_last"},
		{name: "token from the environment",
			args: []string{"--wait", "0"}, env: map[string]string{joinTokenEnv: "lpj_env", identity.APIURLEnv: "https://127.0.0.1:0"},
			command: []string{"up", "--api=https://127.0.0.1:0", "--wait", "0"}, token: "lpj_env"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(identity.APIURLEnv, "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			reqs := stubElevation(t, nil)
			if err := runUp("test", slices.Clone(tc.args)); err != nil {
				t.Fatal(err)
			}
			if len(*reqs) != 1 {
				t.Fatalf("elevated %d times; want once", len(*reqs))
			}
			req := (*reqs)[0]
			if !slices.Equal(req.Command, tc.command) || req.Token != tc.token {
				t.Fatalf("elevated %q with token %q; want %q with %q", req.Command, req.Token, tc.command, tc.token)
			}
			for _, a := range req.Command {
				if strings.Contains(a, tc.token) {
					t.Fatalf("the token is in the elevated argv %q", req.Command)
				}
			}
		})
	}
	if *calls != 0 {
		t.Fatalf("the unprivileged parent spent the token %d times", *calls)
	}
}

// Flag and token errors stop a non-root up before it asks for root.
func TestUpRefusesBeforeElevating(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	t.Setenv(joinTokenEnv, "")
	reqs := stubElevation(t, nil)
	for name, tc := range map[string]struct {
		args []string
		want error
		text string
	}{
		"--no-mux without --foreground": {[]string{"lpj_x", "--no-mux"}, nil, "--no-mux applies only to a device run in this terminal"},
		"not a token":                   {[]string{"gw-01", "--enable", "terminal"}, errNotJoinToken, ""},
		"no token":                      {[]string{"--enable", "terminal"}, errcode.New(errcode.JoinTokenRequired), ""},
		"token over 4 KiB":              {[]string{"lpj_" + strings.Repeat("a", elevate.MaxToken)}, errNotJoinToken, ""},
		"flag error":                    {[]string{"lpj_x", "--bogus"}, nil, "bogus"},
	} {
		err := runUp("test", tc.args)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(fmt.Sprint(err), tc.text) {
			t.Fatalf("%s: up = %v; want %v %q", name, err, tc.want, tc.text)
		}
	}
	if len(*reqs) != 0 {
		t.Fatalf("elevated %+v after a refusal", *reqs)
	}
}

// With no way to elevate, up exits with status 77 and the remedy names the
// elevated command and --foreground.
func TestElevationUnavailableExits77(t *testing.T) {
	asUnprivileged(t)
	t.Setenv(identity.HomeEnv, t.TempDir())
	stubElevation(t, errcode.New(errcode.ElevationUnavailable).With(nil, "no terminal"))
	err := runUp("test", []string{"lpj_x"})
	var exit *service.ExitError
	if !errors.As(err, &exit) || exit.Code != elevate.StatusUnavailable {
		t.Fatalf("up with no way to elevate = %v; want exit status %d", err, elevate.StatusUnavailable)
	}
	if text := errcode.Verbose(err); !strings.Contains(text, "--foreground") || !strings.Contains(text, elevatedCommand("up <join-token>")) {
		t.Fatalf("remedy %q does not name the elevated command and --foreground", text)
	}
}

// The elevated child of up <token> asks for the token only after its checks,
// right before the spend, and refuses a token in its own argv.
func TestElevatedUpTakesTheTokenAfterItsChecks(t *testing.T) {
	file := asRoot(t, &fakeManager{})
	args := []string{"--api", "https://127.0.0.1:1", "--wait", "0"}

	t.Run("spent", func(t *testing.T) {
		child := &fakeElevated{channel: true, token: "lpj_channel"}
		setElevation(t, child)
		fakeEnrol(t, gw01)
		var spent string
		prev := enrolDevice
		enrolDevice = func(c *identity.Client, ctx context.Context, token string, wait time.Duration, n identity.RetryNotice) (*identity.Material, error) {
			spent = token
			return prev(c, ctx, token, wait, n)
		}
		if err := runUp("test", slices.Clone(args)); err != nil {
			t.Fatal(err)
		}
		if child.asked != 1 || spent != "lpj_channel" {
			t.Fatalf("asked %d times, spent %q; want the channel token once", child.asked, spent)
		}
	})

	t.Run("not a token", func(t *testing.T) {
		setElevation(t, &fakeElevated{channel: true, token: "gw-01"})
		calls := fakeEnrol(t, gw01)
		if err := runUp("test", slices.Clone(args)); !errors.Is(err, errNotJoinToken) || *calls != 0 {
			t.Fatalf("channel token without the prefix = %v (%d spends); want %s and none", err, *calls, errcode.NotJoinToken)
		}
	})

	t.Run("token in argv", func(t *testing.T) {
		child := &fakeElevated{channel: true, token: "lpj_channel"}
		setElevation(t, child)
		if err := runUp("test", append([]string{"lpj_argv"}, args...)); !errors.Is(err, errcode.New(errcode.ElevationChannel)) || child.asked != 0 {
			t.Fatalf("elevated up with a token in argv = %v; want AG200 before the channel", err)
		}
	})

	t.Run("full config", func(t *testing.T) {
		local := &config.LocalConfig{}
		for i := range config.MaxDevices {
			local.Devices = append(local.Devices, config.LocalDevice{Identity: deviceRef(fmt.Sprintf("factory.gw-%02d", i))})
		}
		if err := config.WriteLocal(file, local, identity.Ref{}); err != nil {
			t.Fatal(err)
		}
		child := &fakeElevated{channel: true, token: "lpj_channel"}
		setElevation(t, child)
		calls := fakeEnrol(t, gw01)
		if err := runUp("test", slices.Clone(args)); !errors.Is(err, errcode.New(errcode.DeviceLimit)) {
			t.Fatalf("elevated up on a full config = %v; want %s", err, errcode.DeviceLimit)
		}
		if child.asked != 0 || *calls != 0 {
			t.Fatalf("a failed check asked for the token %d times and spent it %d times", child.asked, *calls)
		}
	})
}

// A Windows child has a channel for its output even when there is no token. up
// then resumes a device: it neither enrols nor asks for a token.
func TestElevatedResumeOnAnOutputOnlyChannel(t *testing.T) {
	pauseFixture(t)
	prev := pickerTTY
	t.Cleanup(func() { pickerTTY = prev })
	pickerTTY = func() bool { return false }
	child := &fakeElevated{channel: true, outputOnly: true}
	setElevation(t, child)
	calls := fakeEnrol(t, gw01)
	if err := runUp("test", []string{"gw-01"}); err != nil {
		t.Fatalf("elevated up gw-01 = %v; want it resumed", err)
	}
	// Two devices, none named, and no terminal to ask on.
	if err := runUp("test", nil); !errors.Is(err, errcode.New(errcode.DeviceNotNamed)) {
		t.Fatalf("elevated up = %v; want %s", err, errcode.DeviceNotNamed)
	}
	if child.asked != 0 || *calls != 0 {
		t.Fatalf("an output-only child asked for a token %d times and spent %d", child.asked, *calls)
	}
}

// The default login of an elevated child is the account that started it, never
// $SUDO_USER, root or the elevated account.
func TestElevatedDefaultLogin(t *testing.T) {
	asUnprivileged(t)
	privilegedProcess = func() bool { return true }
	t.Setenv("SUDO_USER", "mallory")

	setElevation(t, &fakeElevated{channel: true, login: "alice", hasLogin: true})
	who := currentInvoker(false)
	if got, err := who.defaultLogin(); err != nil || got != "alice" {
		t.Fatalf("default login = %q, %v; want the invoking alice", got, err)
	}

	for name, e := range map[string]*fakeElevated{
		"unconfirmed": {channel: true},
		"root":        {channel: true, login: "root", hasLogin: true},
	} {
		setElevation(t, e)
		who := currentInvoker(false)
		if got, err := who.defaultLogin(); !errors.Is(err, errNoDefaultLogin) {
			t.Fatalf("%s: default login = %q, %v; want %s", name, got, err, errcode.NoDefaultLogin)
		}
	}

	for _, admin := range []bool{true, false} {
		setElevation(t, &fakeElevated{channel: true, login: "alice", hasLogin: true, admin: admin})
		if got := currentInvoker(false).administrator; got != admin {
			t.Fatalf("administrator = %v; want the hand-off's %v", got, admin)
		}
	}

	// Without a channel, sudo's own variable names the login. Windows ignores it.
	setElevation(t, &fakeElevated{})
	if runtime.GOOS == "windows" {
		if got, _ := currentInvoker(false).defaultLogin(); got == "mallory" {
			t.Fatal("default login without a channel came from $SUDO_USER on Windows")
		}
		return
	}
	if got, err := currentInvoker(false).defaultLogin(); err != nil || got != "mallory" {
		t.Fatalf("default login without a channel = %q, %v; want $SUDO_USER", got, err)
	}
}

func TestCheckElevatedCommand(t *testing.T) {
	for _, ok := range [][]string{{"up"}, {"down", "--all"}, {"service", "install"}, {"--verbose", "up"}, {"-verbose", "up"}} {
		if err := checkElevatedCommand(ok); err != nil {
			t.Fatalf("%q = %v", ok, err)
		}
	}
	// Only -verbose and --verbose are the flag, here as in dispatch.
	for _, bad := range [][]string{nil, {"--verbose"}, {"verbose", "up"}, {"---verbose", "up"}, {"identity", "remove"}, {"run"}, {"set"}, {"__agent"}} {
		if err := checkElevatedCommand(bad); !errors.Is(err, errcode.New(errcode.ElevationChannel)) {
			t.Fatalf("%q = %v; want AG200", bad, err)
		}
	}
}
