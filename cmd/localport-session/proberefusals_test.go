//go:build cgo && (linux || darwin)

package main

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/launcher"
)

// The probe names each missing PAM service sessions run (both macOS
// services, the one Linux service) and an unsafe session account; with no
// PAM it checks no service.
func TestProbeRefusals(t *testing.T) {
	missing := errors.New("missing [AG185]")
	unsafe := errors.New("member of wheel [AG147]")
	var checked []string
	checkPAM := func(s string) error { checked = append(checked, s); return missing }
	accountOK := func(context.Context) error { return nil }
	accountUnsafe := func(context.Context) error { return unsafe }

	for goos, c := range map[string]struct{ services, scopes []string }{
		"linux":  {[]string{launcher.PAMService}, []string{launcher.RefusalScopeAll}},
		"darwin": {[]string{launcher.PAMService, launcher.PAMSessionAccountService}, []string{launcher.RefusalScopeLogin, launcher.RefusalScopeSessionAccount}},
	} {
		services := c.services
		checked = nil
		got := probeRefusals(goos, true, nil, checkPAM, accountUnsafe)
		var want []launcher.ProbeRefusal
		for _, scope := range c.scopes {
			want = append(want, launcher.ProbeRefusal{Code: launcher.CodePAMServiceMissing, Scope: scope, Detail: missing.Error()})
		}
		want = append(want, launcher.ProbeRefusal{Code: launcher.CodeSessionAccountUnsafe, Scope: launcher.RefusalScopeSessionAccount, Detail: unsafe.Error()})
		if !reflect.DeepEqual(got, want) || !slices.Equal(checked, services) {
			t.Errorf("%s: refusals %v checking %v, want %v checking %v", goos, got, checked, want, services)
		}
	}

	checked = nil
	if got := probeRefusals("linux", false, nil, checkPAM, accountOK); got != nil || checked != nil {
		t.Fatalf("without PAM: refusals %v checking %v, want none", got, checked)
	}
	if got := probeRefusals("linux", true, nil, func(string) error { return nil }, accountOK); got != nil {
		t.Fatalf("all defined: refusals %v, want none", got)
	}
}

// Host mode and hosts without libpam get no PAM service check: host mode
// opens the host's own service, and no PAM means no fallback to refuse.
func TestPAMServiceCheckOnlyOnHostInstallsWithPAM(t *testing.T) {
	if pamServiceCheck(true, false, nil) == nil {
		t.Fatal("a host install with PAM has no PAM service check")
	}
	if pamServiceCheck(true, true, nil) != nil || pamServiceCheck(false, false, nil) != nil {
		t.Fatal("host mode or a host without PAM has a PAM service check")
	}
}

// A host with a PAM configuration where libpam does not load refuses every
// session pam_unavailable (AG191), in the check and the probe; a host without
// a PAM configuration, or with libpam, is not refused.
func TestPAMUnavailableRefusesEverySession(t *testing.T) {
	if pamUnavailable(true, true, nil) != nil || pamUnavailable(false, false, errors.New("no libpam")) != nil {
		t.Fatal("libpam loads, or the host has no PAM configuration, yet sessions are refused")
	}
	unavailable := pamUnavailable(false, true, errors.New("libpam.so.0: cannot open shared object file"))
	if c, ok := errors.AsType[*errcode.Error](unavailable); !ok || c.Code != errcode.PAMUnavailable {
		t.Fatalf("pamUnavailable = %v, want AG191", unavailable)
	}
	check := pamServiceCheck(false, false, unavailable)
	if check == nil {
		t.Fatal("a PAM host without libpam has no session check")
	}
	if code := launcher.CodeOf(check(launcher.PAMService)); code != launcher.CodePAMUnavailable {
		t.Fatalf("session check refusal %q, want %s", code, launcher.CodePAMUnavailable)
	}
	got := probeRefusals("linux", false, unavailable, func(string) error { return nil }, func(context.Context) error { return nil })
	want := []launcher.ProbeRefusal{{Code: launcher.CodePAMUnavailable, Scope: launcher.RefusalScopeAll, Detail: unavailable.Error()}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probe refusals %v, want %v", got, want)
	}
}

// An unreadable PAM configuration (AG195) refuses every session
// pam_config_unreadable, in the check and the probe.
func TestPAMConfigUnreadableRefusesEverySession(t *testing.T) {
	unreadable := errcode.New(errcode.PAMConfigUnreadable).With(errors.New("permission denied"), "look up /etc/pam.d")
	check := pamServiceCheck(true, false, unreadable)
	if code := launcher.CodeOf(check(launcher.PAMService)); code != launcher.CodePAMConfigUnreadable {
		t.Fatalf("session check refusal %q, want %s", code, launcher.CodePAMConfigUnreadable)
	}
	got := probeRefusals("linux", true, unreadable, func(string) error { return nil }, func(context.Context) error { return nil })
	want := []launcher.ProbeRefusal{{Code: launcher.CodePAMConfigUnreadable, Scope: launcher.RefusalScopeAll, Detail: unreadable.Error()}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probe refusals %v, want %v", got, want)
	}
}
