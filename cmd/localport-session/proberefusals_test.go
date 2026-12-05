//go:build cgo && (linux || darwin)

package main

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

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

	for goos, services := range map[string][]string{
		"linux":  {launcher.PAMService},
		"darwin": {launcher.PAMService, launcher.PAMSessionAccountService},
	} {
		checked = nil
		got := probeRefusals(goos, true, checkPAM, accountUnsafe)
		var want []launcher.ProbeRefusal
		for range services {
			want = append(want, launcher.ProbeRefusal{Code: launcher.CodePAMServiceMissing, Detail: missing.Error()})
		}
		want = append(want, launcher.ProbeRefusal{Code: launcher.CodeSessionAccountUnsafe, Detail: unsafe.Error()})
		if !reflect.DeepEqual(got, want) || !slices.Equal(checked, services) {
			t.Errorf("%s: refusals %v checking %v, want %v checking %v", goos, got, checked, want, services)
		}
	}

	checked = nil
	if got := probeRefusals("linux", false, checkPAM, accountOK); got != nil || checked != nil {
		t.Fatalf("without PAM: refusals %v checking %v, want none", got, checked)
	}
	if got := probeRefusals("linux", true, func(string) error { return nil }, accountOK); got != nil {
		t.Fatalf("all defined: refusals %v, want none", got)
	}
}

// Host mode and hosts without libpam get no PAM service check: host mode
// opens the host's own service, and no PAM means no fallback to refuse.
func TestPAMServiceCheckOnlyOnHostInstallsWithPAM(t *testing.T) {
	if pamServiceCheck(true, false) == nil {
		t.Fatal("a host install with PAM has no PAM service check")
	}
	if pamServiceCheck(true, true) != nil || pamServiceCheck(false, false) != nil {
		t.Fatal("host mode or a host without PAM has a PAM service check")
	}
}
