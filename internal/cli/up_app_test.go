package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/service"
)

// appCheckingManager is a fakeManager with launchd's session app check.
type appCheckingManager struct {
	*fakeManager
	appErr  error
	checked int
}

func (m *appCheckingManager) CheckApp(context.Context) error {
	m.checked++
	return m.appErr
}

// up refuses an invalid session app before it spends the token or installs
// anything. service install makes the same check through prepareService.
func TestSessionAppIsCheckedBeforeTheSpend(t *testing.T) {
	refused := errcode.New(errcode.SessionAppInvalid)
	fake := &fakeManager{}
	asRoot(t, fake)
	m := &appCheckingManager{fakeManager: fake, appErr: refused}
	newServiceManager = func() (service.Manager, error) { return m, nil }
	calls := fakeEnrol(t, gw01)
	if err := runUp("test", upArgs); !errors.Is(err, refused) {
		t.Fatalf("up with a refused app = %v, want AG014", err)
	}
	if *calls != 0 || fake.installs != 0 {
		t.Fatalf("the join token was spent %d times, installs %d", *calls, fake.installs)
	}
	if m.checked != 1 {
		t.Fatalf("CheckApp ran %d times, want once", m.checked)
	}
}
