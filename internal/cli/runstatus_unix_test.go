//go:build !windows

package cli

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/launcher"
)

// brokerTo serves a per-run launcher's broker in process, with BrokerStatus
// as given, and returns the child's launcher client.
func brokerTo(t *testing.T, brokerStatus bool) launcher.Client {
	t.Helper()
	parent, child, err := launcher.NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	s := &launcher.Server{
		LoadConfig:   func() (*config.LocalConfig, error) { return &config.LocalConfig{}, nil },
		Probe:        func() launcher.Probe { return launcher.Probe{PAM: true} },
		BrokerStatus: brokerStatus,
		Log:          t.Logf,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.ServeBroker(ctx, parent)
	}()
	b, err := launcher.BrokerOn(child)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return b.Client()
}

// The agent child publishes through the broker when the run's launcher
// serves the status endpoint, and to the installed launcher when the run's
// launcher refuses CodeStatusElsewhere.
func TestBrokeredStatusPublishesWhereTheEndpointIs(t *testing.T) {
	var installed atomic.Int32
	prev := openStatus
	t.Cleanup(func() { openStatus = prev })
	errInstalled := errors.New("the installed launcher's publication")
	openStatus = func(context.Context) (io.ReadWriteCloser, error) {
		installed.Add(1)
		return nil, errInstalled
	}

	conn, err := brokeredStatus(brokerTo(t, true))(context.Background())
	if err != nil {
		t.Fatalf("publish through a run launcher that serves the endpoint: %v", err)
	}
	if err := launcher.WriteStatusFrame(conn, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if n := installed.Load(); n != 0 {
		t.Fatalf("the installed launcher was asked %d times, want 0", n)
	}

	if _, err := brokeredStatus(brokerTo(t, false))(context.Background()); !errors.Is(err, errInstalled) {
		t.Fatalf("publish when the run launcher refuses %s = %v, want the installed launcher's", launcher.CodeStatusElsewhere, err)
	}
	if n := installed.Load(); n != 1 {
		t.Fatalf("the installed launcher was asked %d times, want 1", n)
	}
}
