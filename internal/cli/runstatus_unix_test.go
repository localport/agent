//go:build !windows

package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/launcher"
	"github.com/localport/agent/internal/status"
)

// brokerTo serves a per-run launcher's broker in process with the status
// decision st (nil: no per-run decision, so status_elsewhere) and returns
// the child's launcher client.
func brokerTo(t *testing.T, st *launcher.RunStatus) launcher.Client {
	t.Helper()
	if st == nil {
		return brokerWith(t, nil)
	}
	d := launcher.NewRunStatusDecision()
	d.Publish(*st)
	return brokerWith(t, d)
}

// brokerWith is brokerTo with the run's status decision d as given: nil for
// none, or one not yet published.
func brokerWith(t *testing.T, d *launcher.RunStatusDecision) launcher.Client {
	t.Helper()
	parent, child, err := launcher.NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	s := &launcher.Server{
		LoadConfig: func() (*config.LocalConfig, error) { return &config.LocalConfig{}, nil },
		Probe:      func() launcher.Probe { return launcher.Probe{PAM: true} },
		Log:        t.Logf,
		RunStatus:  d,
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

	conn, err := brokeredStatus(brokerTo(t, &launcher.RunStatus{Serve: true}))(context.Background())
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

	for _, st := range []*launcher.RunStatus{nil, {Elsewhere: true}} {
		if _, err := brokeredStatus(brokerTo(t, st))(context.Background()); !errors.Is(err, errInstalled) {
			t.Fatalf("publish when the run launcher (decision %+v) refuses %s = %v, want the installed launcher's", st, launcher.CodeStatusElsewhere, err)
		}
	}
	if n := installed.Load(); n != 2 {
		t.Fatalf("the installed launcher was asked %d times, want 2", n)
	}
}

// A run launcher whose status decision is not made within the request
// timeout refuses CodeStatusPending; the opener's error matches
// status.ErrEndpointPending, which the publisher retries with its own log
// line, and the installed launcher is not asked.
func TestBrokeredStatusMarksAPendingDecision(t *testing.T) {
	t.Parallel()
	_, err := brokeredStatus(brokerWith(t, launcher.NewRunStatusDecision()))(context.Background())
	if !errors.Is(err, status.ErrEndpointPending) || launcher.CodeOf(err) != launcher.CodeStatusPending {
		t.Fatalf("publish while the run launcher's decision is pending = %v, want ErrEndpointPending around %s", err, launcher.CodeStatusPending)
	}
}

// A run launcher that decided it cannot serve the endpoint refuses
// CodeStatusUnavailable with its cause; the child stops publishing
// (status.ErrEndpointUnavailable) instead of dialing the installed launcher's
// absent socket for the whole run.
func TestBrokeredStatusStopsOnAnUnavailableEndpoint(t *testing.T) {
	var installed atomic.Int32
	prev := openStatus
	t.Cleanup(func() { openStatus = prev })
	openStatus = func(context.Context) (io.ReadWriteCloser, error) {
		installed.Add(1)
		return nil, errors.New("the installed launcher's publication")
	}
	cause := "the status group localport-status: group not found"
	_, err := brokeredStatus(brokerTo(t, &launcher.RunStatus{Cause: cause}))(context.Background())
	if !errors.Is(err, status.ErrEndpointUnavailable) || !strings.Contains(err.Error(), cause) {
		t.Fatalf("publish when the run launcher refuses %s = %v, want ErrEndpointUnavailable with the cause", launcher.CodeStatusUnavailable, err)
	}
	if n := installed.Load(); n != 0 {
		t.Fatalf("the installed launcher was asked %d times, want 0", n)
	}
}
