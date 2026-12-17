//go:build cgo && (linux || darwin)

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localport/agent/internal/config"
	"github.com/localport/agent/internal/launcher"
)

// runEndpoint is a per-run launcher's status endpoint at a short temporary
// path, with a bind that counts its calls and binds without the root-only
// chown of bindRunStatus.
func runEndpoint(t *testing.T) (e *runStatusEndpoint, binds *atomic.Int32) {
	t.Helper()
	binds = new(atomic.Int32)
	s := &launcher.Server{
		LoadConfig: func() (*config.LocalConfig, error) { return &config.LocalConfig{}, nil },
		Probe:      func() launcher.Probe { return launcher.Probe{PAM: true} },
		Log:        t.Logf,
	}
	bind := func(path string, _ uint32) (*runStatusSocket, error) {
		binds.Add(1)
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			return nil, err
		}
		ln.SetUnlinkOnClose(false)
		dev, ino, err := fileID(path)
		if err != nil {
			ln.Close()
			return nil, err
		}
		return &runStatusSocket{UnixListener: ln, path: path, dev: dev, ino: ino}, nil
	}
	path := filepath.Join(shortDir(t), "status.sock")
	return &runStatusEndpoint{s: s, logger: log.New(io.Discard, "", 0), path: path, bind: bind}, binds
}

// The broker serves while the status decision waits on the service manager:
// a status request pending past the launcher's request timeout (5 s) is
// refused status_pending, and one after the decision publishes to the bound
// endpoint, whose socket the run's end removes.
func TestRunServesTheBrokerWhileTheStatusDecisionWaits(t *testing.T) {
	e, binds := runEndpoint(t)
	parent, child, err := launcher.NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan launcher.RunStatus)
	ctx, endRun := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveRun(ctx, parent, e, func() launcher.RunStatus { return <-release }) }()
	t.Cleanup(func() {
		endRun()
		<-done
	})
	b, err := launcher.BrokerOn(child)
	if err != nil {
		t.Fatal(err)
	}
	c := b.Client()

	if p, err := c.Probe(context.Background()); err != nil || !p.PAM {
		t.Fatalf("Probe while the status decision waits = %+v, %v; want the launcher's probe", p, err)
	}
	if pub, err := c.OpenStatus(context.Background()); launcher.CodeOf(err) != launcher.CodeStatusPending {
		if pub != nil {
			_ = pub.Close()
		}
		t.Fatalf("a status publication while the decision waits = %v; want %s", err, launcher.CodeStatusPending)
	}

	release <- launcher.RunStatus{Serve: true}
	pub, err := c.OpenStatus(context.Background())
	if err != nil {
		t.Fatalf("a status publication after the decision to serve: %v", err)
	}
	if err := launcher.WriteStatusFrame(pub, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	_ = pub.Close()
	if _, err := os.Lstat(e.path); err != nil || binds.Load() != 1 {
		t.Fatalf("status socket after the decision: %v, %d binds; want it bound once", err, binds.Load())
	}

	endRun()
	if err := <-done; err != nil {
		t.Fatalf("serveRun = %v", err)
	}
	done <- nil
	if _, err := os.Lstat(e.path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("status socket after the run ended: %v; want it removed", err)
	}
}

// A decision that returns after the run ended binds nothing: no socket is
// left at the path for a run that is gone.
func TestRunStatusDecisionAfterTheRunEndedBindsNothing(t *testing.T) {
	e, binds := runEndpoint(t)
	parent, child, err := launcher.NewBrokerPair()
	if err != nil {
		t.Fatal(err)
	}
	deciding := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	done := make(chan error, 1)
	go func() {
		done <- serveRun(context.Background(), parent, e, func() launcher.RunStatus {
			close(deciding)
			<-release
			return launcher.RunStatus{Elsewhere: true}
		})
	}()
	<-deciding
	// Closing the agent child's end ends the broker and the run.
	_ = child.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveRun = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not end when the broker closed while the status decision waited")
	}

	e.decide(launcher.RunStatus{Serve: true})
	if _, err := os.Lstat(e.path); !errors.Is(err, fs.ErrNotExist) || binds.Load() != 0 {
		t.Fatalf("status socket after a decision past the run's end: %v, %d binds; want none", err, binds.Load())
	}
}
