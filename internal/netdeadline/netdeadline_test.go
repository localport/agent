package netdeadline

import (
	"errors"
	"net"
	"testing"
	"time"
)

// brokenDeadline is a connection whose deadlines cannot be set, as a Windows
// handle the completion port never took.
type brokenDeadline struct {
	net.Conn
	closed bool
}

var errNoDeadline = errors.New("no deadline")

func (c *brokenDeadline) SetDeadline(time.Time) error { return errNoDeadline }
func (c *brokenDeadline) Close() error                { c.closed = true; return nil }

// A deadline that cannot be set closes the connection and returns the error;
// one that is set leaves it open.
func TestSetClosesOnFailure(t *testing.T) {
	c := &brokenDeadline{}
	if err := Set(c, c.SetDeadline, time.Now()); !errors.Is(err, errNoDeadline) || !c.closed {
		t.Fatalf("Set on a broken connection = %v, closed %v; want the error and a close", err, c.closed)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := Set(a, a.SetDeadline, time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// net.Pipe refuses a deadline once closed.
	if err := a.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("connection after a set deadline: %v, want open", err)
	}
}
