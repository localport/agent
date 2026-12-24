package elevate

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// Child is the elevated side of a hand-off. Its methods accept nil, a process
// no localport elevated.
type Child struct {
	conn          io.ReadWriteCloser // nil without a channel
	login         string
	hasLogin      bool
	administrator bool
	token         bool // a join token follows Ready
	// closeOutput flushes and ends the Windows output relay.
	closeOutput func()
}

// tokenWait bounds the wait for the token: a suspended parent must not keep
// the config lock held.
var tokenWait = 30 * time.Second

// Login returns the login of the parent's account, as the OS reports it. It is
// false without a channel or when the OS names none.
func (c *Child) Login() (string, bool) {
	if c == nil {
		return "", false
	}
	return c.login, c.hasLogin
}

// Administrator reports whether Login is in Administrators. False on Unix.
func (c *Child) Administrator() bool { return c != nil && c.hasLogin && c.administrator }

// HasChannel reports whether the parent opened a channel: always on Windows,
// on Unix only to send a join token.
func (c *Child) HasChannel() bool { return c != nil && c.conn != nil }

// ExpectsToken reports whether the parent has a join token to send.
func (c *Child) ExpectsToken() bool { return c.HasChannel() && c.token }

// Token asks the parent for the join token. Call it last: after sending the
// token, the parent cannot cancel.
func (c *Child) Token() (string, error) {
	if !c.ExpectsToken() {
		return "", errChannel.With(nil, "the unelevated localport sends no join token")
	}
	if err := writeFrame(c.conn, frameReady, nil); err != nil {
		return "", err
	}
	if d, ok := c.conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		if err := d.SetReadDeadline(time.Now().Add(tokenWait)); err != nil {
			return "", errChannel.With(err, "set the token deadline")
		}
		defer func() { _ = d.SetReadDeadline(time.Time{}) }()
	}
	payload, err := expectFrame(c.conn, frameToken)
	if err != nil {
		return "", err
	}
	if len(payload) == 0 || len(payload) > MaxToken {
		return "", errChannel.With(nil, fmt.Sprintf("token of %d bytes", len(payload)))
	}
	return strings.TrimSpace(string(payload)), nil
}

// Close sends the rest of the output and closes the channel.
func (c *Child) Close() error {
	if c == nil {
		return nil
	}
	if c.closeOutput != nil {
		c.closeOutput()
	}
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// splitArgs splits the arguments of Command.
func splitArgs(args []string) (addr, id string, command []string, err error) {
	if len(args) < 3 || args[0] == "" || args[1] == "" {
		return "", "", nil, errChannel.With(nil, "usage: "+Command+" <channel> <parent> <command>...")
	}
	return args[0], args[1], args[2:], nil
}
