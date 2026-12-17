// Package netdeadline sets connection deadlines that fail closed.
package netdeadline

import (
	"fmt"
	"io"
	"time"
)

// Set calls set (c's SetDeadline, SetReadDeadline or SetWriteDeadline) with t
// and closes c when that fails, so a connection without a working deadline
// fails its reads and writes at once instead of blocking without bound. On
// Windows, a handle the I/O completion port never took has no deadline.
func Set(c io.Closer, set func(time.Time) error, t time.Time) error {
	if err := set(t); err != nil {
		_ = c.Close()
		return fmt.Errorf("set a connection deadline: %w", err)
	}
	return nil
}
