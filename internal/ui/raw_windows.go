//go:build windows

package ui

import "os"

// enterRaw does nothing on Windows; the TUI relies on console input not being
// echoed when stdin is redirected.
func enterRaw(_ *os.File) (func(), error) {
	return func() {}, nil
}
