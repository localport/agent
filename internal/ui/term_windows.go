//go:build windows

package ui

import (
	"os"

	"golang.org/x/sys/windows"
)

// TermSize returns the console window's columns and rows, or 80x24 when f is
// not a console.
func TermSize(f *os.File) (cols, rows int) {
	cols, rows = 80, 24
	withConsole(f, func(h windows.Handle) {
		var info windows.ConsoleScreenBufferInfo
		if windows.GetConsoleScreenBufferInfo(h, &info) != nil {
			return
		}
		if w, r := int(info.Window.Right-info.Window.Left)+1, int(info.Window.Bottom-info.Window.Top)+1; w > 0 && r > 0 {
			cols, rows = w, r
		}
	})
	return cols, rows
}

// enableTerminalOutput turns on escape sequence processing for the console f
// writes to. A classic console (conhost) starts with it off and prints the
// sequences as text; a console that refuses it gets plain logs instead.
func enableTerminalOutput(f *os.File) bool {
	enabled := false
	withConsole(f, func(h windows.Handle) {
		var mode uint32
		if windows.GetConsoleMode(h, &mode) != nil {
			return
		}
		enabled = mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 ||
			windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
	})
	return enabled
}

// withConsole runs fn with f's handle. It goes through SyscallConn, since
// File.Fd on Windows takes the handle out of the runtime poller.
func withConsole(f *os.File, fn func(windows.Handle)) {
	if f == nil {
		return
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) { fn(windows.Handle(fd)) })
}

// notifyResize reports no resize: a Windows console sends no resize signal.
func notifyResize() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal)
	return ch, func() {}
}
