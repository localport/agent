//go:build !linux

package security

// HardenProcess is a no-op: PR_SET_DUMPABLE is Linux-only, so on macOS and
// Windows a same-user debugger can read the token.
func HardenProcess() {}
