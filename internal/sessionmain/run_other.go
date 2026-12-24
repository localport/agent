//go:build !windows && !(cgo && (linux || darwin))

package sessionmain

// IsMode is always false: sessions need a cgo build.
func IsMode(string) bool { return false }

// Run is never called, since IsMode accepts nothing.
func Run(_, _ string, _ []string) int { return 2 }
