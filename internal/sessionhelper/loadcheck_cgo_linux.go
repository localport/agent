//go:build cgo && linux

package sessionhelper

// buildLoadsPAM is RunLoadCheck's report: this process loaded libpam with
// every function the binding calls.
func buildLoadsPAM() bool { return pamAvailable() }
