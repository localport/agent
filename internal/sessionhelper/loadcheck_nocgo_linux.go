//go:build !cgo && linux

package sessionhelper

// buildLoadsPAM is false: a build without cgo has no PAM binding.
func buildLoadsPAM() bool { return false }
