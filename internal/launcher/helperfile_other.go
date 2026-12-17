//go:build !darwin && !windows

package launcher

// helperFile records nothing off macOS: on Linux every launcher's helper path
// is /proc/self/exe or a file opened at start, which an upgrade cannot
// replace under a running process.
type helperFile struct{}

func recordHelperFile(string) helperFile { return helperFile{} }

func (helperFile) replaced(string) bool { return false }
