package service

import "path"

// The manager tests, which build on every OS, name binaries that do not
// exist; CheckedSessionExecutable has its own tests
// (session_executable_test.go). The stub joins with path, not filepath: the
// systemd, procd and OpenRC definitions hold Linux paths on every build.
func init() {
	sessionExecutable = func(exe string) (string, error) {
		return path.Join(path.Dir(exe), "localport-session"+path.Ext(exe)), nil
	}
}
