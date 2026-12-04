//go:build cgo && darwin

package sessionhelper

// accountChecks is never reached on macOS: the build links libpam, so PAM's
// account stack decides every session.
func accountChecks(account) error { return nil }
