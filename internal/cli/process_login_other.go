//go:build !windows

package cli

// processLogin is never called off Windows; currentInvoker uses os/user there.
func processLogin() (login, noDefault string) { return "", "" }

// processAdministrator is never called off Windows.
func processAdministrator() bool { return false }

// sameAccount is never called off Windows.
func sameAccount(a, b string) bool { return a == b }
