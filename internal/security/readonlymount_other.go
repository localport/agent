//go:build !windows && !linux && !darwin

package security

// readOnlyMount reports no read-only mount on platforms without a checked
// flag, so ReadSecretFile applies its writable-mount rule there.
func readOnlyMount(int) (bool, error) { return false, nil }
