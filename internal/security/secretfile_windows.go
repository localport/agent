package security

// ReadSecretFile reads a secret file named by a LOCALPORT_*_FILE variable.
// On Windows the file's DACL carries the policy, as for private keys
// (ReadPrivateFile).
func ReadSecretFile(path string) ([]byte, error) { return ReadPrivateFile(path) }
