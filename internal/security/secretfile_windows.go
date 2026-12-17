package security

// ReadSecretFile reads a secret file named by a LOCALPORT_*_FILE variable.
// On Windows the file's DACL carries the policy, as for private keys
// (OpenPrivateFile). A file over 64 KiB is ErrSecretFileTooLarge.
func ReadSecretFile(path string) ([]byte, error) {
	f, err := OpenPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readSecret(f, path)
}
