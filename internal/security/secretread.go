package security

import (
	"errors"
	"fmt"
	"io"
)

// maxSecretFile bounds a secret file ReadSecretFile reads: a token is a few
// hundred bytes, and a path naming a large file must not fill memory.
const maxSecretFile = 64 << 10

// ErrSecretFileTooLarge refuses a secret file over maxSecretFile bytes.
var ErrSecretFileTooLarge = errors.New("the secret file is larger than 64 KiB")

// readSecret reads up to maxSecretFile bytes of r; a longer file is
// ErrSecretFileTooLarge, prefixed with shown.
func readSecret(r io.Reader, shown string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSecretFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSecretFile {
		return nil, fmt.Errorf("%s: %w", shown, ErrSecretFileTooLarge)
	}
	return data, nil
}
