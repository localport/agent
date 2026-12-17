package security

import (
	"bytes"
	"errors"
	"testing"
)

// readSecret, which ReadSecretFile uses on every platform, reads up to the
// cap and refuses one byte more.
func TestReadSecretCap(t *testing.T) {
	if got, err := readSecret(bytes.NewReader(make([]byte, maxSecretFile)), "f"); err != nil || len(got) != maxSecretFile {
		t.Fatalf("at the cap = %d bytes, %v", len(got), err)
	}
	if _, err := readSecret(bytes.NewReader(make([]byte, maxSecretFile+1)), "f"); !errors.Is(err, ErrSecretFileTooLarge) {
		t.Fatalf("over the cap = %v, want ErrSecretFileTooLarge", err)
	}
}
