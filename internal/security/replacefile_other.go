//go:build !windows

package security

import "os"

func replaceFile(tmp, path string) error { return os.Rename(tmp, path) }
