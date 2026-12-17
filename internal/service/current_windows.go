package service

import "os"

// fileCurrent is never current on Windows, which writes no PAM service.
func fileCurrent(string, []byte, os.FileMode) (bool, error) { return false, nil }
