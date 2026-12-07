//go:build cgo

package main

// sessionFullDiskAccess is nil: Full Disk Access is a macOS setting.
var sessionFullDiskAccess func() string
