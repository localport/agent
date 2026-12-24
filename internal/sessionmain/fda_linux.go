//go:build cgo

package sessionmain

// sessionFullDiskAccess is nil: Full Disk Access is a macOS setting.
var sessionFullDiskAccess func() string
