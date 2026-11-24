//go:build !darwin

package agentaccount

// Name is this platform's agent account. The Windows device service runs as
// its virtual service account instead (service/windows.go).
const Name = Linux

// Session is this platform's session account.
const Session = SessionLinux

// Status is this platform's status-reader group.
const Status = StatusLinux
