//go:build !linux

package hostmode

import "github.com/localport/agent/internal/errcode"

// Check refuses: the agent-host image is Linux only.
func Check() error {
	return errcode.New(errcode.UnsupportedHere).With(nil, EnvVar+" is set, and host mode runs only on Linux")
}

// PAMService returns no service: host mode runs only on Linux.
func PAMService() (string, error) { return "", nil }
