//go:build !linux && !windows

package selfinstall

import (
	"os"

	"github.com/localport/agent/internal/service"
)

// openSelf opens the file this process was started from.
func openSelf() (*os.File, error) {
	exe, err := service.Executable()
	if err != nil {
		return nil, err
	}
	return os.Open(exe)
}

func createLabelled(create func() (*os.File, error)) (*os.File, error) { return create() }
