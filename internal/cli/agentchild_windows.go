package cli

import (
	"io"
	"os"

	"github.com/localport/agent/internal/service"
)

// runAsAgentAccount and the stubs below are never reached on Windows: there
// is no euid 0, so needsAgentChild is false.
func runAsAgentAccount([]string, io.Reader, io.Writer) error { return service.ErrUnsupported }

func runRunAsAgent([]string, io.Reader, io.Writer) error { return service.ErrUnsupported }

type startingControl struct{}

func (*startingControl) Close() error { return nil }

func openStartingControl() (*startingControl, error) { return nil, service.ErrUnsupported }

func runHeldAsAgent([]string, io.Reader, io.Writer, *os.File, *startingControl, string) error {
	return service.ErrUnsupported
}

func prepareRunLauncher() (service.RunLauncher, error) {
	return service.RunLauncher{}, service.ErrUnsupported
}
