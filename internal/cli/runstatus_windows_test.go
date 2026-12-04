package cli

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/launcher"
)

// runStatusSeams sets the install check to installed and makes each status
// pipe creation fail with listenErr, returning the creation count and the log.
func runStatusSeams(t *testing.T, installed bool, listenErr error) (listens *int, logged *bytes.Buffer) {
	t.Helper()
	prevInstalled, prevListen, prevLog := statusServiceInstalled, listenRunStatusPipe, slog.Default()
	t.Cleanup(func() {
		statusServiceInstalled, listenRunStatusPipe = prevInstalled, prevListen
		slog.SetDefault(prevLog)
	})
	listens, logged = new(int), new(bytes.Buffer)
	statusServiceInstalled = func() (bool, error) { return installed, nil }
	listenRunStatusPipe = func(*windows.SID) (*launcher.PipeListener, error) {
		*listens++
		return nil, listenErr
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(logged, nil)))
	return listens, logged
}

// An Administrator's run never takes the status pipe while the device
// service is installed, so the installed launcher finds its pipe free
// whenever it starts.
func TestRunLeavesTheStatusPipeToTheInstalledService(t *testing.T) {
	listens, _ := runStatusSeams(t, true, launcher.ErrStatusPipeTaken)
	serveRunStatus(false)()
	if *listens != 0 {
		t.Fatalf("the run created the status pipe %d times with the service installed, want 0", *listens)
	}
}

// A status pipe name held by another server is logged at warning level,
// naming the pipe.
func TestRunWarnsWhenTheStatusPipeIsTaken(t *testing.T) {
	listens, logged := runStatusSeams(t, false, launcher.ErrStatusPipeTaken)
	serveRunStatus(false)()
	if *listens != 1 {
		t.Fatalf("the run created the status pipe %d times, want 1", *listens)
	}
	// The text handler writes a value holding only backslashes and safe
	// characters unquoted, so the pipe path appears as is.
	if line := logged.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, launcher.StatusPipePath) {
		t.Fatalf("logged %q, want a warning naming %s", line, launcher.StatusPipePath)
	}
}
