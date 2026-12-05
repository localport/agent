package launcher

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

// A control pipe the run closed before its answer (it exited, or it does not
// know the request) is no foreground run, as on Unix; any other failure
// stays as it is.
func TestClosedBeforeAnswerIsNoForegroundRun(t *testing.T) {
	other := errors.New("access denied")
	for _, tc := range []struct {
		err  error
		want error
	}{
		{fmt.Errorf("read the control answer: %w", io.EOF), ErrNoForegroundRun},
		{fmt.Errorf("read the control answer: %w", io.ErrUnexpectedEOF), ErrNoForegroundRun},
		{windows.ERROR_BROKEN_PIPE, ErrNoForegroundRun},
		{windows.ERROR_NO_DATA, ErrNoForegroundRun},
		{windows.ERROR_PIPE_NOT_CONNECTED, ErrNoForegroundRun},
		{ErrRunStarting, ErrRunStarting},
		{other, other},
		{nil, nil},
	} {
		if got := closedBeforeAnswer(tc.err); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
			t.Errorf("closedBeforeAnswer(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// A run that closes the control pipe before its answer (it exited, or it does
// not know the request) is reported as no foreground run.
func TestAskPipeClosedBeforeAnswer(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		buf := make([]byte, controlRequestMax)
		_, _ = server.Read(buf)
		_ = server.Close()
	}()
	defer client.Close()
	if err := askPipe(client, controlStatus); !errors.Is(err, ErrNoForegroundRun) {
		t.Fatalf("askPipe on a pipe closed before the answer = %v, want ErrNoForegroundRun", err)
	}
}
